//! Exact integer `DPI`-aware coordinate projection from virtual-desktop logical space into
//! capture-frame pixel coordinates.

use serde::{Deserialize, Serialize};

use crate::RedactError;

/// Default outward anti-aliasing bleed margin (in physical capture pixels) added on each edge.
pub const DEFAULT_MARGIN_PX: u32 = 2;

/// Minimum supported display scale percentage (`50%`).
pub const MIN_SCALE_PERCENT: u32 = 50;

/// Maximum supported display scale percentage (`800%`).
pub const MAX_SCALE_PERCENT: u32 = 800;

/// Axis-aligned rectangle in virtual-desktop logical coordinates (may have negative origins on
/// secondary monitors positioned left of or above the primary display).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Axis-aligned rectangle in physical capture-frame pixel coordinates (`0..frame_width`,
/// `0..frame_height`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Geometry and `DPI` scaling metadata for a captured display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplaySpec {
    pub id: u32,
    pub origin_x: i32,
    pub origin_y: i32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub scale_percent: u32,
    pub frame_width: u32,
    pub frame_height: u32,
}

/// Validates that `display` has positive logical/frame dimensions and a `scale_percent` within
/// [`MIN_SCALE_PERCENT`]..=[`MAX_SCALE_PERCENT`].
///
/// # Errors
///
/// Returns [`RedactError::InvalidDisplaySpec`] if `scale_percent` is outside `[50, 800]`, or if
/// any logical or physical capture-frame dimension is zero.
pub fn validate_display(display: &DisplaySpec) -> Result<(), RedactError> {
    if display.scale_percent < MIN_SCALE_PERCENT || display.scale_percent > MAX_SCALE_PERCENT {
        return Err(RedactError::InvalidDisplaySpec(
            "scale_percent must be within [50, 800]",
        ));
    }
    if display.frame_width == 0 || display.frame_height == 0 {
        return Err(RedactError::InvalidDisplaySpec(
            "frame_width and frame_height must be positive",
        ));
    }
    if display.logical_width == 0 || display.logical_height == 0 {
        return Err(RedactError::InvalidDisplaySpec(
            "logical_width and logical_height must be positive",
        ));
    }
    Ok(())
}

/// Computes mathematical ceiling division `ceil(numerator / divisor)` for positive `divisor`.
const fn div_ceil_i64(numerator: i64, divisor: i64) -> i64 {
    let quotient = numerator.div_euclid(divisor);
    let remainder = numerator.rem_euclid(divisor);
    if remainder > 0 {
        quotient + 1
    } else {
        quotient
    }
}

/// Projects a single axis interval `[start, start + extent)` from virtual-desktop logical units
/// into clamped physical pixel bounds `[origin_px, origin_px + size_px)`.
fn project_axis(
    start: i32,
    extent: i32,
    origin: i32,
    scale_percent: u32,
    margin_px: u32,
    frame_extent: u32,
) -> Result<Option<(u32, u32)>, RedactError> {
    let rel_start = i64::from(start) - i64::from(origin);
    let rel_end = rel_start + i64::from(extent);
    let scale = i64::from(scale_percent);
    let margin = i64::from(margin_px);
    let limit = i64::from(frame_extent);

    let scaled_start = rel_start
        .checked_mul(scale)
        .ok_or(RedactError::DimensionsOverflow)?;
    let scaled_end = rel_end
        .checked_mul(scale)
        .ok_or(RedactError::DimensionsOverflow)?;

    let px_start = scaled_start
        .div_euclid(100)
        .saturating_sub(margin)
        .clamp(0, limit);
    let px_end = div_ceil_i64(scaled_end, 100)
        .saturating_add(margin)
        .clamp(0, limit);

    if px_start >= px_end {
        return Ok(None);
    }

    let origin_px = u32::try_from(px_start).map_err(|_| RedactError::DimensionsOverflow)?;
    let size_px = u32::try_from(px_end - px_start).map_err(|_| RedactError::DimensionsOverflow)?;
    Ok(Some((origin_px, size_px)))
}

/// Projects a virtual-desktop [`LogicalRect`] into capture-frame [`PixelRect`] coordinates using
/// exact outward Euclidean rounding (`floor` on leading edges, `ceil` on trailing edges) plus
/// `margin_px` on each side, clamped to `[0, frame_width)` × `[0, frame_height)`.
///
/// Returns `Ok(None)` when `rect` has non-positive width/height or falls entirely outside the
/// capture frame after margin expansion.
///
/// # Errors
///
/// Returns [`RedactError::InvalidDisplaySpec`] if `display` fails [`validate_display`], or
/// [`RedactError::DimensionsOverflow`] if intermediate arithmetic overflows.
pub fn logical_to_frame_rect(
    rect: LogicalRect,
    display: &DisplaySpec,
    margin_px: u32,
) -> Result<Option<PixelRect>, RedactError> {
    validate_display(display)?;
    if rect.width <= 0 || rect.height <= 0 {
        return Ok(None);
    }

    let Some((x, width)) = project_axis(
        rect.x,
        rect.width,
        display.origin_x,
        display.scale_percent,
        margin_px,
        display.frame_width,
    )?
    else {
        return Ok(None);
    };

    let Some((y, height)) = project_axis(
        rect.y,
        rect.height,
        display.origin_y,
        display.scale_percent,
        margin_px,
        display.frame_height,
    )?
    else {
        return Ok(None);
    };

    Ok(Some(PixelRect {
        x,
        y,
        width,
        height,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn display(origin_x: i32, origin_y: i32, scale_percent: u32) -> DisplaySpec {
        DisplaySpec {
            id: 1,
            origin_x,
            origin_y,
            logical_width: 1920,
            logical_height: 1080,
            scale_percent,
            frame_width: 1920,
            frame_height: 1080,
        }
    }

    #[test]
    fn negative_secondary_monitor_origin_projects_accurately() {
        let left_monitor = display(-1920, 0, 100);
        let rect = LogicalRect {
            x: -1820,
            y: 50,
            width: 200,
            height: 100,
        };
        let projected =
            logical_to_frame_rect(rect, &left_monitor, DEFAULT_MARGIN_PX).expect("valid display");
        assert_eq!(
            projected,
            Some(PixelRect {
                x: 98,
                y: 48,
                width: 204,
                height: 104,
            })
        );
    }

    #[test]
    fn dpi_scales_125_150_175_200_round_outward() {
        let cases = [
            (
                125,
                LogicalRect {
                    x: 1,
                    y: 3,
                    width: 2,
                    height: 2,
                },
                0,
                PixelRect {
                    x: 1,
                    y: 3,
                    width: 3,
                    height: 4,
                },
            ),
            (
                150,
                LogicalRect {
                    x: 1,
                    y: 1,
                    width: 1,
                    height: 1,
                },
                DEFAULT_MARGIN_PX,
                PixelRect {
                    x: 0,
                    y: 0,
                    width: 5,
                    height: 5,
                },
            ),
            (
                175,
                LogicalRect {
                    x: 10,
                    y: 20,
                    width: 3,
                    height: 5,
                },
                0,
                PixelRect {
                    x: 17,
                    y: 35,
                    width: 6,
                    height: 9,
                },
            ),
            (
                200,
                LogicalRect {
                    x: 100,
                    y: 50,
                    width: 200,
                    height: 80,
                },
                DEFAULT_MARGIN_PX,
                PixelRect {
                    x: 198,
                    y: 98,
                    width: 404,
                    height: 164,
                },
            ),
        ];

        for (scale, rect, margin, expected) in cases {
            let spec = display(0, 0, scale);
            assert_eq!(
                logical_to_frame_rect(rect, &spec, margin).expect("valid display"),
                Some(expected)
            );
        }
    }

    #[test]
    fn partial_offscreen_windows_clamp_to_frame_bounds() {
        let left_monitor = display(-1920, 0, 100);
        let top_left = LogicalRect {
            x: -2000,
            y: -20,
            width: 150,
            height: 70,
        };
        assert_eq!(
            logical_to_frame_rect(top_left, &left_monitor, DEFAULT_MARGIN_PX)
                .expect("valid display"),
            Some(PixelRect {
                x: 0,
                y: 0,
                width: 72,
                height: 52,
            })
        );

        let bottom_right = LogicalRect {
            x: -100,
            y: 1050,
            width: 200,
            height: 100,
        };
        assert_eq!(
            logical_to_frame_rect(bottom_right, &left_monitor, DEFAULT_MARGIN_PX)
                .expect("valid display"),
            Some(PixelRect {
                x: 1818,
                y: 1048,
                width: 102,
                height: 32,
            })
        );
    }

    #[test]
    fn off_monitor_and_degenerate_rects_return_none() {
        let left_monitor = display(-1920, 0, 100);
        let primary_window = LogicalRect {
            x: 100,
            y: 100,
            width: 500,
            height: 400,
        };
        assert_eq!(
            logical_to_frame_rect(primary_window, &left_monitor, DEFAULT_MARGIN_PX)
                .expect("valid display"),
            None
        );

        let empty_width = LogicalRect {
            x: -1800,
            y: 100,
            width: 0,
            height: 100,
        };
        assert_eq!(
            logical_to_frame_rect(empty_width, &left_monitor, DEFAULT_MARGIN_PX)
                .expect("valid display"),
            None
        );

        let negative_height = LogicalRect {
            x: -1800,
            y: 100,
            width: 100,
            height: -5,
        };
        assert_eq!(
            logical_to_frame_rect(negative_height, &left_monitor, DEFAULT_MARGIN_PX)
                .expect("valid display"),
            None
        );
    }

    #[test]
    fn negative_fractional_ceil_handles_euclidean_rounding() {
        let d125 = display(0, 0, 125);
        let just_left = LogicalRect {
            x: -3,
            y: 10,
            width: 2,
            height: 10,
        };
        assert_eq!(
            logical_to_frame_rect(just_left, &d125, 0).expect("valid"),
            None
        );
        assert_eq!(
            logical_to_frame_rect(just_left, &d125, 2).expect("valid"),
            Some(PixelRect {
                x: 0,
                y: 10,
                width: 1,
                height: 17,
            })
        );
    }

    #[test]
    fn invalid_display_specs_are_rejected() {
        let bad_cases = [
            display(0, 0, MIN_SCALE_PERCENT - 1),
            display(0, 0, MAX_SCALE_PERCENT + 1),
            DisplaySpec {
                frame_width: 0,
                ..display(0, 0, 100)
            },
            DisplaySpec {
                frame_height: 0,
                ..display(0, 0, 100)
            },
            DisplaySpec {
                logical_width: 0,
                ..display(0, 0, 100)
            },
            DisplaySpec {
                logical_height: 0,
                ..display(0, 0, 100)
            },
        ];

        let probe = LogicalRect {
            x: 10,
            y: 10,
            width: 50,
            height: 50,
        };
        for spec in bad_cases {
            assert!(matches!(
                validate_display(&spec),
                Err(RedactError::InvalidDisplaySpec(_))
            ));
            assert!(matches!(
                logical_to_frame_rect(probe, &spec, DEFAULT_MARGIN_PX),
                Err(RedactError::InvalidDisplaySpec(_))
            ));
        }
    }
}
