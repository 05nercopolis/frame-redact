//! Zero-unsafe `RGBA8` frame buffer redactor and title-free audit receipts.

use serde::{Deserialize, Serialize};

use crate::RedactError;
use crate::geometry::PixelRect;
use crate::policy::{RedactReason, RedactionPlan, RedactionRegion, SceneMetadata, plan_redactions};

/// Default opaque black `RGBA8` mask color (`#000000FF`).
pub const DEFAULT_MASK_RGBA: [u8; 4] = [0x00, 0x00, 0x00, 0xFF];

/// Title-free audit receipt describing pixel redactions applied to a captured frame.
///
/// Intentionally never stores raw window titles, process names, window classes, or control
/// labels so receipts can be logged safely without leaking sensitive desktop metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReceipt {
    /// Width of the redacted frame in pixels.
    pub frame_width: u32,
    /// Height of the redacted frame in pixels.
    pub frame_height: u32,
    /// Whether the entire frame was blacked out fail-closed.
    pub fail_closed_full_frame: bool,
    /// Number of masked regions recorded in `regions`.
    pub masked_region_count: usize,
    /// Exact number of unique pixels masked (overlapping regions are counted once).
    pub masked_pixel_count: u64,
    /// Pixel rectangles masked in the frame.
    pub regions: Vec<RedactionRegion>,
    /// Policy reasons triggering redaction.
    pub reasons: Vec<RedactReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClampedRect {
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
}

fn validate_frame_buffer(frame_len: usize, width: u32, height: u32) -> Result<usize, RedactError> {
    if width == 0 || height == 0 {
        return Err(RedactError::InvalidDisplaySpec(
            "frame width and height must be non-zero",
        ));
    }

    let width_usize = usize::try_from(width).map_err(|_| RedactError::DimensionsOverflow)?;
    let height_usize = usize::try_from(height).map_err(|_| RedactError::DimensionsOverflow)?;
    let total_pixels = width_usize
        .checked_mul(height_usize)
        .ok_or(RedactError::DimensionsOverflow)?;
    let expected = total_pixels
        .checked_mul(4)
        .ok_or(RedactError::DimensionsOverflow)?;

    if frame_len != expected {
        return Err(RedactError::BufferLengthMismatch {
            expected,
            actual: frame_len,
        });
    }

    Ok(width_usize)
}

fn clamp_rect(rect: PixelRect, frame_width: u32, frame_height: u32) -> Option<ClampedRect> {
    let x0 = rect.x.min(frame_width);
    let x1 = rect.x.saturating_add(rect.width).min(frame_width);
    let y0 = rect.y.min(frame_height);
    let y1 = rect.y.saturating_add(rect.height).min(frame_height);
    (x0 < x1 && y0 < y1).then_some(ClampedRect { x0, x1, y0, y1 })
}

fn fill_clamped_rect(
    frame_rgba: &mut [u8],
    frame_width: usize,
    rect: ClampedRect,
    fill_rgba: [u8; 4],
) {
    let Ok(x0) = usize::try_from(rect.x0) else {
        return;
    };
    let Ok(x1) = usize::try_from(rect.x1) else {
        return;
    };
    let Ok(y0) = usize::try_from(rect.y0) else {
        return;
    };
    let Ok(y1) = usize::try_from(rect.y1) else {
        return;
    };

    let row_stride = frame_width * 4;
    let x0_byte = x0 * 4;
    let x1_byte = x1 * 4;

    for y in y0..y1 {
        let row_start = y * row_stride;
        let row_slice = &mut frame_rgba[row_start + x0_byte..row_start + x1_byte];
        for pixel in row_slice.as_chunks_mut::<4>().0 {
            *pixel = fill_rgba;
        }
    }
}

fn count_unique_pixels(rects: &[ClampedRect]) -> u64 {
    if rects.is_empty() {
        return 0;
    }

    let mut ys = Vec::with_capacity(rects.len().saturating_mul(2));
    for rect in rects {
        ys.push(rect.y0);
        ys.push(rect.y1);
    }
    ys.sort_unstable();
    ys.dedup();

    let mut intervals: Vec<(u32, u32)> = Vec::with_capacity(rects.len());
    let mut total_pixels: u64 = 0;

    for slab in ys.windows(2) {
        let &[sy0, sy1] = slab else {
            continue;
        };
        intervals.clear();
        for rect in rects {
            if rect.y0 <= sy0 && rect.y1 >= sy1 {
                intervals.push((rect.x0, rect.x1));
            }
        }
        if intervals.is_empty() {
            continue;
        }

        intervals.sort_unstable_by_key(|&(x0, x1)| (x0, x1));
        let mut iter = intervals.iter().copied();
        let Some((mut cur_start, mut cur_end)) = iter.next() else {
            continue;
        };

        let mut covered_width: u64 = 0;
        for (x0, x1) in iter {
            if x0 <= cur_end {
                cur_end = cur_end.max(x1);
            } else {
                covered_width += u64::from(cur_end - cur_start);
                cur_start = x0;
                cur_end = x1;
            }
        }
        covered_width += u64::from(cur_end - cur_start);
        total_pixels += covered_width * u64::from(sy1 - sy0);
    }

    total_pixels
}

/// Applies a [`RedactionPlan`] in-place to an `RGBA8` frame buffer and returns a title-free
/// [`RedactionReceipt`].
///
/// When `plan.fail_closed_full_frame` is `true`, every pixel in `frame_rgba` is overwritten with
/// `fill_rgba` and a single full-frame region is recorded. Otherwise, each region in
/// `plan.regions` is clamped to `0..width` and `0..height`, filled with `fill_rgba`, and counted
/// without double-counting overlapping pixels.
///
/// # Errors
///
/// Returns:
/// - [`RedactError::InvalidDisplaySpec`] if `width` or `height` is zero.
/// - [`RedactError::DimensionsOverflow`] if `width * height * 4` overflows `usize`.
/// - [`RedactError::BufferLengthMismatch`] if `frame_rgba.len()` does not match
///   `width * height * 4`.
pub fn apply_redaction_rgba(
    frame_rgba: &mut [u8],
    width: u32,
    height: u32,
    plan: &RedactionPlan,
    fill_rgba: [u8; 4],
) -> Result<RedactionReceipt, RedactError> {
    let frame_width = validate_frame_buffer(frame_rgba.len(), width, height)?;

    if plan.fail_closed_full_frame {
        for pixel in frame_rgba.as_chunks_mut::<4>().0 {
            *pixel = fill_rgba;
        }
        let reason = plan
            .reasons
            .first()
            .copied()
            .unwrap_or(RedactReason::MissingMetadata);
        return Ok(RedactionReceipt {
            frame_width: width,
            frame_height: height,
            fail_closed_full_frame: true,
            masked_region_count: 1,
            masked_pixel_count: u64::from(width) * u64::from(height),
            regions: vec![RedactionRegion {
                rect: PixelRect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                reason,
            }],
            reasons: plan.reasons.clone(),
        });
    }

    let mut clamped_rects = Vec::with_capacity(plan.regions.len());
    for region in &plan.regions {
        if let Some(clamped) = clamp_rect(region.rect, width, height) {
            fill_clamped_rect(frame_rgba, frame_width, clamped, fill_rgba);
            clamped_rects.push(clamped);
        }
    }

    let masked_pixel_count = count_unique_pixels(&clamped_rects);

    Ok(RedactionReceipt {
        frame_width: width,
        frame_height: height,
        fail_closed_full_frame: false,
        masked_region_count: plan.regions.len(),
        masked_pixel_count,
        regions: plan.regions.clone(),
        reasons: plan.reasons.clone(),
    })
}

/// Evaluates redaction policy for `scene` with `margin_px` outward bleed padding and applies
/// [`DEFAULT_MASK_RGBA`] masking in-place to `frame_rgba`.
///
/// # Errors
///
/// Returns [`RedactError::InvalidDisplaySpec`], [`RedactError::DimensionsOverflow`], or
/// [`RedactError::BufferLengthMismatch`] if the display dimensions or `frame_rgba` buffer length
/// are invalid.
pub fn redact_frame(
    frame_rgba: &mut [u8],
    scene: &SceneMetadata,
    margin_px: u32,
) -> Result<RedactionReceipt, RedactError> {
    let plan = plan_redactions(scene, margin_px);
    apply_redaction_rgba(
        frame_rgba,
        scene.display.frame_width,
        scene.display.frame_height,
        &plan,
        DEFAULT_MASK_RGBA,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_frame(width: u32, height: u32, fill: [u8; 4]) -> Vec<u8> {
        let pixel_count = usize::try_from(width).expect("width fits")
            * usize::try_from(height).expect("height fits");
        let mut buf = Vec::with_capacity(pixel_count * 4);
        for _ in 0..pixel_count {
            buf.extend_from_slice(&fill);
        }
        buf
    }

    #[test]
    fn full_frame_blackout_masks_every_pixel() {
        let mut frame = make_frame(4, 3, [0x11, 0x22, 0x33, 0xFF]);
        let plan = RedactionPlan {
            fail_closed_full_frame: true,
            regions: Vec::new(),
            reasons: vec![RedactReason::MissingMetadata],
        };

        let receipt = apply_redaction_rgba(&mut frame, 4, 3, &plan, DEFAULT_MASK_RGBA)
            .expect("full-frame redaction should succeed");

        for pixel in frame.as_chunks::<4>().0 {
            assert_eq!(*pixel, DEFAULT_MASK_RGBA);
        }
        assert!(receipt.fail_closed_full_frame);
        assert_eq!(receipt.frame_width, 4);
        assert_eq!(receipt.frame_height, 3);
        assert_eq!(receipt.masked_region_count, 1);
        assert_eq!(receipt.masked_pixel_count, 12);
        assert_eq!(
            receipt.regions,
            vec![RedactionRegion {
                rect: PixelRect {
                    x: 0,
                    y: 0,
                    width: 4,
                    height: 3,
                },
                reason: RedactReason::MissingMetadata,
            }]
        );
        assert_eq!(receipt.reasons, vec![RedactReason::MissingMetadata]);
    }

    #[test]
    fn full_frame_blackout_defaults_missing_reason() {
        let mut frame = make_frame(2, 2, [0x99, 0x88, 0x77, 0xFF]);
        let plan = RedactionPlan {
            fail_closed_full_frame: true,
            regions: Vec::new(),
            reasons: Vec::new(),
        };

        let receipt = apply_redaction_rgba(&mut frame, 2, 2, &plan, DEFAULT_MASK_RGBA)
            .expect("full-frame redaction should succeed");

        assert_eq!(receipt.masked_pixel_count, 4);
        assert_eq!(receipt.regions.len(), 1);
        assert_eq!(receipt.regions[0].reason, RedactReason::MissingMetadata);
        assert_eq!(receipt.reasons, Vec::new());
    }

    #[test]
    fn overlapping_regions_deduplicate_masked_pixel_count() {
        let sentinel = [0xAA, 0xBB, 0xCC, 0xFF];
        let mask = [0x10, 0x20, 0x30, 0xFF];
        let mut frame = make_frame(10, 10, sentinel);

        let plan = RedactionPlan {
            fail_closed_full_frame: false,
            regions: vec![
                RedactionRegion {
                    rect: PixelRect {
                        x: 1,
                        y: 1,
                        width: 4,
                        height: 4,
                    },
                    reason: RedactReason::MissingMetadata,
                },
                RedactionRegion {
                    rect: PixelRect {
                        x: 3,
                        y: 3,
                        width: 4,
                        height: 4,
                    },
                    reason: RedactReason::MissingMetadata,
                },
                RedactionRegion {
                    rect: PixelRect {
                        x: 8,
                        y: 8,
                        width: 5,
                        height: 5,
                    },
                    reason: RedactReason::MissingMetadata,
                },
                RedactionRegion {
                    rect: PixelRect {
                        x: 20,
                        y: 20,
                        width: 3,
                        height: 3,
                    },
                    reason: RedactReason::MissingMetadata,
                },
            ],
            reasons: vec![RedactReason::MissingMetadata],
        };

        let receipt = apply_redaction_rgba(&mut frame, 10, 10, &plan, mask)
            .expect("overlapping redaction should succeed");

        // Region 1: 16 px, Region 2: 16 px with 4 px overlap -> 28 px.
        // Region 3 clamped to [8..10, 8..10): 4 px. Region 4 out of bounds: 0 px.
        assert!(!receipt.fail_closed_full_frame);
        assert_eq!(receipt.masked_region_count, 4);
        assert_eq!(receipt.masked_pixel_count, 32);

        let mut masked = 0_u64;
        let mut intact = 0_u64;
        for pixel in frame.as_chunks::<4>().0 {
            if *pixel == mask {
                masked += 1;
            } else {
                assert_eq!(*pixel, sentinel);
                intact += 1;
            }
        }
        assert_eq!(masked, 32);
        assert_eq!(intact, 68);
    }

    #[test]
    fn rejects_invalid_dimensions_overflow_and_buffer_mismatch() {
        let plan = RedactionPlan {
            fail_closed_full_frame: false,
            regions: Vec::new(),
            reasons: Vec::new(),
        };

        let mut empty = Vec::new();
        assert!(matches!(
            apply_redaction_rgba(&mut empty, 0, 4, &plan, DEFAULT_MASK_RGBA),
            Err(RedactError::InvalidDisplaySpec(_))
        ));
        assert!(matches!(
            apply_redaction_rgba(&mut empty, 4, 0, &plan, DEFAULT_MASK_RGBA),
            Err(RedactError::InvalidDisplaySpec(_))
        ));
        assert_eq!(
            apply_redaction_rgba(&mut empty, u32::MAX, u32::MAX, &plan, DEFAULT_MASK_RGBA),
            Err(RedactError::DimensionsOverflow)
        );

        let mut short_buf = vec![0_u8; 12];
        assert_eq!(
            apply_redaction_rgba(&mut short_buf, 2, 2, &plan, DEFAULT_MASK_RGBA),
            Err(RedactError::BufferLengthMismatch {
                expected: 16,
                actual: 12,
            })
        );
    }

    #[test]
    fn receipt_json_is_title_free_and_round_trips() {
        let receipt = RedactionReceipt {
            frame_width: 1920,
            frame_height: 1080,
            fail_closed_full_frame: false,
            masked_region_count: 1,
            masked_pixel_count: 2000,
            regions: vec![RedactionRegion {
                rect: PixelRect {
                    x: 10,
                    y: 20,
                    width: 100,
                    height: 20,
                },
                reason: RedactReason::MissingMetadata,
            }],
            reasons: vec![RedactReason::MissingMetadata],
        };

        let json = serde_json::to_string(&receipt).expect("receipt serializes");
        let parsed_value: serde_json::Value =
            serde_json::from_str(&json).expect("receipt parses as JSON");
        let obj = parsed_value
            .as_object()
            .expect("receipt serializes as JSON object");

        assert_eq!(obj.len(), 7);
        assert!(obj.contains_key("frame_width"));
        assert!(obj.contains_key("frame_height"));
        assert!(obj.contains_key("fail_closed_full_frame"));
        assert!(obj.contains_key("masked_region_count"));
        assert!(obj.contains_key("masked_pixel_count"));
        assert!(obj.contains_key("regions"));
        assert!(obj.contains_key("reasons"));

        for forbidden in [
            "title",
            "window_title",
            "process",
            "process_name",
            "window_class",
            "windows",
            "controls",
        ] {
            assert!(!obj.contains_key(forbidden));
        }

        let round_trip: RedactionReceipt =
            serde_json::from_str(&json).expect("receipt deserializes");
        assert_eq!(round_trip, receipt);
    }

    #[test]
    fn redact_frame_masks_sensitive_window_and_omits_metadata_from_receipt() {
        use crate::geometry::{DisplaySpec, LogicalRect};
        use crate::policy::WindowMetadata;

        let sentinel = [0x20, 0x40, 0x60, 0xFF];
        let mut frame = make_frame(16, 16, sentinel);
        let scene = SceneMetadata {
            display: DisplaySpec {
                id: 0,
                origin_x: 0,
                origin_y: 0,
                logical_width: 16,
                logical_height: 16,
                scale_percent: 100,
                frame_width: 16,
                frame_height: 16,
            },
            windows: vec![WindowMetadata {
                process_name: "1password.exe".to_owned(),
                window_class: "VaultWindow".to_owned(),
                title: "AcmeCorp Master Password Vault".to_owned(),
                rect: LogicalRect {
                    x: 4,
                    y: 4,
                    width: 4,
                    height: 4,
                },
                is_focused: true,
                is_elevated: false,
                is_visible: true,
                controls: Vec::new(),
            }],
            metadata_complete: true,
        };

        let receipt = redact_frame(&mut frame, &scene, 1).expect("redact_frame should succeed");
        assert!(!receipt.fail_closed_full_frame);
        assert_eq!(receipt.masked_region_count, 1);
        assert_eq!(receipt.masked_pixel_count, 36);
        assert_eq!(receipt.reasons, vec![RedactReason::SensitiveProcess]);

        let json = serde_json::to_string(&receipt).expect("receipt serializes");
        assert!(!json.contains("AcmeCorp"));
        assert!(!json.contains("1password"));
        assert!(!json.contains("VaultWindow"));
    }
}
