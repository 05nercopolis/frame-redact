use std::fs;
use std::process::Command;

use frame_redact::{
    ControlRect, DEFAULT_MARGIN_PX, DEFAULT_MASK_RGBA, DisplaySpec, LogicalRect, MAX_SCALE_PERCENT,
    MIN_SCALE_PERCENT, PixelRect, RedactError, RedactReason, RedactionPlan, RedactionReceipt,
    SceneMetadata, WindowMetadata, apply_redaction_rgba, is_sensitive_process,
    logical_to_frame_rect, plan_redactions, redact_frame,
};
use proptest::prelude::*;
use tempfile::tempdir;

const BG_RGBA: [u8; 4] = [0x11, 0x22, 0x33, 0xFF];
const CANARY_RGBA: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];

fn make_frame(width: u32, height: u32, fill: [u8; 4]) -> Vec<u8> {
    let count =
        usize::try_from(width).expect("width fits") * usize::try_from(height).expect("height fits");
    let mut buf = Vec::with_capacity(count * 4);
    for _ in 0..count {
        buf.extend_from_slice(&fill);
    }
    buf
}

fn pixel_at(frame: &[u8], frame_width: u32, x: u32, y: u32) -> [u8; 4] {
    let idx = (usize::try_from(y).expect("y fits")
        * usize::try_from(frame_width).expect("width fits")
        + usize::try_from(x).expect("x fits"))
        * 4;
    [frame[idx], frame[idx + 1], frame[idx + 2], frame[idx + 3]]
}

fn paint_rect(frame: &mut [u8], frame_width: u32, rect: PixelRect, color: [u8; 4]) {
    let stride = usize::try_from(frame_width).expect("width fits") * 4;
    let x0 = usize::try_from(rect.x).expect("x fits") * 4;
    let x1 = usize::try_from(rect.x + rect.width).expect("x1 fits") * 4;
    let y0 = usize::try_from(rect.y).expect("y fits");
    let y1 = usize::try_from(rect.y + rect.height).expect("y1 fits");
    for y in y0..y1 {
        let row = &mut frame[y * stride + x0..y * stride + x1];
        for px in row.as_chunks_mut::<4>().0 {
            *px = color;
        }
    }
}

fn lrect(x: i32, y: i32, width: i32, height: i32) -> LogicalRect {
    LogicalRect {
        x,
        y,
        width,
        height,
    }
}

fn paint_logical_canary(frame: &mut [u8], display: &DisplaySpec, rect: LogicalRect) {
    let exact = logical_to_frame_rect(rect, display, 0)
        .expect("valid display")
        .expect("rect overlaps display");
    paint_rect(frame, display.frame_width, exact, CANARY_RGBA);
}

fn count_color(frame: &[u8], color: [u8; 4]) -> u64 {
    frame
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|px| **px == color)
        .count()
        .try_into()
        .expect("count fits u64")
}

fn rect_contains(rect: PixelRect, x: u32, y: u32) -> bool {
    x >= rect.x && x < rect.x + rect.width && y >= rect.y && y < rect.y + rect.height
}

fn secondary_150_display() -> DisplaySpec {
    DisplaySpec {
        id: 2,
        origin_x: -400,
        origin_y: 0,
        logical_width: 400,
        logical_height: 300,
        scale_percent: 150,
        frame_width: 600,
        frame_height: 450,
    }
}

fn small_display() -> DisplaySpec {
    DisplaySpec {
        id: 1,
        origin_x: 0,
        origin_y: 0,
        logical_width: 64,
        logical_height: 48,
        scale_percent: 100,
        frame_width: 64,
        frame_height: 48,
    }
}

fn benign_window(rect: LogicalRect) -> WindowMetadata {
    WindowMetadata {
        process_name: "notepad.exe".to_owned(),
        window_class: "Notepad".to_owned(),
        title: "notes.txt - Notepad".to_owned(),
        rect,
        is_focused: true,
        is_elevated: false,
        is_visible: true,
        controls: Vec::new(),
    }
}

fn logical_center_in_rect(px: u32, py: u32, display: &DisplaySpec, rect: LogicalRect) -> bool {
    let scale = i128::from(display.scale_percent);
    let rx0 = i128::from(rect.x) - i128::from(display.origin_x);
    let rx1 = rx0 + i128::from(rect.width);
    let ry0 = i128::from(rect.y) - i128::from(display.origin_y);
    let ry1 = ry0 + i128::from(rect.height);

    let cx = (2 * i128::from(px) + 1) * 100;
    let cy = (2 * i128::from(py) + 1) * 100;

    2 * scale * rx0 <= cx && cx < 2 * scale * rx1 && 2 * scale * ry0 <= cy && cy < 2 * scale * ry1
}

#[test]
fn secondary_monitor_negative_origin_150_dpi_zero_canary_leak() {
    let display = secondary_150_display();
    let vault_rect = lrect(-361, 21, 111, 61);
    let password_ctrl_rect = lrect(-175, 95, 83, 23);

    let vault_window = WindowMetadata {
        process_name: "1Password.exe".to_owned(),
        window_class: "VaultWindow".to_owned(),
        title: "Personal Vault".to_owned(),
        rect: vault_rect,
        is_focused: false,
        is_elevated: false,
        is_visible: true,
        controls: Vec::new(),
    };
    let mut editor_window = benign_window(lrect(-200, 40, 180, 220));
    editor_window.controls.push(ControlRect {
        rect: password_ctrl_rect,
        is_password: true,
        is_secret: false,
    });

    let scene = SceneMetadata {
        display,
        windows: vec![vault_window, editor_window],
        metadata_complete: true,
    };

    let mut frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
    paint_logical_canary(&mut frame, &display, vault_rect);
    paint_logical_canary(&mut frame, &display, password_ctrl_rect);

    let receipt = redact_frame(&mut frame, &scene, DEFAULT_MARGIN_PX)
        .expect("redaction on 150% secondary monitor should succeed");

    assert!(!receipt.fail_closed_full_frame);
    assert_eq!(receipt.masked_region_count, 2);
    assert_eq!(
        receipt.reasons,
        vec![
            RedactReason::SensitiveProcess,
            RedactReason::PasswordControl
        ]
    );
    assert_eq!(count_color(&frame, CANARY_RGBA), 0);
    assert_eq!(
        receipt.masked_pixel_count,
        count_color(&frame, DEFAULT_MASK_RGBA)
    );

    for y in 0..display.frame_height {
        for x in 0..display.frame_width {
            let masked = receipt
                .regions
                .iter()
                .any(|region| rect_contains(region.rect, x, y));
            let expected = if masked { DEFAULT_MASK_RGBA } else { BG_RGBA };
            assert_eq!(pixel_at(&frame, display.frame_width, x, y), expected);
        }
    }
}

#[test]
fn full_hd_negative_origin_150_dpi_plan_projection() {
    let display = DisplaySpec {
        id: 2,
        origin_x: -1920,
        origin_y: 0,
        logical_width: 1920,
        logical_height: 1080,
        scale_percent: 150,
        frame_width: 2880,
        frame_height: 1620,
    };
    let vault_rect = LogicalRect {
        x: -1801,
        y: 101,
        width: 401,
        height: 201,
    };
    let mut editor = benign_window(LogicalRect {
        x: -1000,
        y: 200,
        width: 800,
        height: 600,
    });
    editor.controls.push(ControlRect {
        rect: LogicalRect {
            x: -851,
            y: 351,
            width: 201,
            height: 31,
        },
        is_password: true,
        is_secret: false,
    });

    let scene = SceneMetadata {
        display,
        windows: vec![
            WindowMetadata {
                process_name: "KeePassXC.exe".to_owned(),
                window_class: "QWidget_KeePassXC".to_owned(),
                title: "Database".to_owned(),
                rect: vault_rect,
                is_focused: false,
                is_elevated: false,
                is_visible: true,
                controls: Vec::new(),
            },
            editor,
        ],
        metadata_complete: true,
    };

    let plan = plan_redactions(&scene, DEFAULT_MARGIN_PX);
    assert!(!plan.fail_closed_full_frame);
    assert_eq!(plan.regions.len(), 2);
    // (-1801 - (-1920)) = 119 -> floor(119 * 150 / 100) = 178; -2 margin => 176
    // (119 + 401) = 520 -> ceil(520 * 150 / 100) = 780; +2 margin => 782 (width 606)
    assert_eq!(
        plan.regions[0].rect,
        PixelRect {
            x: 176,
            y: 149,
            width: 606,
            height: 306,
        }
    );
    assert_eq!(plan.regions[0].reason, RedactReason::SensitiveProcess);
    // (-851 - (-1920)) = 1069 -> floor(1069 * 1.5) = 1603; -2 => 1601
    // (1069 + 201) = 1270 -> ceil(1270 * 1.5) = 1905; +2 => 1907 (width 306)
    assert_eq!(
        plan.regions[1].rect,
        PixelRect {
            x: 1601,
            y: 524,
            width: 306,
            height: 51,
        }
    );
    assert_eq!(plan.regions[1].reason, RedactReason::PasswordControl);
}

#[test]
fn fail_closed_missing_metadata_and_empty_windows_blackout_frame() {
    let display = small_display();
    let total_px = u64::from(display.frame_width) * u64::from(display.frame_height);

    let incomplete_scene = SceneMetadata {
        display,
        windows: vec![benign_window(LogicalRect {
            x: 4,
            y: 4,
            width: 20,
            height: 20,
        })],
        metadata_complete: false,
    };
    let mut frame_a = make_frame(display.frame_width, display.frame_height, CANARY_RGBA);
    let receipt_a = redact_frame(&mut frame_a, &incomplete_scene, DEFAULT_MARGIN_PX)
        .expect("incomplete metadata fails closed");
    assert!(receipt_a.fail_closed_full_frame);
    assert_eq!(receipt_a.reasons, vec![RedactReason::MissingMetadata]);
    assert_eq!(receipt_a.masked_pixel_count, total_px);
    assert_eq!(count_color(&frame_a, CANARY_RGBA), 0);
    assert_eq!(count_color(&frame_a, DEFAULT_MASK_RGBA), total_px);

    let empty_windows_scene = SceneMetadata {
        display,
        windows: Vec::new(),
        metadata_complete: true,
    };
    let mut frame_b = make_frame(display.frame_width, display.frame_height, CANARY_RGBA);
    let receipt_b = redact_frame(&mut frame_b, &empty_windows_scene, DEFAULT_MARGIN_PX)
        .expect("empty window list fails closed");
    assert!(receipt_b.fail_closed_full_frame);
    assert_eq!(receipt_b.reasons, vec![RedactReason::MissingMetadata]);
    assert_eq!(receipt_b.masked_pixel_count, total_px);
    assert_eq!(count_color(&frame_b, CANARY_RGBA), 0);
    assert_eq!(count_color(&frame_b, DEFAULT_MASK_RGBA), total_px);
}

#[test]
fn fail_closed_no_visible_focused_window_blacks_out_frame() {
    let display = small_display();
    let total_px = u64::from(display.frame_width) * u64::from(display.frame_height);
    let rect = LogicalRect {
        x: 5,
        y: 5,
        width: 30,
        height: 20,
    };

    let cases = [
        vec![WindowMetadata {
            is_focused: false,
            is_visible: true,
            ..benign_window(rect)
        }],
        vec![
            WindowMetadata {
                is_focused: true,
                is_visible: false,
                ..benign_window(rect)
            },
            WindowMetadata {
                is_focused: false,
                is_visible: true,
                ..benign_window(rect)
            },
        ],
    ];

    for windows in cases {
        let scene = SceneMetadata {
            display,
            windows,
            metadata_complete: true,
        };
        let mut frame = make_frame(display.frame_width, display.frame_height, CANARY_RGBA);
        let receipt = redact_frame(&mut frame, &scene, DEFAULT_MARGIN_PX)
            .expect("unfocused scene fails closed");
        assert!(receipt.fail_closed_full_frame);
        assert_eq!(receipt.reasons, vec![RedactReason::NoFocusedWindow]);
        assert_eq!(count_color(&frame, CANARY_RGBA), 0);
        assert_eq!(count_color(&frame, DEFAULT_MASK_RGBA), total_px);
    }
}

#[test]
fn fail_closed_invalid_scale_percent_blacks_out_frame() {
    for bad_scale in [0_u32, 999_u32] {
        let display = DisplaySpec {
            scale_percent: bad_scale,
            ..small_display()
        };
        let total_px = u64::from(display.frame_width) * u64::from(display.frame_height);
        let scene = SceneMetadata {
            display,
            windows: vec![benign_window(LogicalRect {
                x: 4,
                y: 4,
                width: 24,
                height: 24,
            })],
            metadata_complete: true,
        };

        let plan = plan_redactions(&scene, DEFAULT_MARGIN_PX);
        assert!(plan.fail_closed_full_frame);
        assert_eq!(plan.reasons, vec![RedactReason::InvalidDisplayGeometry]);

        let mut frame = make_frame(display.frame_width, display.frame_height, CANARY_RGBA);
        let receipt = redact_frame(&mut frame, &scene, DEFAULT_MARGIN_PX)
            .expect("invalid scale fails closed");
        assert!(receipt.fail_closed_full_frame);
        assert_eq!(receipt.reasons, vec![RedactReason::InvalidDisplayGeometry]);
        assert_eq!(count_color(&frame, CANARY_RGBA), 0);
        assert_eq!(count_color(&frame, DEFAULT_MASK_RGBA), total_px);
    }
}

#[test]
fn sensitive_password_managers_masked_with_zero_canary_leak() {
    let display = small_display();
    let rect = LogicalRect {
        x: 10,
        y: 8,
        width: 24,
        height: 16,
    };
    let managers = [
        "1Password.exe",
        "KeePassXC.exe",
        "Bitwarden.exe",
        "CredentialUIBroker.exe",
        "consent.exe",
    ];

    for exe in managers {
        assert!(is_sensitive_process(exe));
        let scene = SceneMetadata {
            display,
            windows: vec![WindowMetadata {
                process_name: exe.to_owned(),
                window_class: "GenericClass".to_owned(),
                title: "Main Window".to_owned(),
                rect,
                is_focused: true,
                is_elevated: false,
                is_visible: true,
                controls: Vec::new(),
            }],
            metadata_complete: true,
        };

        let mut frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
        let exact = logical_to_frame_rect(rect, &display, 0)
            .expect("valid")
            .expect("visible");
        paint_rect(&mut frame, display.frame_width, exact, CANARY_RGBA);

        let receipt = redact_frame(&mut frame, &scene, DEFAULT_MARGIN_PX).expect("redacts ok");
        assert!(!receipt.fail_closed_full_frame);
        assert_eq!(receipt.reasons, vec![RedactReason::SensitiveProcess]);
        assert_eq!(count_color(&frame, CANARY_RGBA), 0);

        let receipt_json = serde_json::to_string(&receipt)
            .expect("receipt serializes")
            .to_ascii_lowercase();
        let stem = exe.trim_end_matches(".exe").to_ascii_lowercase();
        assert!(!receipt_json.contains(&stem));
    }
}

#[test]
fn sensitive_window_classes_and_elevated_window_masked() {
    let display = small_display();
    let rect = LogicalRect {
        x: 12,
        y: 10,
        width: 20,
        height: 14,
    };
    let exact = logical_to_frame_rect(rect, &display, 0)
        .expect("valid")
        .expect("visible");

    for class_name in ["Credential Dialog Xaml Host", "CredDialog"] {
        let scene = SceneMetadata {
            display,
            windows: vec![WindowMetadata {
                window_class: class_name.to_owned(),
                ..benign_window(rect)
            }],
            metadata_complete: true,
        };
        let mut frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
        paint_rect(&mut frame, display.frame_width, exact, CANARY_RGBA);

        let receipt = redact_frame(&mut frame, &scene, DEFAULT_MARGIN_PX).expect("redacts ok");
        assert!(!receipt.fail_closed_full_frame);
        assert_eq!(receipt.reasons, vec![RedactReason::SensitiveWindowClass]);
        assert_eq!(count_color(&frame, CANARY_RGBA), 0);
        let json = serde_json::to_string(&receipt).expect("serializes");
        assert!(!json.contains(class_name));
    }

    let elevated_scene = SceneMetadata {
        display,
        windows: vec![WindowMetadata {
            is_elevated: true,
            ..benign_window(rect)
        }],
        metadata_complete: true,
    };
    let mut frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
    paint_rect(&mut frame, display.frame_width, exact, CANARY_RGBA);
    let receipt = redact_frame(&mut frame, &elevated_scene, DEFAULT_MARGIN_PX).expect("redacts ok");
    assert!(!receipt.fail_closed_full_frame);
    assert_eq!(receipt.reasons, vec![RedactReason::ElevatedWindow]);
    assert_eq!(count_color(&frame, CANARY_RGBA), 0);
}

#[test]
fn sensitive_titles_multilingual_masked_and_receipt_is_title_free() {
    let display = small_display();
    let rect = LogicalRect {
        x: 8,
        y: 8,
        width: 28,
        height: 18,
    };
    let exact = logical_to_frame_rect(rect, &display, 0)
        .expect("valid")
        .expect("visible");
    let cases = [
        ("Bank Checkout", "Checkout"),
        ("Sign In", "Sign In"),
        ("पासवर्ड सेटिंग्स", "पासवर्ड"),
        ("भुगतान", "भुगतान"),
    ];

    for (title, leak_token) in cases {
        let scene = SceneMetadata {
            display,
            windows: vec![WindowMetadata {
                process_name: "chrome.exe".to_owned(),
                window_class: "Chrome_WidgetWin_1".to_owned(),
                title: title.to_owned(),
                rect,
                is_focused: true,
                is_elevated: false,
                is_visible: true,
                controls: Vec::new(),
            }],
            metadata_complete: true,
        };
        let mut frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
        paint_rect(&mut frame, display.frame_width, exact, CANARY_RGBA);

        let receipt = redact_frame(&mut frame, &scene, DEFAULT_MARGIN_PX).expect("redacts ok");
        assert!(!receipt.fail_closed_full_frame);
        assert_eq!(receipt.reasons, vec![RedactReason::SensitiveTitle]);
        assert_eq!(count_color(&frame, CANARY_RGBA), 0);

        let json = serde_json::to_string(&receipt).expect("serializes");
        assert!(!json.contains(title));
        assert!(!json.contains(leak_token));
        assert!(!json.contains("chrome.exe"));
        assert!(!json.contains("Chrome_WidgetWin_1"));
    }
}

#[test]
fn inspectable_window_masks_only_password_and_secret_controls() {
    let display = small_display();
    let pass_rect = lrect(8, 8, 12, 6);
    let secret_rect = lrect(34, 8, 12, 6);
    let benign_ctrl_rect = lrect(8, 28, 30, 8);

    let browser = WindowMetadata {
        process_name: "chrome.exe".to_owned(),
        window_class: "Chrome_WidgetWin_1".to_owned(),
        title: "Workspace Docs".to_owned(),
        rect: lrect(2, 2, 60, 44),
        is_focused: true,
        is_elevated: false,
        is_visible: true,
        controls: vec![
            ControlRect {
                rect: pass_rect,
                is_password: true,
                is_secret: false,
            },
            ControlRect {
                rect: secret_rect,
                is_password: false,
                is_secret: true,
            },
            ControlRect {
                rect: benign_ctrl_rect,
                is_password: false,
                is_secret: false,
            },
        ],
    };

    let scene = SceneMetadata {
        display,
        windows: vec![browser],
        metadata_complete: true,
    };
    let mut frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
    paint_logical_canary(&mut frame, &display, pass_rect);
    paint_logical_canary(&mut frame, &display, secret_rect);

    let receipt = redact_frame(&mut frame, &scene, 1).expect("redacts ok");
    assert!(!receipt.fail_closed_full_frame);
    assert_eq!(receipt.masked_region_count, 2);
    assert_eq!(
        receipt.reasons,
        vec![RedactReason::PasswordControl, RedactReason::SecretControl]
    );
    assert_eq!(count_color(&frame, CANARY_RGBA), 0);

    let benign_px = logical_to_frame_rect(benign_ctrl_rect, &display, 0)
        .expect("valid")
        .expect("visible");
    for y in benign_px.y..benign_px.y + benign_px.height {
        for x in benign_px.x..benign_px.x + benign_px.width {
            assert_eq!(pixel_at(&frame, display.frame_width, x, y), BG_RGBA);
        }
    }
    let total_px = u64::from(display.frame_width) * u64::from(display.frame_height);
    assert_eq!(
        count_color(&frame, BG_RGBA),
        total_px - receipt.masked_pixel_count
    );
}

#[test]
fn overlapping_sensitive_windows_deduplicate_masked_pixel_count() {
    let display = small_display();
    let win_a = WindowMetadata {
        process_name: "1Password.exe".to_owned(),
        window_class: "VaultA".to_owned(),
        title: "Vault A".to_owned(),
        rect: LogicalRect {
            x: 8,
            y: 8,
            width: 20,
            height: 20,
        },
        is_focused: true,
        is_elevated: false,
        is_visible: true,
        controls: Vec::new(),
    };
    let win_b = WindowMetadata {
        process_name: "Bitwarden.exe".to_owned(),
        window_class: "VaultB".to_owned(),
        title: "Vault B".to_owned(),
        rect: LogicalRect {
            x: 18,
            y: 18,
            width: 20,
            height: 20,
        },
        is_focused: false,
        is_elevated: false,
        is_visible: true,
        controls: Vec::new(),
    };

    let scene = SceneMetadata {
        display,
        windows: vec![win_a, win_b],
        metadata_complete: true,
    };
    let mut frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
    let receipt = redact_frame(&mut frame, &scene, 0).expect("redacts ok");

    // 20*20 + 20*20 - 10*10 overlap = 700 unique pixels.
    assert!(!receipt.fail_closed_full_frame);
    assert_eq!(receipt.masked_region_count, 2);
    assert_eq!(receipt.masked_pixel_count, 700);
    assert_eq!(count_color(&frame, DEFAULT_MASK_RGBA), 700);
}

#[test]
fn buffer_length_mismatch_returns_error() {
    let display = small_display();
    let expected = usize::try_from(display.frame_width).expect("w")
        * usize::try_from(display.frame_height).expect("h")
        * 4;
    let scene = SceneMetadata {
        display,
        windows: vec![benign_window(LogicalRect {
            x: 0,
            y: 0,
            width: 30,
            height: 20,
        })],
        metadata_complete: true,
    };

    let mut truncated = vec![0xAA_u8; expected - 4];
    assert_eq!(
        redact_frame(&mut truncated, &scene, DEFAULT_MARGIN_PX),
        Err(RedactError::BufferLengthMismatch {
            expected,
            actual: expected - 4,
        })
    );

    let plan = plan_redactions(&scene, DEFAULT_MARGIN_PX);
    let mut oversized = vec![0xAA_u8; expected + 4];
    assert_eq!(
        apply_redaction_rgba(
            &mut oversized,
            display.frame_width,
            display.frame_height,
            &plan,
            DEFAULT_MASK_RGBA,
        ),
        Err(RedactError::BufferLengthMismatch {
            expected,
            actual: expected + 4,
        })
    );
}

#[test]
fn cli_plan_outputs_json_and_respects_fail_on_full_frame() {
    let dir = tempdir().expect("tempdir created");
    let bin = env!("CARGO_BIN_EXE_frame-redact");

    let normal_scene = SceneMetadata {
        display: small_display(),
        windows: vec![WindowMetadata {
            process_name: "1Password.exe".to_owned(),
            ..benign_window(LogicalRect {
                x: 4,
                y: 4,
                width: 20,
                height: 16,
            })
        }],
        metadata_complete: true,
    };
    let normal_path = dir.path().join("scene.json");
    fs::write(
        &normal_path,
        serde_json::to_string_pretty(&normal_scene).expect("serialize scene"),
    )
    .expect("write scene");

    let out_ok = Command::new(bin)
        .args(["plan", normal_path.to_str().expect("utf8 path")])
        .output()
        .expect("run plan");
    assert_eq!(out_ok.status.code(), Some(0));
    let plan: RedactionPlan = serde_json::from_slice(&out_ok.stdout).expect("parse plan JSON");
    assert!(!plan.fail_closed_full_frame);
    assert_ne!(plan.regions, Vec::new());
    assert_eq!(plan.reasons, vec![RedactReason::SensitiveProcess]);

    let missing_scene = SceneMetadata {
        metadata_complete: false,
        ..normal_scene
    };
    let missing_path = dir.path().join("missing-meta.json");
    fs::write(
        &missing_path,
        serde_json::to_string_pretty(&missing_scene).expect("serialize missing scene"),
    )
    .expect("write missing scene");

    let out_fail = Command::new(bin)
        .args([
            "plan",
            missing_path.to_str().expect("utf8 path"),
            "--fail-on-full-frame",
        ])
        .output()
        .expect("run plan --fail-on-full-frame");
    assert_eq!(out_fail.status.code(), Some(1));
    let fail_plan: RedactionPlan =
        serde_json::from_slice(&out_fail.stdout).expect("parse fail-closed plan JSON");
    assert!(fail_plan.fail_closed_full_frame);
    assert_eq!(fail_plan.reasons, vec![RedactReason::MissingMetadata]);
}

#[test]
fn cli_redact_writes_redacted_rgba_and_title_free_receipt() {
    let dir = tempdir().expect("tempdir created");
    let bin = env!("CARGO_BIN_EXE_frame-redact");
    let display = secondary_150_display();
    let sensitive_rect = LogicalRect {
        x: -321,
        y: 31,
        width: 101,
        height: 51,
    };

    let scene = SceneMetadata {
        display,
        windows: vec![WindowMetadata {
            process_name: "chrome.exe".to_owned(),
            window_class: "Chrome_WidgetWin_1".to_owned(),
            title: "Confidential Bank Checkout".to_owned(),
            rect: sensitive_rect,
            is_focused: true,
            is_elevated: false,
            is_visible: true,
            controls: Vec::new(),
        }],
        metadata_complete: true,
    };

    let scene_path = dir.path().join("scene.json");
    let in_path = dir.path().join("in.rgba");
    let out_path = dir.path().join("out.rgba");
    fs::write(
        &scene_path,
        serde_json::to_string_pretty(&scene).expect("serialize scene"),
    )
    .expect("write scene");

    let mut raw_frame = make_frame(display.frame_width, display.frame_height, BG_RGBA);
    let exact = logical_to_frame_rect(sensitive_rect, &display, 0)
        .expect("valid")
        .expect("visible");
    paint_rect(&mut raw_frame, display.frame_width, exact, CANARY_RGBA);
    fs::write(&in_path, &raw_frame).expect("write input rgba");

    let output = Command::new(bin)
        .args([
            "redact",
            "--scene",
            scene_path.to_str().expect("utf8"),
            "--in",
            in_path.to_str().expect("utf8"),
            "--out",
            out_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run redact");
    assert_eq!(output.status.code(), Some(0));

    let redacted_bytes = fs::read(&out_path).expect("read output rgba");
    assert_eq!(redacted_bytes.len(), raw_frame.len());
    assert_eq!(count_color(&redacted_bytes, CANARY_RGBA), 0);
    assert!(count_color(&redacted_bytes, BG_RGBA) > 0);

    let stdout_text = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(!stdout_text.contains("Confidential Bank Checkout"));
    assert!(!stdout_text.contains("chrome.exe"));

    let receipt: RedactionReceipt = serde_json::from_str(&stdout_text).expect("parse receipt JSON");
    assert!(!receipt.fail_closed_full_frame);
    assert_eq!(receipt.reasons, vec![RedactReason::SensitiveTitle]);
    assert_eq!(
        receipt.masked_pixel_count,
        count_color(&redacted_bytes, DEFAULT_MASK_RGBA)
    );
}

#[test]
fn cli_invalid_args_exits_with_code_2() {
    let bin = env!("CARGO_BIN_EXE_frame-redact");
    let invalid_invocations: &[&[&str]] = &[
        &[],
        &["bogus-subcommand"],
        &["plan"],
        &["plan", "scene.json", "--margin", "not-a-number"],
        &["redact", "--scene", "scene.json", "--in", "in.rgba"],
    ];

    for args in invalid_invocations {
        let output = Command::new(bin)
            .args(*args)
            .output()
            .expect("invoke binary");
        assert_eq!(output.status.code(), Some(2));
        assert_ne!(output.stderr, Vec::<u8>::new());
    }
}

proptest! {
    #[test]
    fn mixed_dpi_negative_origin_covers_every_logical_center_pixel(
        origin_x in -3840_i32..=3840,
        origin_y in -3840_i32..=3840,
        scale_percent in prop::sample::select(vec![100_u32, 125, 150, 175, 200, 250]),
        logical_width in 16_u32..=48,
        logical_height in 16_u32..=48,
        rel_x in -12_i32..=44,
        rel_y in -12_i32..=44,
        rect_w in 1_i32..=48,
        rect_h in 1_i32..=48,
        margin_px in 0_u32..=4,
    ) {
        let frame_width = (logical_width * scale_percent).div_ceil(100);
        let frame_height = (logical_height * scale_percent).div_ceil(100);
        let display = DisplaySpec {
            id: 2,
            origin_x,
            origin_y,
            logical_width,
            logical_height,
            scale_percent,
            frame_width,
            frame_height,
        };
        let rect = LogicalRect {
            x: origin_x + rel_x,
            y: origin_y + rel_y,
            width: rect_w,
            height: rect_h,
        };

        let projected = logical_to_frame_rect(rect, &display, margin_px)
            .expect("valid display geometry");

        if let Some(pr) = projected {
            prop_assert!(pr.x + pr.width <= frame_width);
            prop_assert!(pr.y + pr.height <= frame_height);
        }

        for py in 0..frame_height {
            for px in 0..frame_width {
                if logical_center_in_rect(px, py, &display, rect) {
                    let Some(pr) = projected else {
                        prop_assert!(false, "interior pixel ({px}, {py}) unmasked: projected None");
                        unreachable!();
                    };
                    prop_assert!(
                        rect_contains(pr, px, py),
                        "interior pixel ({px}, {py}) outside projected rect {pr:?}",
                    );
                }
            }
        }
    }

    #[test]
    fn geometry_and_planner_never_panic_for_arbitrary_integers(
        origin_x in any::<i32>(),
        origin_y in any::<i32>(),
        logical_width in any::<u32>(),
        logical_height in any::<u32>(),
        scale_percent in any::<u32>(),
        frame_width in any::<u32>(),
        frame_height in any::<u32>(),
        rect_x in any::<i32>(),
        rect_y in any::<i32>(),
        rect_w in any::<i32>(),
        rect_h in any::<i32>(),
        margin_px in any::<u32>(),
        flags in any::<u8>(),
    ) {
        let display = DisplaySpec {
            id: 0,
            origin_x,
            origin_y,
            logical_width,
            logical_height,
            scale_percent,
            frame_width,
            frame_height,
        };
        let rect = LogicalRect {
            x: rect_x,
            y: rect_y,
            width: rect_w,
            height: rect_h,
        };

        let _ = logical_to_frame_rect(rect, &display, margin_px);

        let scene = SceneMetadata {
            display,
            windows: vec![WindowMetadata {
                process_name: if flags & 1 != 0 {
                    "1Password.exe".to_owned()
                } else {
                    "notepad.exe".to_owned()
                },
                window_class: "TestClass".to_owned(),
                title: "Document".to_owned(),
                rect,
                is_focused: flags & 2 != 0,
                is_elevated: flags & 4 != 0,
                is_visible: flags & 8 != 0,
                controls: vec![ControlRect {
                    rect,
                    is_password: flags & 16 != 0,
                    is_secret: flags & 32 != 0,
                }],
            }],
            metadata_complete: flags & 64 != 0,
        };

        let plan = plan_redactions(&scene, margin_px);
        let invalid_display = !(MIN_SCALE_PERCENT..=MAX_SCALE_PERCENT).contains(&scale_percent)
            || frame_width == 0
            || frame_height == 0
            || logical_width == 0
            || logical_height == 0;
        if invalid_display {
            prop_assert!(plan.fail_closed_full_frame);
            prop_assert_eq!(plan.reasons, vec![RedactReason::InvalidDisplayGeometry]);
        }
        for region in &plan.regions {
            prop_assert!(region.rect.x.saturating_add(region.rect.width) <= frame_width);
            prop_assert!(region.rect.y.saturating_add(region.rect.height) <= frame_height);
        }
    }
}
