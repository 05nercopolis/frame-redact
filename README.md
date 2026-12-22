# frame-redact

[![CI](https://github.com/05nercopolis/frame-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/05nercopolis/frame-redact/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Fail-closed, multi-monitor, `DPI`-aware screen and credential redaction engine for desktop and multimodal AI agents in pure safe Rust (`unsafe_code = "deny"`).

`frame-redact` masks password managers, UAC/elevated dialogs, credential prompts, sensitive window titles, and `is_password`/`is_secret` UI controls out of captured `RGBA8` frames before screenshots leave a host or reach a vision model.

## Why Naive Window-Rect Cropping Fails Open

Desktop screenshot pipelines routinely leak credentials on real Windows workstations for three structural reasons:

1. **Negative virtual-desktop origins:** Secondary monitors placed left of or above the primary display report negative logical coordinates (for example `origin_x = -1920`). Subtracting `0` instead of the display origin shifts masks off the frame or clamps them to `x = 0`, leaving the sensitive window exposed.
2. **Fractional mixed-`DPI` rounding drift:** At `125%`, `150%`, `175%`, or `250%` scaling, truncating integer division or floating-point rounding shaves 1–2 edge pixels off logical rectangles, and ClearType/anti-aliasing bleeds glyphs beyond nominal control bounds.
3. **Fail-open metadata gaps:** When UI automation times out, returns an empty window list, loses foreground focus during a UAC/secure-desktop transition, or reports corrupt display scaling, a naive redactor masks nothing and transmits the raw frame.

## Architecture Overview

`frame-redact` separates coordinate projection, fail-closed policy evaluation, and pixel redaction into three pure safe Rust modules:

- **`geometry`** — Projects virtual-desktop `LogicalRect` coordinates into physical capture-frame `PixelRect` coordinates using exact `i64` integer `scale_percent` arithmetic with outward Euclidean rounding (`div_euclid` on leading edges, ceiling division on trailing edges) plus a configurable physical bleed margin (`DEFAULT_MARGIN_PX = 2`), clamped to `[0, frame_width) × [0, frame_height)`.
- **`policy`** — Evaluates `SceneMetadata` fail-closed. Whole-window masking triggers on elevated windows (`is_elevated`), known password managers and credential hosts (path- and `.exe`-stripped), sensitive window classes, and word-bounded multilingual titles (including English and Hindi Devanagari). Non-sensitive visible windows are inspected per control to mask only `is_password` and `is_secret` rectangles.
- **`redactor`** — Applies planned masks in-place to `RGBA8` buffers (`DEFAULT_MASK_RGBA = [0x00, 0x00, 0x00, 0xFF]`) and emits title-free JSON `RedactionReceipt` records containing exact sweep-line deduplicated `masked_pixel_count` values, pixel rectangles, and enum `RedactReason` codes—never window titles, process names, or window classes.

## Fail-Closed Conditions

When any condition below triggers, `plan_redactions` sets `fail_closed_full_frame = true` and `redact_frame` overwrites **every pixel** in the `RGBA8` buffer with `DEFAULT_MASK_RGBA`:

| Condition | `fail_closed_full_frame` | `RedactReason` | Frame Outcome |
|---|---|---|---|
| `scale_percent` outside `50..=800`, or any logical/frame dimension is `0` | `true` | `invalid_display_geometry` | Full-frame blackout (or `InvalidDisplaySpec` if frame width/height is `0`) |
| `metadata_complete == false` | `true` | `missing_metadata` | Full-frame blackout |
| `windows` is empty | `true` | `missing_metadata` | Full-frame blackout |
| No window satisfies `is_visible && is_focused` | `true` | `no_focused_window` | Full-frame blackout |

### Targeted Region Triggers

When scene metadata is complete and valid, visible windows and controls are masked selectively:

| Scope | Trigger | `RedactReason` |
|---|---|---|
| Full window | `is_elevated == true` | `elevated_window` |
| Full window | Sensitive process (`1Password.exe`, `KeePassXC.exe`, `Bitwarden.exe`, `CredentialUIBroker.exe`, `consent.exe`, etc.) | `sensitive_process` |
| Full window | Sensitive window class (`Credential Dialog Xaml Host`, `CredDialog`, `SecurityDialog`, etc.) | `sensitive_window_class` |
| Full window | Word-bounded sensitive title (`Password`, `Sign In`, `2FA`, `Bank Checkout`, `पासवर्ड`, `ओटीपी`, `भुगतान`, etc.) | `sensitive_title` |
| Control rect only | `ControlRect { is_password: true, .. }` inside an otherwise benign window | `password_control` |
| Control rect only | `ControlRect { is_secret: true, .. }` inside an otherwise benign window | `secret_control` |

## CLI Quick Start

Build the CLI binary:

```bash
cargo build --release
```

### 1. Plan redactions from a scene snapshot (`plan`)

```bash
frame-redact plan scene.json --margin 2
```

Exit non-zero (`1`) in CI or capture hooks whenever the scene triggers a fail-closed full-frame blackout:

```bash
frame-redact plan scene.json --fail-on-full-frame
```

Exit codes: `0` on success, `1` when `--fail-on-full-frame` triggers on a fail-closed blackout, `2` on invalid arguments, malformed JSON, or I/O/buffer errors.

### 2. Redact a raw `RGBA8` frame buffer (`redact`)

```bash
frame-redact redact \
  --scene scene.json \
  --in capture.rgba \
  --out redacted.rgba \
  --margin 2
```

Writes the redacted `RGBA8` bytes to `redacted.rgba` and prints a title-free `RedactionReceipt` JSON document to stdout.

<details>
<summary>Example <code>scene.json</code> (negative-origin 150% DPI secondary monitor)</summary>

```json
{
  "display": {
    "id": 2,
    "origin_x": -1920,
    "origin_y": 0,
    "logical_width": 1920,
    "logical_height": 1080,
    "scale_percent": 150,
    "frame_width": 2880,
    "frame_height": 1620
  },
  "metadata_complete": true,
  "windows": [
    {
      "process_name": "1Password.exe",
      "window_class": "VaultWindow",
      "title": "Personal Vault",
      "rect": { "x": -1800, "y": 100, "width": 400, "height": 240 },
      "is_focused": false,
      "is_elevated": false,
      "is_visible": true,
      "controls": []
    },
    {
      "process_name": "notepad.exe",
      "window_class": "Notepad",
      "title": "notes.txt - Notepad",
      "rect": { "x": -1100, "y": 120, "width": 800, "height": 600 },
      "is_focused": true,
      "is_elevated": false,
      "is_visible": true,
      "controls": [
        {
          "rect": { "x": -960, "y": 260, "width": 240, "height": 32 },
          "is_password": true,
          "is_secret": false
        }
      ]
    }
  ]
}
```

</details>

## Rust Library Example

```rust
use frame_redact::{
    ControlRect, DEFAULT_MARGIN_PX, DisplaySpec, LogicalRect, SceneMetadata, WindowMetadata,
    redact_frame,
};

fn main() -> Result<(), frame_redact::RedactError> {
    let display = DisplaySpec {
        id: 2,
        origin_x: -400,
        origin_y: 0,
        logical_width: 400,
        logical_height: 300,
        scale_percent: 150,
        frame_width: 600,
        frame_height: 450,
    };

    let scene = SceneMetadata {
        display,
        metadata_complete: true,
        windows: vec![WindowMetadata {
            process_name: "chrome.exe".to_owned(),
            window_class: "Chrome_WidgetWin_1".to_owned(),
            title: "Workspace Settings".to_owned(),
            rect: LogicalRect {
                x: -360,
                y: 20,
                width: 320,
                height: 240,
            },
            is_focused: true,
            is_elevated: false,
            is_visible: true,
            controls: vec![ControlRect {
                rect: LogicalRect {
                    x: -300,
                    y: 90,
                    width: 160,
                    height: 24,
                },
                is_password: true,
                is_secret: false,
            }],
        }],
    };

    let mut rgba = vec![0xFF_u8; (display.frame_width * display.frame_height * 4) as usize];
    let receipt = redact_frame(&mut rgba, &scene, DEFAULT_MARGIN_PX)?;
    println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
    Ok(())
}
```

## Verification

Run formatting, strict Clippy (`-D warnings` including `clippy::pedantic`), unit tests, canary-leak and mixed-`DPI` `proptest` integration tests, CLI smoke tests, and doc tests:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
```

## Security & License

- Vulnerability reporting and STRIDE threat model: [`SECURITY.md`](SECURITY.md)
- Licensed under the MIT License: [`LICENSE`](LICENSE)
