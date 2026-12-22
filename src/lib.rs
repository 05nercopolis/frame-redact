//! Fail-closed, multi-monitor, `DPI`-aware screen and credential redaction engine for desktop
//! and multimodal AI agents in pure safe Rust (`unsafe_code = "deny"`).
//!
//! Prevents accidental credential, password-field, UAC/elevated-dialog, and multi-monitor
//! coordinate-offset leakage before screenshots leave a host:
//! 1. [`geometry`]: Exact integer `scale_percent` outward-rounded projection from virtual-desktop
//!    logical coordinates (including negative monitor origins and `125%`/`150%`/`200%` `DPI`)
//!    into capture-frame pixels with configurable anti-aliasing bleed margins.
//! 2. [`policy`]: Fail-closed scene evaluator blacking out the entire frame on missing metadata,
//!    unfocused/unknown foreground windows, or invalid display geometry, while masking sensitive
//!    processes, window classes, titles, elevated dialogs, and `is_password`/`is_secret` controls.
//! 3. [`redactor`]: Zero-unsafe `RGBA8` frame buffer redactor producing title-free JSON audit
//!    receipts with exact deduplicated masked-pixel counts.

pub mod geometry;
pub mod policy;
pub mod redactor;

use thiserror::Error;

pub use geometry::{
    DEFAULT_MARGIN_PX, DisplaySpec, LogicalRect, MAX_SCALE_PERCENT, MIN_SCALE_PERCENT, PixelRect,
    logical_to_frame_rect,
};
pub use policy::{
    ControlRect, RedactReason, RedactionPlan, RedactionRegion, SceneMetadata, WindowMetadata,
    is_sensitive_process, is_sensitive_title, is_sensitive_window_class, plan_redactions,
};
pub use redactor::{DEFAULT_MASK_RGBA, RedactionReceipt, apply_redaction_rgba, redact_frame};

/// Errors returned during display-geometry validation or `RGBA8` buffer redaction.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RedactError {
    #[error("invalid display specification: {0}")]
    InvalidDisplaySpec(&'static str),
    #[error("RGBA8 frame buffer length mismatch: expected {expected} bytes, got {actual}")]
    BufferLengthMismatch { expected: usize, actual: usize },
    #[error("frame dimensions overflow buffer byte size")]
    DimensionsOverflow,
}
