//! Fail-closed desktop scene evaluation and credential/secret redaction planning.

use serde::{Deserialize, Serialize};

use crate::geometry::{
    DisplaySpec, LogicalRect, PixelRect, logical_to_frame_rect, validate_display,
};

const SENSITIVE_PROCESSES: &[&str] = &[
    "1password",
    "bitwarden",
    "keepass",
    "keepassxc",
    "dashlane",
    "lastpass",
    "enpass",
    "roboform",
    "nordpass",
    "protonpass",
    "credentialuibroker",
    "consent",
    "authhost",
    "mstsc",
    "vmconnect",
    "putty",
    "pageant",
];

const SENSITIVE_WINDOW_CLASSES: &[&str] = &[
    "Credential Dialog Xaml Host",
    "CredDialog",
    "SecurityDialog",
    "KeePassWindow",
    "QWidget_KeePassXC",
];

const SENSITIVE_TITLE_KEYWORDS: &[&str] = &[
    "password",
    "passkey",
    "sign in",
    "log in",
    "2fa",
    "authenticator",
    "seed phrase",
    "recovery key",
    "private key",
    "banking",
    "checkout",
    "payment",
    "पासवर्ड",
    "ओटीपी",
    "भुगतान",
];

/// Classification explaining why a frame or region was scheduled for redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactReason {
    MissingMetadata,
    NoFocusedWindow,
    InvalidDisplayGeometry,
    SensitiveProcess,
    SensitiveWindowClass,
    SensitiveTitle,
    PasswordControl,
    SecretControl,
    ElevatedWindow,
}

/// UI automation control bounds within a window that may contain credentials or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRect {
    pub rect: LogicalRect,
    pub is_password: bool,
    pub is_secret: bool,
}

/// Metadata describing a desktop window present in the captured scene.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMetadata {
    pub process_name: String,
    pub window_class: String,
    pub title: String,
    pub rect: LogicalRect,
    pub is_focused: bool,
    pub is_elevated: bool,
    pub is_visible: bool,
    #[serde(default)]
    pub controls: Vec<ControlRect>,
}

/// Complete scene snapshot combining target display geometry and enumerated windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneMetadata {
    pub display: DisplaySpec,
    pub windows: Vec<WindowMetadata>,
    #[serde(default)]
    pub metadata_complete: bool,
}

/// Projected capture-frame pixel region scheduled for redaction along with its trigger reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRegion {
    pub rect: PixelRect,
    pub reason: RedactReason,
}

/// Output plan specifying either a fail-closed full-frame blackout or targeted pixel regions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionPlan {
    pub fail_closed_full_frame: bool,
    pub regions: Vec<RedactionRegion>,
    pub reasons: Vec<RedactReason>,
}

/// Returns `true` if `exe` refers to a known password manager, credential broker, elevation host,
/// or remote-administration client after stripping directory prefixes and any `.exe` suffix.
#[must_use]
pub fn is_sensitive_process(exe: &str) -> bool {
    let trimmed = exe.trim();
    let file_name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let lower = file_name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    SENSITIVE_PROCESSES.contains(&stem)
}

/// Returns `true` if `class` matches a known credential or password-vault window class
/// (case-insensitive after trimming surrounding whitespace).
#[must_use]
pub fn is_sensitive_window_class(class: &str) -> bool {
    let trimmed = class.trim();
    SENSITIVE_WINDOW_CLASSES
        .iter()
        .any(|candidate| trimmed.eq_ignore_ascii_case(candidate))
}

/// Returns `true` for Devanagari combining marks (`U+0900..=U+0903`, matras, virama, nukta,
/// Vedic marks, and Devanagari Extended marks) so Hindi words keep intact word boundaries.
fn is_devanagari_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0900}'..='\u{0903}'
            | '\u{093A}'..='\u{093C}'
            | '\u{093E}'..='\u{094F}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}'
            | '\u{A8E0}'..='\u{A8F1}'
            | '\u{A8FF}'
    )
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || is_devanagari_mark(ch)
}

fn normalize_title(title: &str) -> String {
    let mut normalized = String::with_capacity(title.len());
    let mut prev_space = false;
    for ch in title.chars().flat_map(char::to_lowercase) {
        if ch.is_whitespace() {
            if !prev_space {
                normalized.push(' ');
                prev_space = true;
            }
        } else {
            normalized.push(ch);
            prev_space = false;
        }
    }
    normalized
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    let mut search_from = 0;
    while let Some(rel_idx) = haystack[search_from..].find(needle) {
        let start = search_from + rel_idx;
        let end = start + needle.len();
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|ch| !is_word_char(ch));
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|ch| !is_word_char(ch));
        if before_ok && after_ok {
            return true;
        }
        let Some(first_ch) = haystack[start..].chars().next() else {
            break;
        };
        search_from = start + first_ch.len_utf8();
    }
    false
}

/// Returns `true` if `title` contains a word-bounded credential, authentication, secret, or
/// payment keyword (case-insensitive, with Devanagari combining-mark awareness).
#[must_use]
pub fn is_sensitive_title(title: &str) -> bool {
    let normalized = normalize_title(title);
    SENSITIVE_TITLE_KEYWORDS
        .iter()
        .any(|keyword| contains_word_bounded(&normalized, keyword))
}

fn fail_closed_plan(display: &DisplaySpec, reason: RedactReason) -> RedactionPlan {
    let regions = if display.frame_width > 0 && display.frame_height > 0 {
        vec![RedactionRegion {
            rect: PixelRect {
                x: 0,
                y: 0,
                width: display.frame_width,
                height: display.frame_height,
            },
            reason,
        }]
    } else {
        Vec::new()
    };
    RedactionPlan {
        fail_closed_full_frame: true,
        regions,
        reasons: vec![reason],
    }
}

fn window_sensitivity_reason(window: &WindowMetadata) -> Option<RedactReason> {
    if window.is_elevated {
        Some(RedactReason::ElevatedWindow)
    } else if is_sensitive_process(&window.process_name) {
        Some(RedactReason::SensitiveProcess)
    } else if is_sensitive_window_class(&window.window_class) {
        Some(RedactReason::SensitiveWindowClass)
    } else if is_sensitive_title(&window.title) {
        Some(RedactReason::SensitiveTitle)
    } else {
        None
    }
}

fn push_unique_reason(reasons: &mut Vec<RedactReason>, reason: RedactReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

/// Evaluates `scene` under a fail-closed redaction policy and projects all sensitive windows or
/// controls into capture-frame pixel regions expanded by `margin_px`.
#[must_use]
pub fn plan_redactions(scene: &SceneMetadata, margin_px: u32) -> RedactionPlan {
    if validate_display(&scene.display).is_err() {
        return fail_closed_plan(&scene.display, RedactReason::InvalidDisplayGeometry);
    }
    if !scene.metadata_complete || scene.windows.is_empty() {
        return fail_closed_plan(&scene.display, RedactReason::MissingMetadata);
    }
    if !scene
        .windows
        .iter()
        .any(|window| window.is_visible && window.is_focused)
    {
        return fail_closed_plan(&scene.display, RedactReason::NoFocusedWindow);
    }

    let mut regions = Vec::new();
    let mut reasons = Vec::new();

    for window in scene.windows.iter().filter(|window| window.is_visible) {
        if let Some(reason) = window_sensitivity_reason(window) {
            if let Ok(Some(rect)) = logical_to_frame_rect(window.rect, &scene.display, margin_px) {
                regions.push(RedactionRegion { rect, reason });
                push_unique_reason(&mut reasons, reason);
            }
            continue;
        }

        for ctrl in &window.controls {
            if !ctrl.is_password && !ctrl.is_secret {
                continue;
            }
            let reason = if ctrl.is_password {
                RedactReason::PasswordControl
            } else {
                RedactReason::SecretControl
            };
            if let Ok(Some(rect)) = logical_to_frame_rect(ctrl.rect, &scene.display, margin_px) {
                regions.push(RedactionRegion { rect, reason });
                push_unique_reason(&mut reasons, reason);
            }
        }
    }

    RedactionPlan {
        fail_closed_full_frame: false,
        regions,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::DEFAULT_MARGIN_PX;

    fn sample_display() -> DisplaySpec {
        DisplaySpec {
            id: 0,
            origin_x: 0,
            origin_y: 0,
            logical_width: 1920,
            logical_height: 1080,
            scale_percent: 100,
            frame_width: 1920,
            frame_height: 1080,
        }
    }

    fn benign_window() -> WindowMetadata {
        WindowMetadata {
            process_name: "notepad.exe".to_owned(),
            window_class: "Notepad".to_owned(),
            title: "scratch.txt - Notepad".to_owned(),
            rect: LogicalRect {
                x: 100,
                y: 100,
                width: 600,
                height: 400,
            },
            is_focused: true,
            is_elevated: false,
            is_visible: true,
            controls: Vec::new(),
        }
    }

    #[test]
    fn sensitive_process_strips_paths_and_exe_case_insensitively() {
        assert!(is_sensitive_process(
            r"C:\Windows\System32\CredentialUIBroker.exe"
        ));
        assert!(is_sensitive_process("/usr/bin/keepassxc"));
        assert!(is_sensitive_process("  1Password.EXE  "));
        assert!(is_sensitive_process("mstsc.exe"));
        assert!(is_sensitive_process("pageant"));
        assert!(!is_sensitive_process("notepad.exe"));
        assert!(!is_sensitive_process("my-keepass-notes.exe"));
    }

    #[test]
    fn sensitive_window_class_matches_trimmed_case_insensitively() {
        assert!(is_sensitive_window_class("Credential Dialog Xaml Host"));
        assert!(is_sensitive_window_class("  creddialog  "));
        assert!(is_sensitive_window_class("QWidget_KeePassXC"));
        assert!(!is_sensitive_window_class("Chrome_WidgetWin_1"));
    }

    #[test]
    fn sensitive_title_enforces_word_boundaries_and_hindi_marks() {
        assert!(is_sensitive_title("Sign In - Account Portal"));
        assert!(is_sensitive_title("2FA Verification Required"));
        assert!(is_sensitive_title("Enter your Password:"));
        assert!(is_sensitive_title("अपना पासवर्ड दर्ज करें"));
        assert!(is_sensitive_title("पासवर्ड।"));
        assert!(is_sensitive_title("ओटीपी सत्यापन"));
        assert!(is_sensitive_title("सुरक्षित भुगतान - बैंक"));

        assert!(!is_sensitive_title("Design internal architecture"));
        assert!(!is_sensitive_title("Catalog inventory report"));
        assert!(!is_sensitive_title("Commit 0x2fa4 merged"));
        assert!(!is_sensitive_title("पासवर्डों की सूची"));
        assert!(!is_sensitive_title("स्पासवर्ड"));
    }

    #[test]
    fn fail_closed_on_invalid_display_missing_metadata_and_no_focus() {
        let bad_display_scene = SceneMetadata {
            display: DisplaySpec {
                scale_percent: 10,
                ..sample_display()
            },
            windows: vec![benign_window()],
            metadata_complete: true,
        };
        let plan = plan_redactions(&bad_display_scene, DEFAULT_MARGIN_PX);
        assert!(plan.fail_closed_full_frame);
        assert_eq!(plan.reasons, vec![RedactReason::InvalidDisplayGeometry]);

        let incomplete_scene = SceneMetadata {
            display: sample_display(),
            windows: vec![benign_window()],
            metadata_complete: false,
        };
        let plan = plan_redactions(&incomplete_scene, DEFAULT_MARGIN_PX);
        assert!(plan.fail_closed_full_frame);
        assert_eq!(plan.reasons, vec![RedactReason::MissingMetadata]);

        let empty_scene = SceneMetadata {
            display: sample_display(),
            windows: Vec::new(),
            metadata_complete: true,
        };
        let plan = plan_redactions(&empty_scene, DEFAULT_MARGIN_PX);
        assert!(plan.fail_closed_full_frame);
        assert_eq!(plan.reasons, vec![RedactReason::MissingMetadata]);

        let unfocused_scene = SceneMetadata {
            display: sample_display(),
            windows: vec![WindowMetadata {
                is_focused: false,
                ..benign_window()
            }],
            metadata_complete: true,
        };
        let plan = plan_redactions(&unfocused_scene, DEFAULT_MARGIN_PX);
        assert!(plan.fail_closed_full_frame);
        assert_eq!(plan.reasons, vec![RedactReason::NoFocusedWindow]);
    }

    #[test]
    fn sensitive_window_priority_and_deduplication() {
        let elevated = WindowMetadata {
            process_name: "1password.exe".to_owned(),
            window_class: "CredDialog".to_owned(),
            title: "Password Prompt".to_owned(),
            rect: LogicalRect {
                x: 20,
                y: 30,
                width: 200,
                height: 100,
            },
            is_focused: true,
            is_elevated: true,
            is_visible: true,
            controls: Vec::new(),
        };
        let bg_vault_one = WindowMetadata {
            process_name: "keepassxc.exe".to_owned(),
            window_class: "QWidget_KeePassXC".to_owned(),
            title: "Vault".to_owned(),
            rect: LogicalRect {
                x: 400,
                y: 100,
                width: 300,
                height: 200,
            },
            is_focused: false,
            is_elevated: false,
            is_visible: true,
            controls: Vec::new(),
        };
        let bg_vault_two = WindowMetadata {
            process_name: "bitwarden.exe".to_owned(),
            window_class: "Chrome_WidgetWin_1".to_owned(),
            title: "Items".to_owned(),
            rect: LogicalRect {
                x: 800,
                y: 100,
                width: 300,
                height: 200,
            },
            is_focused: false,
            is_elevated: false,
            is_visible: true,
            controls: Vec::new(),
        };
        let hidden_secret = WindowMetadata {
            is_visible: false,
            ..bg_vault_two.clone()
        };

        let scene = SceneMetadata {
            display: sample_display(),
            windows: vec![elevated, bg_vault_one, bg_vault_two, hidden_secret],
            metadata_complete: true,
        };
        let plan = plan_redactions(&scene, DEFAULT_MARGIN_PX);
        assert!(!plan.fail_closed_full_frame);
        assert_eq!(plan.regions.len(), 3);
        assert_eq!(plan.regions[0].reason, RedactReason::ElevatedWindow);
        assert_eq!(plan.regions[1].reason, RedactReason::SensitiveProcess);
        assert_eq!(plan.regions[2].reason, RedactReason::SensitiveProcess);
        assert_eq!(
            plan.reasons,
            vec![RedactReason::ElevatedWindow, RedactReason::SensitiveProcess]
        );
    }

    #[test]
    fn inspectable_window_masks_only_password_and_secret_controls() {
        let mut browser = benign_window();
        browser.controls = vec![
            ControlRect {
                rect: LogicalRect {
                    x: 120,
                    y: 140,
                    width: 200,
                    height: 30,
                },
                is_password: true,
                is_secret: true,
            },
            ControlRect {
                rect: LogicalRect {
                    x: 120,
                    y: 200,
                    width: 200,
                    height: 30,
                },
                is_password: false,
                is_secret: true,
            },
            ControlRect {
                rect: LogicalRect {
                    x: 120,
                    y: 260,
                    width: 200,
                    height: 30,
                },
                is_password: false,
                is_secret: false,
            },
        ];

        let scene = SceneMetadata {
            display: sample_display(),
            windows: vec![browser],
            metadata_complete: true,
        };
        let plan = plan_redactions(&scene, DEFAULT_MARGIN_PX);
        assert!(!plan.fail_closed_full_frame);
        assert_eq!(plan.regions.len(), 2);
        assert_eq!(plan.regions[0].reason, RedactReason::PasswordControl);
        assert_eq!(
            plan.regions[0].rect,
            PixelRect {
                x: 118,
                y: 138,
                width: 204,
                height: 34,
            }
        );
        assert_eq!(plan.regions[1].reason, RedactReason::SecretControl);
        assert_eq!(
            plan.reasons,
            vec![RedactReason::PasswordControl, RedactReason::SecretControl]
        );
    }

    #[test]
    fn clean_scene_produces_empty_plan_without_fail_closed() {
        let scene = SceneMetadata {
            display: sample_display(),
            windows: vec![benign_window()],
            metadata_complete: true,
        };
        let plan = plan_redactions(&scene, DEFAULT_MARGIN_PX);
        assert!(!plan.fail_closed_full_frame);
        assert_eq!(plan.regions, Vec::new());
        assert_eq!(plan.reasons, Vec::new());
    }
}
