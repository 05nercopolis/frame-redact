# Security Policy

## Defensive Scope

`frame-redact` is a purely defensive data-loss-prevention (`DLP`) library and CLI that masks sensitive windows and credential fields out of captured `RGBA8` desktop frames before visual data is stored, logged, or sent to vision models.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

To report a coordinate-rounding under-masking bug (any unmasked pixel leaking at a `DPI` or multi-monitor boundary), fail-open metadata path, integer overflow, or receipt information leak:

1. Submit a private advisory via **Security -> Advisories -> Report a vulnerability** on `05nercopolis/frame-redact`.
2. Include the `SceneMetadata` JSON, expected masked coordinates, and observed surviving pixel coordinates.

### Response Targets

- **Acknowledgement:** within 48 hours.
- **Triage:** within 7 calendar days.
- **Patch & regression test:** target within 30 calendar days.

## Threat Model (STRIDE Summary)

| Threat | Visual-Agent Leak Vector | `frame-redact` Control | Caller Responsibility |
|---|---|---|---|
| **Spoofing** | Malicious or unknown window grabbing focus while a screenshot is captured | Fail-closed blackout when `metadata_complete == false`, `windows` is empty, or no visible window is focused | Capture OS window list atomically alongside the screen frame |
| **Tampering** | Negative monitor origins or fractional `DPI` (`125%`, `150%`, `175%`) shifting rects off sensitive content | Exact integer `scale_percent` outward rounding (`floor` min, `ceil` max) + bleed margin, property-tested for zero edge leaks | Pass physical capture-frame dimensions and accurate per-monitor origin/DPI scale |
| **Repudiation** | Silent redaction skips or unlogged fallbacks | Structured `RedactionReceipt` recording masked pixel counts, regions, and `RedactReason` codes | Log receipts without logging raw window titles |
| **Information Disclosure** | Password managers, UAC dialogs, `is_password` inputs, or sensitive titles leaking into frames or logs | Masks full sensitive windows + `is_password`/`is_secret` controls; omits window titles/process names from `RedactionReceipt` | Exclude agent overlays with `WDA_EXCLUDEFROMCAPTURE` and scrub clipboard/OCR caches separately |
| **Denial of Service** | Overflowing dimensions or mismatched `RGBA8` slices crashing the pipeline | Pure safe Rust (`unsafe_code = "deny"`), checked multiplication, exact buffer-length validation | Bound maximum capture resolution before allocation |
| **Elevation of Privilege** | Elevated/administrator windows exposed to an unelevated vision pipeline | `is_elevated == true` windows are always masked (`RedactReason::ElevatedWindow`) | Query `TokenElevation` / UIPI status from the OS when building `WindowMetadata` |
