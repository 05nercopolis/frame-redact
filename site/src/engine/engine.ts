// TypeScript port of the frame-redact crate: src/geometry.rs, src/policy.rs, src/redactor.rs.
// Names, field order and rounding follow the Rust source, so receipts serialize identically.

// --- geometry.rs ---------------------------------------------------------------------------

export const DEFAULT_MARGIN_PX = 2
export const MIN_SCALE_PERCENT = 50
export const MAX_SCALE_PERCENT = 800

export interface LogicalRect { x: number; y: number; width: number; height: number }
export interface PixelRect { x: number; y: number; width: number; height: number }

export interface DisplaySpec {
  id: number
  origin_x: number
  origin_y: number
  logical_width: number
  logical_height: number
  scale_percent: number
  frame_width: number
  frame_height: number
}

export class RedactError extends Error {}

const invalidDisplay = (why: string) => new RedactError(`invalid display specification: ${why}`)

export function validateDisplay(d: DisplaySpec): void {
  if (d.scale_percent < MIN_SCALE_PERCENT || d.scale_percent > MAX_SCALE_PERCENT) {
    throw invalidDisplay('scale_percent must be within [50, 800]')
  }
  if (d.frame_width === 0 || d.frame_height === 0) throw invalidDisplay('frame_width and frame_height must be positive')
  if (d.logical_width === 0 || d.logical_height === 0) throw invalidDisplay('logical_width and logical_height must be positive')
}

// i32 coordinates times a scale of at most 800 stay far below 2^53, so plain numbers are exact.
const remEuclid = (a: number, b: number) => ((a % b) + b) % b
export const divEuclid = (a: number, b: number) => (a - remEuclid(a, b)) / b
export const divCeil = (a: number, b: number) => divEuclid(a, b) + (remEuclid(a, b) > 0 ? 1 : 0)

const clamp = (v: number, lo: number, hi: number) => Math.min(Math.max(v, lo), hi)

function projectAxis(start: number, extent: number, origin: number, scale: number, margin: number, limit: number): [number, number] | null {
  const relStart = start - origin
  const pxStart = clamp(divEuclid(relStart * scale, 100) - margin, 0, limit)
  const pxEnd = clamp(divCeil((relStart + extent) * scale, 100) + margin, 0, limit)
  return pxStart >= pxEnd ? null : [pxStart, pxEnd - pxStart]
}

/** Floor on leading edges, ceil on trailing edges, plus `marginPx`, clamped to the frame. */
export function logicalToFrameRect(rect: LogicalRect, d: DisplaySpec, marginPx: number): PixelRect | null {
  validateDisplay(d)
  if (rect.width <= 0 || rect.height <= 0) return null
  const h = projectAxis(rect.x, rect.width, d.origin_x, d.scale_percent, marginPx, d.frame_width)
  const v = projectAxis(rect.y, rect.height, d.origin_y, d.scale_percent, marginPx, d.frame_height)
  return h && v && { x: h[0], y: v[0], width: h[1], height: v[1] }
}

// --- policy.rs -----------------------------------------------------------------------------

export const SENSITIVE_PROCESSES = [
  '1password', 'bitwarden', 'keepass', 'keepassxc', 'dashlane', 'lastpass', 'enpass', 'roboform', 'nordpass',
  'protonpass', 'credentialuibroker', 'consent', 'authhost', 'mstsc', 'vmconnect', 'putty', 'pageant',
]

export const SENSITIVE_WINDOW_CLASSES = [
  'Credential Dialog Xaml Host', 'CredDialog', 'SecurityDialog', 'KeePassWindow', 'QWidget_KeePassXC',
]

export const SENSITIVE_TITLE_KEYWORDS = [
  'password', 'passkey', 'sign in', 'log in', '2fa', 'authenticator', 'seed phrase', 'recovery key', 'private key',
  'banking', 'checkout', 'payment', 'पासवर्ड', 'ओटीपी', 'भुगतान',
]

export type RedactReason =
  | 'missing_metadata'
  | 'no_focused_window'
  | 'invalid_display_geometry'
  | 'sensitive_process'
  | 'sensitive_window_class'
  | 'sensitive_title'
  | 'password_control'
  | 'secret_control'
  | 'elevated_window'

export interface ControlRect { rect: LogicalRect; is_password: boolean; is_secret: boolean }

export interface WindowMetadata {
  process_name: string
  window_class: string
  title: string
  rect: LogicalRect
  is_focused: boolean
  is_elevated: boolean
  is_visible: boolean
  controls: ControlRect[]
}

export interface SceneMetadata { display: DisplaySpec; windows: WindowMetadata[]; metadata_complete: boolean }
export interface RedactionRegion { rect: PixelRect; reason: RedactReason }
export interface RedactionPlan { fail_closed_full_frame: boolean; regions: RedactionRegion[]; reasons: RedactReason[] }

// Rust's trim() and to_ascii_lowercase() differ from the JS built-ins (U+FEFF, U+0085, non-ASCII).
const trim = (s: string) => s.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '')
const asciiLower = (s: string) => s.replace(/[A-Z]/g, (c) => c.toLowerCase())

export function isSensitiveProcess(exe: string): boolean {
  const fileName = trim(exe).split(/[\\/]/).at(-1)!
  return SENSITIVE_PROCESSES.includes(asciiLower(fileName).replace(/\.exe$/, ''))
}

export function isSensitiveWindowClass(cls: string): boolean {
  const wanted = asciiLower(trim(cls))
  return SENSITIVE_WINDOW_CLASSES.some((c) => asciiLower(c) === wanted)
}

// is_alphanumeric plus the Devanagari marks that is_devanagari_mark keeps inside a word.
const WORD_CHAR = '[\\p{Alphabetic}\\p{N}\\u0900-\\u0903\\u093A-\\u093C\\u093E-\\u094F\\u0951-\\u0957\\u0962\\u0963\\uA8E0-\\uA8F1\\uA8FF]'
const TITLE_PATTERN = new RegExp(`(?<!${WORD_CHAR})(?:${SENSITIVE_TITLE_KEYWORDS.join('|')})(?!${WORD_CHAR})`, 'u')

export function isSensitiveTitle(title: string): boolean {
  // Per character, because String.toLowerCase applies a word-final sigma rule that Rust's char does not.
  const lower = Array.from(title, (c) => c.toLowerCase()).join('')
  return TITLE_PATTERN.test(lower.replace(/\p{White_Space}+/gu, ' '))
}

export function windowSensitivityReason(w: WindowMetadata): RedactReason | null {
  if (w.is_elevated) return 'elevated_window'
  if (isSensitiveProcess(w.process_name)) return 'sensitive_process'
  if (isSensitiveWindowClass(w.window_class)) return 'sensitive_window_class'
  if (isSensitiveTitle(w.title)) return 'sensitive_title'
  return null
}

function failClosedPlan(d: DisplaySpec, reason: RedactReason): RedactionPlan {
  const regions = d.frame_width > 0 && d.frame_height > 0
    ? [{ rect: { x: 0, y: 0, width: d.frame_width, height: d.frame_height }, reason }]
    : []
  return { fail_closed_full_frame: true, regions, reasons: [reason] }
}

export function planRedactions(scene: SceneMetadata, marginPx: number): RedactionPlan {
  try {
    validateDisplay(scene.display)
  } catch {
    return failClosedPlan(scene.display, 'invalid_display_geometry')
  }
  if (!scene.metadata_complete || scene.windows.length === 0) return failClosedPlan(scene.display, 'missing_metadata')
  if (!scene.windows.some((w) => w.is_visible && w.is_focused)) return failClosedPlan(scene.display, 'no_focused_window')

  const regions: RedactionRegion[] = []
  const push = (logical: LogicalRect, reason: RedactReason) => {
    const rect = logicalToFrameRect(logical, scene.display, marginPx)
    if (rect) regions.push({ rect, reason })
  }
  for (const w of scene.windows) {
    if (!w.is_visible) continue
    const reason = windowSensitivityReason(w)
    if (reason) {
      push(w.rect, reason)
      continue
    }
    for (const c of w.controls) {
      if (c.is_password || c.is_secret) push(c.rect, c.is_password ? 'password_control' : 'secret_control')
    }
  }
  return { fail_closed_full_frame: false, regions, reasons: [...new Set(regions.map((r) => r.reason))] }
}

// --- redactor.rs ---------------------------------------------------------------------------

export type Rgba = readonly [number, number, number, number]
export const DEFAULT_MASK_RGBA: Rgba = [0x00, 0x00, 0x00, 0xff]

export interface RedactionReceipt {
  frame_width: number
  frame_height: number
  fail_closed_full_frame: boolean
  masked_region_count: number
  masked_pixel_count: number
  regions: RedactionRegion[]
  reasons: RedactReason[]
}

/** Packs four RGBA bytes into the native-endian word a Uint32Array view of the frame holds. */
export const packRgba = (rgba: Rgba) => new Uint32Array(Uint8Array.from(rgba).buffer)[0]!
export const pixelWords = (frame: Uint8ClampedArray) => new Uint32Array(frame.buffer, frame.byteOffset, frame.length / 4)

function validateFrameBuffer(frameLen: number, width: number, height: number): void {
  if (width === 0 || height === 0) throw invalidDisplay('frame width and height must be non-zero')
  const expected = width * height * 4
  if (!Number.isSafeInteger(expected)) throw new RedactError('frame dimensions overflow buffer byte size')
  if (frameLen !== expected) {
    throw new RedactError(`RGBA8 frame buffer length mismatch: expected ${expected} bytes, got ${frameLen}`)
  }
}

function clampRect(r: PixelRect, frameWidth: number, frameHeight: number): PixelRect | null {
  const x = Math.min(r.x, frameWidth)
  const y = Math.min(r.y, frameHeight)
  const width = Math.min(r.x + r.width, frameWidth) - x
  const height = Math.min(r.y + r.height, frameHeight) - y
  return width > 0 && height > 0 ? { x, y, width, height } : null
}

export function fillRect(words: Uint32Array, frameWidth: number, r: PixelRect, word: number): void {
  for (let y = r.y; y < r.y + r.height; y++) words.fill(word, y * frameWidth + r.x, y * frameWidth + r.x + r.width)
}

/** Y-slab sweep: overlapping rects count once. */
export function countUniquePixels(rects: PixelRect[]): number {
  const ys = [...new Set(rects.flatMap((r) => [r.y, r.y + r.height]))].sort((a, b) => a - b)
  let total = 0
  for (let i = 0; i + 1 < ys.length; i++) {
    const y0 = ys[i]!
    const y1 = ys[i + 1]!
    const spans = rects.filter((r) => r.y <= y0 && r.y + r.height >= y1).sort((a, b) => a.x - b.x)
    let covered = 0
    let reach = 0
    for (const s of spans) {
      const end = s.x + s.width
      covered += Math.max(0, end - Math.max(s.x, reach))
      reach = Math.max(reach, end)
    }
    total += covered * (y1 - y0)
  }
  return total
}

export function applyRedactionRgba(frame: Uint8ClampedArray, width: number, height: number, plan: RedactionPlan, fill: Rgba): RedactionReceipt {
  validateFrameBuffer(frame.length, width, height)
  const words = pixelWords(frame)
  const word = packRgba(fill)

  if (plan.fail_closed_full_frame) {
    words.fill(word)
    return {
      frame_width: width,
      frame_height: height,
      fail_closed_full_frame: true,
      masked_region_count: 1,
      masked_pixel_count: width * height,
      regions: [{ rect: { x: 0, y: 0, width, height }, reason: plan.reasons[0] ?? 'missing_metadata' }],
      reasons: plan.reasons,
    }
  }

  const clamped = plan.regions.map((r) => clampRect(r.rect, width, height)).filter((r) => r !== null)
  for (const r of clamped) fillRect(words, width, r, word)
  return {
    frame_width: width,
    frame_height: height,
    fail_closed_full_frame: false,
    masked_region_count: plan.regions.length,
    masked_pixel_count: countUniquePixels(clamped),
    regions: plan.regions,
    reasons: plan.reasons,
  }
}

/** Plans and masks `frame` in place. */
export function redactFrame(frame: Uint8ClampedArray, scene: SceneMetadata, marginPx: number): RedactionReceipt {
  const { frame_width, frame_height } = scene.display
  return applyRedactionRgba(frame, frame_width, frame_height, planRedactions(scene, marginPx), DEFAULT_MASK_RGBA)
}
