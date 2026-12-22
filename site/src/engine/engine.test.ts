import { describe, expect, it } from 'vitest'
import policyRs from '../../../src/policy.rs?raw'
import {
  type DisplaySpec,
  type LogicalRect,
  type PixelRect,
  type RedactionPlan,
  type SceneMetadata,
  type WindowMetadata,
  DEFAULT_MARGIN_PX,
  DEFAULT_MASK_RGBA,
  RedactError,
  SENSITIVE_PROCESSES,
  SENSITIVE_TITLE_KEYWORDS,
  SENSITIVE_WINDOW_CLASSES,
  applyRedactionRgba,
  isSensitiveProcess,
  isSensitiveTitle,
  isSensitiveWindowClass,
  logicalToFrameRect,
  planRedactions,
  redactFrame,
} from './engine'
import { type Rgba, CANARY_RGBA, countColor, paintRect } from './pixels'

const BG: Rgba = [0x11, 0x22, 0x33, 0xff]

const lrect = (x: number, y: number, width: number, height: number): LogicalRect => ({ x, y, width, height })
const prect = (x: number, y: number, width: number, height: number): PixelRect => ({ x, y, width, height })

function makeFrame(display: DisplaySpec, fill: Rgba) {
  const frame = new Uint8ClampedArray(display.frame_width * display.frame_height * 4)
  paintRect(frame, display.frame_width, prect(0, 0, display.frame_width, display.frame_height), fill)
  return frame
}

const display = (origin_x: number, origin_y: number, scale_percent: number): DisplaySpec => ({
  id: 1, origin_x, origin_y, logical_width: 1920, logical_height: 1080, scale_percent, frame_width: 1920, frame_height: 1080,
})
const secondary150: DisplaySpec = {
  id: 2, origin_x: -400, origin_y: 0, logical_width: 400, logical_height: 300, scale_percent: 150, frame_width: 600, frame_height: 450,
}
const small: DisplaySpec = {
  id: 1, origin_x: 0, origin_y: 0, logical_width: 64, logical_height: 48, scale_percent: 100, frame_width: 64, frame_height: 48,
}

const benign = (rect: LogicalRect, over: Partial<WindowMetadata> = {}): WindowMetadata => ({
  process_name: 'notepad.exe', window_class: 'Notepad', title: 'notes.txt - Notepad', rect,
  is_focused: true, is_elevated: false, is_visible: true, controls: [], ...over,
})
const scene = (d: DisplaySpec, windows: WindowMetadata[], metadata_complete = true): SceneMetadata => ({
  display: d, windows, metadata_complete,
})

function paintLogicalCanary(frame: Uint8ClampedArray, d: DisplaySpec, rect: LogicalRect) {
  paintRect(frame, d.frame_width, logicalToFrameRect(rect, d, 0)!, CANARY_RGBA)
}

describe('geometry.rs', () => {
  it('projects a negative secondary-monitor origin', () => {
    expect(logicalToFrameRect(lrect(-1820, 50, 200, 100), display(-1920, 0, 100), DEFAULT_MARGIN_PX))
      .toEqual(prect(98, 48, 204, 104))
  })

  it.each([
    [125, lrect(1, 3, 2, 2), 0, prect(1, 3, 3, 4)],
    [150, lrect(1, 1, 1, 1), 2, prect(0, 0, 5, 5)],
    [175, lrect(10, 20, 3, 5), 0, prect(17, 35, 6, 9)],
    [200, lrect(100, 50, 200, 80), 2, prect(198, 98, 404, 164)],
  ])('rounds outward at %i%%', (scale, rect, margin, expected) => {
    expect(logicalToFrameRect(rect, display(0, 0, scale), margin)).toEqual(expected)
  })

  it('clamps partially off-screen windows to the frame', () => {
    const left = display(-1920, 0, 100)
    expect(logicalToFrameRect(lrect(-2000, -20, 150, 70), left, 2)).toEqual(prect(0, 0, 72, 52))
    expect(logicalToFrameRect(lrect(-100, 1050, 200, 100), left, 2)).toEqual(prect(1818, 1048, 102, 32))
  })

  it('returns null for off-monitor and degenerate rects', () => {
    const left = display(-1920, 0, 100)
    for (const r of [lrect(100, 100, 500, 400), lrect(-1800, 100, 0, 100), lrect(-1800, 100, 100, -5)]) {
      expect(logicalToFrameRect(r, left, 2)).toBeNull()
    }
  })

  it('uses Euclidean rounding for negative fractional edges', () => {
    expect(logicalToFrameRect(lrect(-3, 10, 2, 10), display(0, 0, 125), 0)).toBeNull()
    expect(logicalToFrameRect(lrect(-3, 10, 2, 10), display(0, 0, 125), 2)).toEqual(prect(0, 10, 1, 17))
  })

  it('rejects invalid display specs', () => {
    const ok = display(0, 0, 100)
    for (const bad of [
      { ...ok, scale_percent: 49 }, { ...ok, scale_percent: 801 }, { ...ok, frame_width: 0 },
      { ...ok, frame_height: 0 }, { ...ok, logical_width: 0 }, { ...ok, logical_height: 0 },
    ]) {
      expect(() => logicalToFrameRect(lrect(10, 10, 50, 50), bad, 2)).toThrow(RedactError)
    }
  })
})

describe('policy.rs', () => {
  it('carries the same sensitivity lists as the Rust source', () => {
    const rustList = (name: string) => {
      const body = policyRs.match(new RegExp(`const ${name}: &\\[&str\\] = &\\[([^\\]]*)\\]`))![1]!
      return [...body.matchAll(/"([^"]*)"/g)].map((m) => m[1])
    }
    expect(SENSITIVE_PROCESSES).toEqual(rustList('SENSITIVE_PROCESSES'))
    expect(SENSITIVE_WINDOW_CLASSES).toEqual(rustList('SENSITIVE_WINDOW_CLASSES'))
    expect(SENSITIVE_TITLE_KEYWORDS).toEqual(rustList('SENSITIVE_TITLE_KEYWORDS'))
    expect(SENSITIVE_PROCESSES).toHaveLength(17)
  })

  it('strips paths and .exe from process names, ignoring case', () => {
    for (const p of ['C:\\Windows\\System32\\CredentialUIBroker.exe', '/usr/bin/keepassxc', '  1Password.EXE  ', 'mstsc.exe', 'pageant']) {
      expect(isSensitiveProcess(p), p).toBe(true)
    }
    for (const p of ['notepad.exe', 'my-keepass-notes.exe']) expect(isSensitiveProcess(p), p).toBe(false)
  })

  it('matches window classes trimmed and ignoring case', () => {
    for (const c of ['Credential Dialog Xaml Host', '  creddialog  ', 'QWidget_KeePassXC']) expect(isSensitiveWindowClass(c), c).toBe(true)
    expect(isSensitiveWindowClass('Chrome_WidgetWin_1')).toBe(false)
  })

  it('enforces word boundaries in titles, including Hindi combining marks', () => {
    for (const t of ['Sign In - Account Portal', '2FA Verification Required', 'Enter your Password:', 'Sign \t In', 'अपना पासवर्ड दर्ज करें', 'पासवर्ड।', 'ओटीपी सत्यापन', 'सुरक्षित भुगतान - बैंक']) {
      expect(isSensitiveTitle(t), t).toBe(true)
    }
    for (const t of ['Design internal architecture', 'Catalog inventory report', 'Commit 0x2fa4 merged', 'पासवर्डों की सूची', 'स्पासवर्ड']) {
      expect(isSensitiveTitle(t), t).toBe(false)
    }
  })

  it('plans the full-HD negative-origin 150% projection', () => {
    const d: DisplaySpec = { id: 2, origin_x: -1920, origin_y: 0, logical_width: 1920, logical_height: 1080, scale_percent: 150, frame_width: 2880, frame_height: 1620 }
    const plan = planRedactions(scene(d, [
      benign(lrect(-1801, 101, 401, 201), { process_name: 'KeePassXC.exe', is_focused: false }),
      benign(lrect(-1000, 200, 800, 600), { controls: [{ rect: lrect(-851, 351, 201, 31), is_password: true, is_secret: false }] }),
    ]), DEFAULT_MARGIN_PX)
    expect(plan).toEqual({
      fail_closed_full_frame: false,
      regions: [
        { rect: prect(176, 149, 606, 306), reason: 'sensitive_process' },
        { rect: prect(1601, 524, 306, 51), reason: 'password_control' },
      ],
      reasons: ['sensitive_process', 'password_control'],
    })
  })

  it('ranks elevated over process, skips hidden windows and dedupes reasons', () => {
    const plan = planRedactions(scene(small, [
      benign(lrect(1, 1, 5, 5), { process_name: '1password.exe', window_class: 'CredDialog', title: 'Password', is_elevated: true }),
      benign(lrect(10, 1, 5, 5), { process_name: 'keepassxc.exe' }),
      benign(lrect(20, 1, 5, 5), { process_name: 'bitwarden.exe' }),
      benign(lrect(30, 1, 5, 5), { process_name: 'bitwarden.exe', is_visible: false }),
    ]), 0)
    expect(plan.regions.map((r) => r.reason)).toEqual(['elevated_window', 'sensitive_process', 'sensitive_process'])
    expect(plan.reasons).toEqual(['elevated_window', 'sensitive_process'])
  })
})

describe('redactor.rs', () => {
  it('leaves zero canary pixels on a 150% negative-origin monitor and touches nothing else', () => {
    const vault = lrect(-361, 21, 111, 61)
    const field = lrect(-175, 95, 83, 23)
    const s = scene(secondary150, [
      benign(vault, { process_name: '1Password.exe', window_class: 'VaultWindow', title: 'Personal Vault', is_focused: false }),
      benign(lrect(-200, 40, 180, 220), { controls: [{ rect: field, is_password: true, is_secret: false }] }),
    ])
    const frame = makeFrame(secondary150, BG)
    paintLogicalCanary(frame, secondary150, vault)
    paintLogicalCanary(frame, secondary150, field)
    expect(countColor(frame, CANARY_RGBA)).toBeGreaterThan(0)

    const receipt = redactFrame(frame, s, DEFAULT_MARGIN_PX)
    expect(receipt.fail_closed_full_frame).toBe(false)
    expect(receipt.masked_region_count).toBe(2)
    expect(receipt.reasons).toEqual(['sensitive_process', 'password_control'])
    expect(countColor(frame, CANARY_RGBA)).toBe(0)
    expect(countColor(frame, DEFAULT_MASK_RGBA)).toBe(receipt.masked_pixel_count)
    expect(countColor(frame, BG)).toBe(600 * 450 - receipt.masked_pixel_count)
  })

  it('counts overlapping regions once: 700 unique pixels', () => {
    const frame = makeFrame(small, BG)
    const receipt = redactFrame(frame, scene(small, [
      benign(lrect(8, 8, 20, 20), { process_name: '1Password.exe' }),
      benign(lrect(18, 18, 20, 20), { process_name: 'Bitwarden.exe', is_focused: false }),
    ]), 0)
    expect(receipt.masked_region_count).toBe(2)
    expect(receipt.masked_pixel_count).toBe(700)
    expect(countColor(frame, DEFAULT_MASK_RGBA)).toBe(700)
  })

  it('clamps regions to the frame before counting', () => {
    const d = { ...small, frame_width: 10, frame_height: 10 }
    const frame = makeFrame(d, BG)
    const plan: RedactionPlan = {
      fail_closed_full_frame: false,
      regions: [prect(1, 1, 4, 4), prect(3, 3, 4, 4), prect(8, 8, 5, 5), prect(20, 20, 3, 3)].map((rect) => ({ rect, reason: 'missing_metadata' })),
      reasons: ['missing_metadata'],
    }
    const receipt = applyRedactionRgba(frame, 10, 10, plan, [0x10, 0x20, 0x30, 0xff])
    expect(receipt.masked_region_count).toBe(4)
    expect(receipt.masked_pixel_count).toBe(32)
    expect(countColor(frame, BG)).toBe(68)
  })

  const w = benign(lrect(4, 4, 20, 20))
  it.each([
    ['missing_metadata', scene(small, [w], false)],
    ['missing_metadata', scene(small, [])],
    ['no_focused_window', scene(small, [{ ...w, is_focused: false }])],
    ['no_focused_window', scene(small, [{ ...w, is_visible: false }, { ...w, is_focused: false }])],
    ['invalid_display_geometry', scene({ ...small, scale_percent: 0 }, [w])],
    ['invalid_display_geometry', scene({ ...small, scale_percent: 999 }, [w])],
  ] as const)('blacks out the whole frame: %s', (reason, s) => {
    const frame = makeFrame(small, CANARY_RGBA)
    expect(redactFrame(frame, s, DEFAULT_MARGIN_PX)).toEqual({
      frame_width: 64, frame_height: 48, fail_closed_full_frame: true, masked_region_count: 1, masked_pixel_count: 64 * 48,
      regions: [{ rect: prect(0, 0, 64, 48), reason }], reasons: [reason],
    })
    expect(countColor(frame, DEFAULT_MASK_RGBA)).toBe(64 * 48)
  })

  it('masks only the window when it is elevated', () => {
    const frame = makeFrame(small, BG)
    const receipt = redactFrame(frame, scene(small, [{ ...w, is_elevated: true }]), 0)
    expect(receipt.fail_closed_full_frame).toBe(false)
    expect(receipt.reasons).toEqual(['elevated_window'])
    expect(receipt.masked_pixel_count).toBe(400)
  })

  it('rejects bad dimensions and mismatched buffers', () => {
    const plan: RedactionPlan = { fail_closed_full_frame: false, regions: [], reasons: [] }
    const run = (len: number, width: number, height: number) => () => applyRedactionRgba(new Uint8ClampedArray(len), width, height, plan, DEFAULT_MASK_RGBA)
    expect(run(0, 0, 4)).toThrow('invalid display specification: frame width and height must be non-zero')
    expect(run(0, 0xffffffff, 0xffffffff)).toThrow('frame dimensions overflow buffer byte size')
    expect(run(12, 2, 2)).toThrow('RGBA8 frame buffer length mismatch: expected 16 bytes, got 12')
  })
})
