import { describe, expect, it } from 'vitest'
import { logicalToFrameRect, redactFrame } from './engine'
import { CANARY_RGBA, countColor, paintRect } from './pixels'
import { type SimState, DEFAULT_STATE, PRESETS, SCALES, buildSimulation, naiveRects, receiptLeaks } from './simulation'

const state = (over: Partial<SimState> = {}): SimState => ({ ...DEFAULT_STATE, ...over })

function rawFrame(s: SimState) {
  const sim = buildSimulation(s)
  const { frame_width, frame_height } = sim.display
  const frame = new Uint8ClampedArray(frame_width * frame_height * 4)
  for (const r of [sim.vault, sim.field]) {
    const exact = logicalToFrameRect(r, sim.display, 0)
    if (exact) paintRect(frame, frame_width, exact, CANARY_RGBA)
  }
  return { ...sim, frame }
}

function naiveSurvivors(s: SimState) {
  const { frame, scene, display } = rawFrame(s)
  for (const r of naiveRects(scene, s.bug)) paintRect(frame, display.frame_width, r, [0, 0, 0, 255])
  return countColor(frame, CANARY_RGBA)
}

describe('studio simulation', () => {
  it('starts from the 150% negative-origin case in tests/redact_suite.rs', () => {
    const { display, vault, field } = buildSimulation(DEFAULT_STATE)
    expect(display).toMatchObject({ origin_x: -400, scale_percent: 150, frame_width: 600, frame_height: 450 })
    expect(vault).toEqual({ x: -361, y: 21, width: 111, height: 61 })
    expect(field).toEqual({ x: -175, y: 95, width: 83, height: 23 })
  })

  it('never leaks a canary through frame-redact, at any small-preset scale, margin or vault position', () => {
    for (const scale of SCALES) for (const margin of [0, 1, 2, 3, 4]) for (const vaultX of [-20, 0, 39, 180, 345]) {
      const { frame, scene } = rawFrame(state({ scale, margin, vaultX }))
      redactFrame(frame, scene, margin)
      expect(countColor(frame, CANARY_RGBA), `${scale}% margin ${margin} x ${vaultX}`).toBe(0)
    }
  })

  it('never leaks on the full -1920 preset', () => {
    const { frame, scene } = rawFrame(state({ preset: 'full', ...PRESETS.full.vaultStart }))
    redactFrame(frame, scene, 2)
    expect(countColor(frame, CANARY_RGBA)).toBe(0)
  })

  it('each naive bug leaks at 150%', () => {
    const total = countColor(rawFrame(DEFAULT_STATE).frame, CANARY_RGBA)
    expect(naiveSurvivors(state({ bug: 'origin' }))).toBe(total)
    expect(naiveSurvivors(state({ bug: 'scale' }))).toBeGreaterThan(total / 2)
    const edge = naiveSurvivors(state({ bug: 'truncate' }))
    expect(edge).toBeGreaterThan(0)
    expect(edge).toBeLessThan(total / 20)
  })

  it('naive code fails open when metadata is incomplete', () => {
    const s = state({ bug: 'truncate', faults: { ...DEFAULT_STATE.faults, metadata: true } })
    expect(naiveRects(buildSimulation(s).scene, s.bug)).toEqual([])
  })

  it.each([
    ['metadata', 'missing_metadata', true],
    ['unfocus', 'no_focused_window', true],
    ['scale', 'invalid_display_geometry', true],
    ['elevate', 'elevated_window', false],
  ] as const)('fault %s gives %s', (fault, reason, fullFrame) => {
    const { frame, scene } = rawFrame(state({ faults: { ...DEFAULT_STATE.faults, [fault]: true } }))
    const receipt = redactFrame(frame, scene, 2)
    expect(receipt.reasons).toContain(reason)
    expect(receipt.fail_closed_full_frame).toBe(fullFrame)
    expect(countColor(frame, CANARY_RGBA)).toBe(0)
  })

  it('finds scene strings that leak into a receipt, ignoring case', () => {
    const { frame, scene } = rawFrame(DEFAULT_STATE)
    const json = JSON.stringify(redactFrame(frame, scene, 2))
    expect(receiptLeaks(json, scene).every((r) => !r.leaked)).toBe(true)
    expect(receiptLeaks(json + '1PASSWORD.exe', scene).filter((r) => r.leaked).map((r) => r.text)).toEqual(['1Password.exe'])
  })
})
