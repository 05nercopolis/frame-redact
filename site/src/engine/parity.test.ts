// Differential check against the real crate. Runs when the CLI has been built:
//   cargo build --release && npm test
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { expect, it } from 'vitest'
import { type SceneMetadata, planRedactions, redactFrame } from './engine'

const bin = ['.exe', ''].map((ext) => resolve(import.meta.dirname, `../../../target/release/frame-redact${ext}`)).find(existsSync)

// mulberry32: seeded so a failure reproduces.
function rng(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

it.skipIf(!bin)('plan and redact match the Rust CLI byte for byte on 60 random scenes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'frame-redact-'))
  const next = rng(20261222)
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1))
  const pick = <T>(items: T[]): T => items[int(0, items.length - 1)]!
  const chance = (p: number) => next() < p
  try {
    for (let i = 0; i < 60; i++) {
      const lw = int(16, 90), lh = int(16, 60), ox = int(-3840, 3840), oy = int(-2000, 2000)
      const real = pick([50, 100, 125, 133, 150, 175, 200, 250])
      const rect = () => ({ x: ox + int(-20, lw), y: oy + int(-20, lh), width: int(-1, lw), height: int(-1, lh) })
      const scene: SceneMetadata = {
        display: {
          id: i, origin_x: ox, origin_y: oy, logical_width: lw, logical_height: lh, scale_percent: chance(0.05) ? 0 : real,
          frame_width: Math.ceil((lw * real) / 100), frame_height: Math.ceil((lh * real) / 100),
        },
        windows: Array.from({ length: int(0, 5) }, () => ({
          process_name: pick(['1Password.exe', 'C:\\x\\PUTTY.exe', 'notepad.exe', 'chrome.exe', ' consent ', 'keepass.exe.exe']),
          window_class: pick(['Notepad', 'CredDialog', ' securitydialog ', 'Chrome_WidgetWin_1']),
          title: pick(['notes', 'Sign  In', 'xsign in', 'भुगतान', 'पासवर्डों', 'İ password', 'ΑΣ checkout.', 'seed\u00a0phrase', '\ufeffpayment', 'payment²']),
          rect: rect(), is_focused: chance(0.6), is_elevated: chance(0.15), is_visible: chance(0.85),
          controls: Array.from({ length: int(0, 3) }, () => ({ rect: rect(), is_password: chance(0.4), is_secret: chance(0.4) })),
        })),
        metadata_complete: chance(0.93),
      }
      const margin = int(0, 4)
      const at = (name: string) => join(dir, name)
      writeFileSync(at('scene.json'), JSON.stringify(scene))
      const plan = execFileSync(bin!, ['plan', at('scene.json'), '--margin', String(margin)], { encoding: 'utf8' })
      expect(JSON.stringify(planRedactions(scene, margin), null, 2), `scene ${i}`).toBe(plan.trimEnd())

      const frame = Uint8ClampedArray.from({ length: scene.display.frame_width * scene.display.frame_height * 4 }, () => int(1, 254))
      writeFileSync(at('in.rgba'), frame)
      const receipt = execFileSync(bin!, ['redact', '--scene', at('scene.json'), '--in', at('in.rgba'), '--out', at('out.rgba'), '--margin', String(margin)], { encoding: 'utf8' })
      expect(JSON.stringify(redactFrame(frame, scene, margin), null, 2), `receipt ${i}`).toBe(receipt.trimEnd())
      expect(Buffer.compare(Buffer.from(frame.buffer), readFileSync(at('out.rgba'))), `pixels ${i}`).toBe(0)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}, 60_000)
