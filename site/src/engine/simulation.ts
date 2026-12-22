import {
  type DisplaySpec, type LogicalRect, type PixelRect, type SceneMetadata,
  DEFAULT_MARGIN_PX, divEuclid, windowSensitivityReason,
} from './engine'

export const SCALES = [100, 125, 150, 175, 200, 250] as const

export type PresetId = 'compact' | 'full'
export type NaiveBug = 'scale' | 'origin' | 'truncate'
export type Fault = 'metadata' | 'unfocus' | 'scale' | 'elevate'

interface Preset {
  origin_x: number
  logical_width: number
  logical_height: number
  /** Vault position relative to the display origin. */
  vaultStart: { vaultX: number; vaultY: number }
  vaultSize: { width: number; height: number }
  editor: LogicalRect
  field: LogicalRect
}

// Rects come from tests/redact_suite.rs. Odd coordinates land on half pixels at 150%.
export const PRESETS: Record<PresetId, Preset> = {
  compact: {
    origin_x: -400, logical_width: 400, logical_height: 300,
    vaultStart: { vaultX: 39, vaultY: 21 }, vaultSize: { width: 111, height: 61 },
    editor: { x: -200, y: 40, width: 180, height: 220 },
    field: { x: -175, y: 95, width: 83, height: 23 },
  },
  full: {
    origin_x: -1920, logical_width: 1920, logical_height: 1080,
    vaultStart: { vaultX: 119, vaultY: 101 }, vaultSize: { width: 401, height: 201 },
    editor: { x: -1000, y: 200, width: 800, height: 600 },
    field: { x: -851, y: 351, width: 201, height: 31 },
  },
}

export interface SimState {
  preset: PresetId
  scale: number
  margin: number
  vaultX: number
  vaultY: number
  bug: NaiveBug
  faults: Record<Fault, boolean>
}

export const DEFAULT_STATE: SimState = {
  preset: 'compact',
  scale: 150,
  margin: DEFAULT_MARGIN_PX,
  ...PRESETS.compact.vaultStart,
  bug: 'scale',
  faults: { metadata: false, unfocus: false, scale: false, elevate: false },
}

export interface Simulation {
  /** The monitor as it really is; pixels are painted with this. */
  display: DisplaySpec
  /** What the OS metadata reports; faults corrupt this, not the pixels. */
  scene: SceneMetadata
  vault: LogicalRect
  editor: LogicalRect
  field: LogicalRect
}

export function buildSimulation(s: SimState): Simulation {
  const p = PRESETS[s.preset]
  const display: DisplaySpec = {
    id: 2,
    origin_x: p.origin_x,
    origin_y: 0,
    logical_width: p.logical_width,
    logical_height: p.logical_height,
    scale_percent: s.scale,
    frame_width: (p.logical_width * s.scale) / 100,
    frame_height: (p.logical_height * s.scale) / 100,
  }
  const vault = { x: p.origin_x + s.vaultX, y: s.vaultY, ...p.vaultSize }
  const scene: SceneMetadata = {
    display: s.faults.scale ? { ...display, scale_percent: 0 } : display,
    metadata_complete: !s.faults.metadata,
    windows: [
      {
        process_name: '1Password.exe', window_class: 'VaultWindow', title: 'Personal Vault', rect: vault,
        is_focused: false, is_elevated: false, is_visible: true, controls: [],
      },
      {
        process_name: 'notepad.exe', window_class: 'Notepad', title: 'notes.txt - Notepad', rect: p.editor,
        is_focused: !s.faults.unfocus, is_elevated: s.faults.elevate, is_visible: true,
        controls: [{ rect: p.field, is_password: true, is_secret: false }],
      },
    ],
  }
  return { display, scene, vault, editor: p.editor, field: p.field }
}

/** Masks a typical hand-rolled redactor would draw: right windows, wrong pixels, no fail-closed path. */
export function naiveRects(scene: SceneMetadata, bug: NaiveBug): PixelRect[] {
  if (!scene.metadata_complete) return []
  const d = scene.display
  const targets = scene.windows.flatMap((w) => (windowSensitivityReason(w) ? [w.rect] : w.controls.map((c) => c.rect)))
  const originX = bug === 'origin' ? 0 : d.origin_x
  const originY = bug === 'origin' ? 0 : d.origin_y
  const scale = bug === 'scale' ? 100 : d.scale_percent
  return targets.flatMap((r) => {
    // Position and size are each truncated on their own, so the two lost fractions add up.
    const x = divEuclid((r.x - originX) * scale, 100)
    const y = divEuclid((r.y - originY) * scale, 100)
    const x0 = Math.max(0, x)
    const y0 = Math.max(0, y)
    const x1 = Math.min(d.frame_width, x + divEuclid(r.width * scale, 100))
    const y1 = Math.min(d.frame_height, y + divEuclid(r.height * scale, 100))
    return x1 > x0 && y1 > y0 ? [{ x: x0, y: y0, width: x1 - x0, height: y1 - y0 }] : []
  })
}

/** Checks a receipt for every process name, window class and title in the scene. */
export function receiptLeaks(receiptJson: string, scene: SceneMetadata): { text: string; leaked: boolean }[] {
  const haystack = receiptJson.toLowerCase()
  return scene.windows
    .flatMap((w) => [w.process_name, w.window_class, w.title])
    .map((text) => ({ text, leaked: haystack.includes(text.toLowerCase()) }))
}
