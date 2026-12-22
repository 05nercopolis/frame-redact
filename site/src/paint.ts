// Draws the simulated monitor into a real RGBA8 buffer. Safe UI is drawn with canvas text;
// secrets are written as canary words so they can be counted exactly.
import { type Rgba, divEuclid, logicalToFrameRect, packRgba, pixelWords } from './engine/engine'
import { CANARY_RGBA, paintRect } from './engine/pixels'
import type { Simulation } from './engine/simulation'

const CANARY_WORD = packRgba(CANARY_RGBA)
// The canary bytes are a pale pink, so the screen shows them in the crimson the legend names.
const CRIMSON_WORD = packRgba([0xdc, 0x26, 0x26, 0xff])
const WHITE_WORD = packRgba([0xff, 0xff, 0xff, 0xff])

function context(width: number, height: number) {
  const canvas = document.createElement('canvas')
  canvas.width = width
  canvas.height = height
  return canvas.getContext('2d', { willReadFrequently: true })!
}

/** Text size in logical units: the full-HD preset needs larger type to stay legible when shrunk to fit. */
const textUnit = (sim: Simulation) => (sim.display.logical_width > 1000 ? 22 : 9)

/** Everything that is safe to leave visible: desktop, taskbar and the notepad window. */
export function paintDesktop(sim: Simulation): Uint8ClampedArray {
  const { display: d, editor: e, field: f } = sim
  const u = textUnit(sim)
  const ctx = context(d.frame_width, d.frame_height)
  ctx.scale(d.scale_percent / 100, d.scale_percent / 100)
  ctx.translate(-d.origin_x, -d.origin_y)
  const box = (color: string, x: number, y: number, w: number, h: number) => {
    ctx.fillStyle = color
    ctx.fillRect(x, y, w, h)
  }
  const text = (s: string, x: number, y: number, color = '#161614', weight = 400) => {
    ctx.fillStyle = color
    ctx.font = `${weight} ${u}px "IBM Plex Mono", monospace`
    ctx.fillText(s, x, y)
  }

  const { origin_x: ox, logical_width: lw, logical_height: lh } = d
  box('#b9c6c9', ox, 0, lw, lh)
  box('#e4e1d8', ox, lh - 2.2 * u, lw, 2.2 * u)
  for (const [i, color] of ['#2563eb', '#15803d', '#d97706', '#5c5952'].entries()) {
    box(color, ox + u * (1 + i * 2), lh - 1.7 * u, 1.2 * u, 1.2 * u)
  }
  text('10:24', ox + lw - 4 * u, lh - 0.75 * u)

  box('#5c5952', e.x, e.y, e.width, e.height)
  const line = u / 9
  box('#ffffff', e.x + line, e.y + line, e.width - 2 * line, e.height - 2 * line)
  box('#ddd9ce', e.x + line, e.y + line, e.width - 2 * line, 2 * u)
  text('notes.txt - Notepad', e.x + 0.8 * u, e.y + 1.45 * u, '#161614', 600)
  text('Staging password', f.x, f.y - 0.7 * u, '#5c5952')
  const below = f.y + f.height + 2.2 * u
  const notes = ['Release checklist', '1. tag v0.1.0', '2. run the suite', '3. publish notes', '4. rotate logs']
  notes.forEach((s, i) => text(s, f.x, below + i * 1.7 * u, '#161614', i === 0 ? 600 : 400))

  return ctx.getImageData(0, 0, d.frame_width, d.frame_height).data
}

interface Stencil { width: number; height: number; on: Uint8Array }

/** Rasterizes white-on-canary lettering to a 1-bit mask, so no blended pixel escapes the canary count. */
function stencil(width: number, height: number, scale: number, draw: (ctx: CanvasRenderingContext2D) => void): Stencil {
  const ctx = context(width, height)
  ctx.scale(scale / 100, scale / 100)
  draw(ctx)
  const { data } = ctx.getImageData(0, 0, width, height)
  return { width, height, on: Uint8Array.from({ length: width * height }, (_, i) => (data[i * 4 + 3]! > 127 ? 1 : 0)) }
}

export interface Secrets { vault: Stencil; field: Stencil }

export function paintSecrets(sim: Simulation): Secrets {
  const s = sim.display.scale_percent
  const u = textUnit(sim)
  const px = (v: number) => Math.ceil((v * s) / 100)
  return {
    vault: stencil(px(sim.vault.width), px(sim.vault.height), s, (ctx) => {
      ctx.font = `600 ${u}px "IBM Plex Mono", monospace`
      ctx.fillText('Personal Vault', u, 1.7 * u)
      ctx.fillRect(u, 2.35 * u, sim.vault.width - 2 * u, u / 9)
      ctx.font = `400 ${u}px "IBM Plex Mono", monospace`
      ctx.fillText('bank   ********', u, 3.9 * u)
      ctx.fillText('github ********', u, 5.4 * u)
    }),
    field: stencil(px(sim.field.width), px(sim.field.height), s, (ctx) => {
      ctx.font = `600 ${u}px "IBM Plex Mono", monospace`
      ctx.fillText('**********', u, sim.field.height / 2 + u / 2)
    }),
  }
}

/** Returns a fresh raw capture: safe desktop, canary rects at their exact outward bounds, lettering on top. */
export function composeCapture(base: Uint8ClampedArray, sim: Simulation, secrets: Secrets): Uint8ClampedArray<ArrayBuffer> {
  const frame = new Uint8ClampedArray(base)
  const words = pixelWords(frame)
  const d = sim.display
  for (const [rect, glyphs] of [[sim.field, secrets.field], [sim.vault, secrets.vault]] as const) {
    const exact = logicalToFrameRect(rect, d, 0)
    if (!exact) continue
    paintRect(frame, d.frame_width, exact, CANARY_RGBA)
    // Unclamped origin, so lettering slides off the frame with its window.
    const x0 = divEuclid((rect.x - d.origin_x) * d.scale_percent, 100)
    const y0 = divEuclid((rect.y - d.origin_y) * d.scale_percent, 100)
    for (let y = exact.y; y < exact.y + exact.height; y++) {
      for (let x = exact.x; x < exact.x + exact.width; x++) {
        const gx = x - x0
        if (gx < glyphs.width && glyphs.on[(y - y0) * glyphs.width + gx]) words[y * d.frame_width + x] = WHITE_WORD
      }
    }
  }
  return frame
}

/** Copies the frame to a canvas, showing canary words as crimson. */
export function present(canvas: HTMLCanvasElement, frame: Uint8ClampedArray, width: number, height: number, scratch: ImageData | null): ImageData {
  const image = scratch?.width === width && scratch.height === height ? scratch : new ImageData(width, height)
  const from = pixelWords(frame)
  const to = pixelWords(image.data)
  for (let i = 0; i < to.length; i++) to[i] = from[i] === CANARY_WORD ? CRIMSON_WORD : from[i]!
  if (canvas.width !== width || canvas.height !== height) {
    canvas.width = width
    canvas.height = height
  }
  canvas.getContext('2d')!.putImageData(image, 0, 0)
  return image
}

export function pixelAt(frame: Uint8ClampedArray, frameWidth: number, x: number, y: number): Rgba {
  const i = (y * frameWidth + x) * 4
  return [frame[i]!, frame[i + 1]!, frame[i + 2]!, frame[i + 3]!]
}
