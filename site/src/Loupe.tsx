import { useEffect, useRef } from 'react'
import { type PixelRect, logicalToFrameRect } from './engine/engine'
import { CANARY_RGBA } from './engine/pixels'
import type { Simulation } from './engine/simulation'
import { pixelAt } from './paint'

const ZOOM = 8
const CELLS = 21
const SIZE = ZOOM * CELLS

const inside = (r: PixelRect, x: number, y: number) => x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height
const hex = (v: number) => v.toString(16).toUpperCase().padStart(2, '0')

export function Loupe({ sim, frame, masks, point, anchor, onAnchor }: {
  sim: Simulation
  frame: Uint8ClampedArray
  masks: PixelRect[]
  point: { x: number; y: number }
  anchor: 'vault' | 'field' | null
  onAnchor: (a: 'vault' | 'field') => void
}) {
  const ref = useRef<HTMLCanvasElement>(null)
  const { display: d, vault, field } = sim

  useEffect(() => {
    const canvas = ref.current!
    const dpr = Math.ceil(window.devicePixelRatio || 1)
    canvas.width = SIZE * dpr
    canvas.height = SIZE * dpr
    const ctx = canvas.getContext('2d')!
    ctx.scale(dpr, dpr)
    ctx.fillStyle = '#eceae4'
    ctx.fillRect(0, 0, SIZE, SIZE)
    const left = point.x - (CELLS - 1) / 2
    const top = point.y - (CELLS - 1) / 2
    for (let cy = 0; cy < CELLS; cy++) {
      for (let cx = 0; cx < CELLS; cx++) {
        const x = left + cx
        const y = top + cy
        if (x < 0 || y < 0 || x >= d.frame_width || y >= d.frame_height) continue
        const [r, g, b, a] = pixelAt(frame, d.frame_width, x, y)
        const canary = [r, g, b, a].every((v, i) => v === CANARY_RGBA[i])
        ctx.fillStyle = canary ? '#dc2626' : `rgb(${r} ${g} ${b})`
        ctx.fillRect(cx * ZOOM, cy * ZOOM, ZOOM, ZOOM)
      }
    }
    ctx.strokeStyle = 'rgb(140 136 126 / 0.35)'
    ctx.lineWidth = 1
    ctx.beginPath()
    for (let i = 1; i < CELLS; i++) {
      ctx.moveTo(i * ZOOM + 0.5, 0)
      ctx.lineTo(i * ZOOM + 0.5, SIZE)
      ctx.moveTo(0, i * ZOOM + 0.5)
      ctx.lineTo(SIZE, i * ZOOM + 0.5)
    }
    ctx.stroke()
    // True logical edges, which can cut through the middle of a pixel.
    ctx.strokeStyle = '#2563eb'
    ctx.lineWidth = 2
    const k = d.scale_percent / 100
    for (const r of [vault, field]) {
      ctx.strokeRect(
        ((r.x - d.origin_x) * k - left) * ZOOM, ((r.y - d.origin_y) * k - top) * ZOOM,
        r.width * k * ZOOM, r.height * k * ZOOM,
      )
    }
    const mid = ((CELLS - 1) / 2) * ZOOM
    ctx.strokeStyle = '#161614'
    ctx.lineWidth = 3
    ctx.strokeRect(mid, mid, ZOOM, ZOOM)
    ctx.strokeStyle = '#ffffff'
    ctx.lineWidth = 1
    ctx.strokeRect(mid, mid, ZOOM, ZOOM)
  }, [frame, point, d, vault, field])

  const rgba = pixelAt(frame, d.frame_width, point.x, point.y).map(hex).join(' ')
  const secret = [vault, field].some((r) => {
    const exact = logicalToFrameRect(r, d, 0)
    return exact && inside(exact, point.x, point.y)
  })
  const masked = masks.some((r) => inside(r, point.x, point.y))
  const verdict = masked ? 'Masked' : secret ? 'Exposed secret' : 'Safe pixel'
  const logical = (px: number, origin: number) => (origin + (px * 100) / d.scale_percent).toFixed(2)

  return (
    <div className="loupe">
      <canvas ref={ref} role="img" aria-label={`Loupe at 8 times zoom, pixel ${point.x}, ${point.y}: ${verdict}`} />
      <div>
        <h2>8x loupe</h2>
        <dl>
          <div><dt>Frame px</dt><dd>{point.x}, {point.y}</dd></div>
          <div><dt>Logical</dt><dd>{logical(point.x, d.origin_x)}, {logical(point.y, d.origin_y)}</dd></div>
          <div><dt>RGBA</dt><dd>{rgba}</dd></div>
          <div><dt>Pixel</dt><dd className={masked ? 'masked' : secret ? 'exposed' : undefined}>{verdict}</dd></div>
        </dl>
        <div className="jumps" role="group" aria-label="Jump the loupe to">
          <button type="button" aria-pressed={anchor === 'vault'} onClick={() => onAnchor('vault')}>Vault corner</button>
          <button type="button" aria-pressed={anchor === 'field'} onClick={() => onAnchor('field')}>Field corner</button>
        </div>
      </div>
    </div>
  )
}
