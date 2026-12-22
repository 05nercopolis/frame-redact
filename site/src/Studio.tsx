import './studio.css'
import { type KeyboardEvent, type PointerEvent, useEffect, useMemo, useRef, useState } from 'react'
import {
  type PixelRect, type RedactionReceipt,
  countUniquePixels, divCeil, divEuclid, logicalToFrameRect, redactFrame,
} from './engine/engine'
import { CANARY_RGBA, countColor, paintRect } from './engine/pixels'
import {
  type Fault, type NaiveBug, type PresetId, type SimState, type Simulation,
  DEFAULT_STATE, PRESETS, SCALES, buildSimulation, naiveRects, receiptLeaks,
} from './engine/simulation'
import { Loupe } from './Loupe'
import { composeCapture, paintDesktop, paintSecrets, present } from './paint'

type Mode = 'raw' | 'naive' | 'redact'
type Probe = 'vault' | 'field' | { x: number; y: number }

const BUGS: Record<NaiveBug, { label: string; note: string }> = {
  scale: { label: 'Skips DPI scale', note: 'Logical units are used as pixels, so masks land short and small.' },
  origin: { label: 'Drops origin', note: 'Negative x stays negative, so every mask falls off the frame.' },
  truncate: { label: 'Truncates', note: 'Truncation shaves off the last row and column. See the loupe.' },
}

const FAULTS: Record<Fault, { label: string; note: string }> = {
  metadata: { label: 'metadata_complete = false', note: 'Full frame' },
  unfocus: { label: 'Unfocus all windows', note: 'Full frame' },
  scale: { label: 'Invalid DPI scale (0%)', note: 'Full frame' },
  elevate: { label: 'Elevate window (UAC)', note: 'notepad.exe only' },
}

const n = (v: number) => v.toLocaleString('en-US')
const clamp = (v: number, lo: number, hi: number) => Math.min(Math.max(v, lo), hi)
const pct = (v: number, of: number) => `${(v / of) * 100}%`

function Segmented<T extends string | number>({ legend, name, options, value, onChange, hideLegend }: {
  legend: string
  name: string
  options: readonly { value: T; label: string }[]
  value: T
  onChange: (v: T) => void
  hideLegend?: boolean
}) {
  return (
    <fieldset className={`segmented segmented-${name}`}>
      <legend className={hideLegend ? 'visually-hidden' : undefined}>{legend}</legend>
      <div>
        {options.map((o) => (
          <label key={o.value}>
            <input type="radio" name={name} checked={o.value === value} onChange={() => onChange(o.value)} />
            <span>{o.label}</span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}

/** Moves by one step per arrow key, ten with Shift. Returns null for other keys. */
function arrowDelta(e: KeyboardEvent): [number, number] | null {
  const dir = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key]
  if (!dir) return null
  e.preventDefault()
  const step = e.shiftKey ? 10 : 1
  return [dir[0]! * step, dir[1]! * step]
}

export function Studio() {
  const [state, setState] = useState<SimState>(DEFAULT_STATE)
  const [mode, setMode] = useState<Mode>('redact')
  const [probe, setProbe] = useState<Probe>('vault')
  const [fontsReady, setFontsReady] = useState(false)
  const update = (patch: Partial<SimState>) => setState((s) => ({ ...s, ...patch }))

  useEffect(() => {
    let live = true
    Promise.all([400, 600].map((w) => document.fonts.load(`${w} 12px "IBM Plex Mono"`)))
      .catch(() => {}) // The monospace fallback draws the same scene.
      .then(() => { if (live) setFontsReady(true) })
    return () => { live = false }
  }, [])

  const sim = useMemo(() => buildSimulation(state), [state])
  const { display, scene, vault, field } = sim

  // Desktop and lettering depend only on the monitor, so dragging reuses them.
  const layers = useMemo(() => {
    const still = buildSimulation({ ...DEFAULT_STATE, preset: state.preset, scale: state.scale })
    return { base: paintDesktop(still), secrets: paintSecrets(still) }
  }, [state.preset, state.scale, fontsReady])

  const result = useMemo(() => {
    const frame = composeCapture(layers.base, sim, layers.secrets)
    let masks: PixelRect[] = []
    let receipt: RedactionReceipt | null = null
    if (mode === 'naive') {
      masks = naiveRects(scene, state.bug)
      for (const r of masks) paintRect(frame, display.frame_width, r, [0, 0, 0, 255])
    } else if (mode === 'redact') {
      receipt = redactFrame(frame, scene, state.margin)
      masks = receipt.regions.map((r) => r.rect)
    }
    return {
      frame, masks, receipt,
      survivors: countColor(frame, CANARY_RGBA),
      maskedPixels: receipt?.masked_pixel_count ?? countUniquePixels(masks),
    }
  }, [layers, sim, mode, state.bug, state.margin])

  // An anchored probe sits on the trailing corner pixel of its rect, where truncation leaks.
  const probePoint = useMemo(() => {
    const max = { x: display.frame_width - 1, y: display.frame_height - 1 }
    if (typeof probe === 'object') return { x: clamp(probe.x, 0, max.x), y: clamp(probe.y, 0, max.y) }
    const r = logicalToFrameRect(probe === 'vault' ? vault : field, display, 0)
    return r ? { x: r.x + r.width - 1, y: r.y + r.height - 1 } : { x: 0, y: 0 }
  }, [probe, display, vault, field])

  const moveVault = (x: number, y: number) => {
    const { width, height } = PRESETS[state.preset].vaultSize
    update({
      vaultX: clamp(Math.round(x), -Math.floor(width / 2), display.logical_width - Math.ceil(width / 2)),
      vaultY: clamp(Math.round(y), -Math.floor(height / 2), display.logical_height - Math.ceil(height / 2)),
    })
  }

  return (
    <>
      <section id="studio" className="studio" aria-label="Multi-monitor DPI and canary studio" tabIndex={-1}>
        <div className="bench">
          <div className="mode-row">
            <Segmented
              legend="View" name="mode" hideLegend value={mode} onChange={setMode}
              options={[
                { value: 'raw', label: 'Raw capture' },
                { value: 'naive', label: 'Naive logical-rect bug' },
                { value: 'redact', label: 'frame-redact output' },
              ]}
            />
            <div className="mode-note">
              {mode === 'raw' && <p>Pre-redaction. Crimson marks the secrets: 1Password.exe and an <code>is_password</code> field.</p>}
              {mode === 'naive' && (
                <>
                  <Segmented
                    legend="Bug" name="bug" hideLegend value={state.bug} onChange={(bug) => update({ bug })}
                    options={(Object.keys(BUGS) as NaiveBug[]).map((value) => ({ value, label: BUGS[value].label }))}
                  />
                  <p>{result.survivors === 0 ? 'No leak at this setting. Try 125% or 150%.' : BUGS[state.bug].note}</p>
                </>
              )}
              {mode === 'redact' && <p>Drag the vault window, change the scale, or break the metadata. The count stays at zero.</p>}
            </div>
          </div>

          <Stage
            sim={sim} mode={mode} {...result} probe={probePoint}
            onProbe={setProbe} onMoveVault={moveVault}
            vaultRel={[state.vaultX, state.vaultY]}
          />

          <div className="controls">
            <Segmented
              legend="scale_percent" name="scale" value={state.scale} onChange={(scale) => update({ scale })}
              options={SCALES.map((value) => ({ value, label: `${value}%` }))}
            />
            <label className="margin">
              <span>margin_px <output>{state.margin}</output></span>
              <input
                type="range" min={0} max={4} step={1} value={state.margin}
                onChange={(e) => update({ margin: Number(e.target.value) })}
              />
            </label>
            <Segmented
              legend="origin_x" name="preset" value={state.preset}
              onChange={(preset: PresetId) => { update({ preset, ...PRESETS[preset].vaultStart }); setProbe('vault') }}
              options={[{ value: 'compact', label: '-400' }, { value: 'full', label: '-1920' }]}
            />
            <DesktopMap sim={sim} />
          </div>
        </div>

        <div className="panel">
          <Telemetry {...result} mode={mode} total={display.frame_width * display.frame_height} />

          <fieldset className="faults">
            <legend>Fault injection</legend>
            {(Object.keys(FAULTS) as Fault[]).map((id) => (
              <label key={id}>
                <input
                  type="checkbox" role="switch" checked={state.faults[id]}
                  onChange={(e) => update({ faults: { ...state.faults, [id]: e.target.checked } })}
                />
                <span>{FAULTS[id].label}</span>
                <small>{FAULTS[id].note}</small>
              </label>
            ))}
          </fieldset>

          <Loupe
            sim={sim} frame={result.frame} masks={result.masks} point={probePoint}
            anchor={typeof probe === 'string' ? probe : null} onAnchor={setProbe}
          />

          <Receipt receipt={result.receipt} sim={sim} />
        </div>
      </section>
      <Rounding sim={sim} margin={state.margin} />
    </>
  )
}

// --- Stage ---------------------------------------------------------------------------------

interface StageProps {
  sim: Simulation
  mode: Mode
  frame: Uint8ClampedArray
  receipt: RedactionReceipt | null
  survivors: number
  probe: { x: number; y: number }
  vaultRel: [number, number]
  onProbe: (p: { x: number; y: number }) => void
  onMoveVault: (x: number, y: number) => void
}

function Stage({ sim, mode, frame, receipt, survivors, probe, vaultRel, onProbe, onMoveVault }: StageProps) {
  const { display: d, vault, field } = sim
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const scratch = useRef<ImageData | null>(null)
  const screenRef = useRef<HTMLDivElement>(null)
  const drag = useRef<{ kind: 'vault' | 'probe'; px: number; py: number; from: [number, number]; moved: boolean } | null>(null)

  useEffect(() => {
    scratch.current = present(canvasRef.current!, frame, d.frame_width, d.frame_height, scratch.current)
  }, [frame, d.frame_width, d.frame_height])

  const step = d.logical_width / 8
  const xs = Array.from({ length: 9 }, (_, i) => i * step)
  const ys = Array.from({ length: Math.floor(d.logical_height / step) + 1 }, (_, i) => i * step)

  const startDrag = (kind: 'vault' | 'probe', from: [number, number]) => (e: PointerEvent) => {
    e.currentTarget.setPointerCapture(e.pointerId)
    drag.current = { kind, px: e.clientX, py: e.clientY, from, moved: false }
  }
  const onDrag = (e: PointerEvent) => {
    const g = drag.current
    if (!g || !e.currentTarget.hasPointerCapture(e.pointerId)) return
    const dx = e.clientX - g.px
    const dy = e.clientY - g.py
    if (!g.moved && Math.hypot(dx, dy) < 4) return
    g.moved = true
    const box = screenRef.current!.getBoundingClientRect()
    const units = g.kind === 'vault' ? d.logical_width : d.frame_width
    const x = g.from[0] + (dx / box.width) * units
    const y = g.from[1] + (dy / box.width) * units
    if (g.kind === 'vault') onMoveVault(x, y)
    else onProbe({ x: Math.round(x), y: Math.round(y) })
  }

  const full = receipt?.fail_closed_full_frame
  const place = (r: PixelRect) => ({
    left: pct(r.x, d.frame_width), top: pct(r.y, d.frame_height),
    width: pct(r.width, d.frame_width), height: pct(r.height, d.frame_height),
  })
  const logicalPlace = {
    left: pct(vault.x - d.origin_x, d.logical_width), top: pct(vault.y - d.origin_y, d.logical_height),
    width: pct(vault.width, d.logical_width), height: pct(vault.height, d.logical_height),
  }

  return (
    <figure className="stage" style={{ '--aspect': d.logical_width / d.logical_height } as React.CSSProperties}>
      <div className="ruler ruler-x" aria-hidden="true">
        {xs.map((x) => <span key={x} style={{ left: pct(x, d.logical_width) }}>{d.origin_x + x}</span>)}
      </div>
      <div className="ruler ruler-y" aria-hidden="true">
        {ys.map((y) => <span key={y} style={{ top: pct(y, d.logical_height) }}>{d.origin_y + y}</span>)}
      </div>
      <div
        className="screen" ref={screenRef}
        onClick={(e) => {
          // Keyboard clicks have no position; a drag that just ended is not a click.
          if (e.detail === 0 || drag.current?.moved) return
          const box = screenRef.current!.getBoundingClientRect()
          onProbe({
            x: Math.floor(((e.clientX - box.left) / box.width) * d.frame_width),
            y: Math.floor(((e.clientY - box.top) / box.height) * d.frame_height),
          })
        }}
        onPointerDownCapture={() => { drag.current = null }}
      >
        <canvas
          ref={canvasRef} role="img"
          aria-label={`Simulated ${d.frame_width} by ${d.frame_height} capture. ${survivors} canary pixels visible.`}
        />
        <svg viewBox={`${d.origin_x} ${d.origin_y} ${d.logical_width} ${d.logical_height}`} preserveAspectRatio="none" aria-hidden="true">
          <g className="grid">
            {xs.slice(1, -1).map((x) => <path key={`x${x}`} d={`M${d.origin_x + x} ${d.origin_y}v${d.logical_height}`} />)}
            {ys.slice(1).map((y) => <path key={`y${y}`} d={`M${d.origin_x} ${d.origin_y + y}h${d.logical_width}`} />)}
          </g>
          <g className="bounds">
            {[vault, field].map((r, i) => <rect key={i} x={r.x} y={r.y} width={r.width} height={r.height} />)}
          </g>
        </svg>
        {receipt?.regions.map((r, i) => (
          <div key={`${full}${i}`} className={full ? 'mask mask-full' : 'mask'} style={place(r.rect)}>
            <code>{r.reason}</code>
          </div>
        ))}
        <button
          type="button" className="vault" style={logicalPlace}
          aria-label="1Password.exe window. Arrow keys move it, Shift moves ten units."
          onPointerDown={startDrag('vault', vaultRel)} onPointerMove={onDrag}
          onKeyDown={(e) => {
            const delta = arrowDelta(e)
            if (delta) onMoveVault(vaultRel[0] + delta[0], vaultRel[1] + delta[1])
          }}
        />
        <button
          type="button" className="reticle"
          style={{ left: pct(probe.x + 0.5, d.frame_width), top: pct(probe.y + 0.5, d.frame_height) }}
          aria-label={`Loupe target at pixel ${probe.x}, ${probe.y}. Arrow keys move it one pixel, Shift moves ten.`}
          onPointerDown={startDrag('probe', [probe.x, probe.y])} onPointerMove={onDrag}
          onKeyDown={(e) => {
            const delta = arrowDelta(e)
            if (delta) onProbe({ x: probe.x + delta[0], y: probe.y + delta[1] })
          }}
        >
          <svg viewBox="0 0 32 32" aria-hidden="true">
            <path className="casing" d="M16 1v9M16 22v9M1 16h9M22 16h9M10 10h12v12H10z" />
            <path d="M16 1v9M16 22v9M1 16h9M22 16h9M10 10h12v12H10z" />
          </svg>
        </button>
      </div>
      <div className="ruler ruler-px" aria-hidden="true">
        {xs.map((x) => <span key={x} style={{ left: pct(x, d.logical_width) }}>{(x * d.scale_percent) / 100}</span>)}
      </div>
      <figcaption>
        <span className="key key-logical">Logical units, <code>origin_x = {d.origin_x}</code></span>
        <span className="key key-px">Frame pixels, {d.frame_width} x {d.frame_height}</span>
        {mode !== 'redact' && <span className="key key-canary">Canary <code>DE AD BE EF</code>, shown crimson</span>}
      </figcaption>
    </figure>
  )
}

/** Both monitors to scale, with the captured one outlined at its negative origin. */
function DesktopMap({ sim: { display: d } }: { sim: Simulation }) {
  const left = Math.min(d.origin_x, -400)
  return (
    <svg className="desktop-map" viewBox={`${left - 30} -30 ${1920 - left + 60} 1140`} role="img" aria-label={`Virtual desktop: captured monitor from x ${d.origin_x} to 0, primary monitor from x 0 to 1920.`}>
      <rect className="primary" x="0" y="0" width="1920" height="1080" />
      <text x="960" y="620" textAnchor="middle">primary</text>
      <rect className="captured" x={d.origin_x} y="0" width={d.logical_width} height={d.logical_height} />
    </svg>
  )
}

// --- Panel ---------------------------------------------------------------------------------

function Telemetry({ survivors, maskedPixels, masks, receipt, mode, total }: {
  survivors: number
  maskedPixels: number
  masks: PixelRect[]
  receipt: RedactionReceipt | null
  mode: Mode
  total: number
}) {
  return (
    <div className="telemetry">
      <dl>
        <div className={survivors === 0 ? 'ok' : 'leak'}>
          <dt>Surviving canary pixels</dt>
          <dd>{n(survivors)}</dd>
        </div>
        <div>
          <dt>Unique masked pixels, {((maskedPixels / total) * 100).toFixed(1)}%</dt>
          <dd>{n(maskedPixels)}</dd>
        </div>
        <div>
          <dt>Masked regions</dt>
          <dd>{receipt?.masked_region_count ?? masks.length}</dd>
        </div>
      </dl>
      <p className="verdict" role="status">
        {receipt ? (
          <>
            <code className={receipt.fail_closed_full_frame ? 'flag flag-on' : 'flag'}>
              fail_closed_full_frame: {String(receipt.fail_closed_full_frame)}
            </code>
            {receipt.reasons.map((r) => <code key={r} className="pill">{r}</code>)}
          </>
        ) : (
          <span>{mode === 'raw' ? 'No redaction applied.' : survivors ? 'Fails open: secrets leave the host.' : 'No leak here, but only by luck.'}</span>
        )}
      </p>
    </div>
  )
}

function Receipt({ receipt, sim }: { receipt: RedactionReceipt | null; sim: Simulation }) {
  if (!receipt) {
    return (
      <div className="receipt">
        <h2>RedactionReceipt</h2>
        <p className="empty">No receipt: this view never calls <code>redact_frame</code>. Switch to frame-redact output to see one.</p>
      </div>
    )
  }
  const json = JSON.stringify(receipt, null, 2)
  const checks = receiptLeaks(json, sim.scene)
  const leaked = checks.filter((c) => c.leaked).length
  return (
    <div className="receipt">
      <h2>RedactionReceipt</h2>
      <pre tabIndex={0} aria-label="RedactionReceipt JSON">
        {json.split('\n').map((line, i) => (
          <span key={i} className={line.includes('"fail_closed_full_frame": true') ? 'hot' : undefined}>{line}{'\n'}</span>
        ))}
      </pre>
      <div className={leaked ? 'privacy privacy-bad' : 'privacy'}>
        <p>{leaked} of {checks.length} scene strings appear in this receipt</p>
        <ul>{checks.map((c) => <li key={c.text}><code>{c.text}</code></li>)}</ul>
      </div>
    </div>
  )
}

// --- Rounding ------------------------------------------------------------------------------

/** The password field's horizontal edges, worked through with the live scale and margin. */
function Rounding({ sim: { display: d, field: f }, margin }: { sim: Simulation; margin: number }) {
  const s = d.scale_percent
  const start = f.x - d.origin_x
  const end = start + f.width
  const lead = divEuclid(start * s, 100)
  const trail = divCeil(end * s, 100)
  const cut = lead + divEuclid(f.width * s, 100)
  const short = trail - cut
  return (
    <section id="rounding" className="docs-section rounding">
      <h2>Why the edge pixel matters</h2>
      <div className="docs-body">
        <p>
          At {s}% the password field runs from pixel {(start * s) / 100} to {(end * s) / 100}.
          A partly covered pixel still carries secret color, so the mask has to round outward on both sides.
        </p>
        <dl>
          <div>
            <dt>Leading edge, floor</dt>
            <dd><code>floor(({f.x} - ({d.origin_x})) * {s} / 100) - {margin} = <b>{lead - margin}</b></code></dd>
          </div>
          <div>
            <dt>Trailing edge, ceil</dt>
            <dd><code>ceil(({f.x} + {f.width} - ({d.origin_x})) * {s} / 100) + {margin} = <b>{trail + margin}</b></code></dd>
          </div>
          <div className={short ? 'short' : undefined}>
            <dt>Truncated instead</dt>
            <dd>
              <code>{lead} + trunc({f.width} * {s} / 100) = <b>{cut}</b></code>
              <span>{short ? `${short} px short of ${trail}, for the full height of the field` : `Reaches ${trail}. This scale happens to divide evenly.`}</span>
            </dd>
          </div>
        </dl>
        <p>
          The arithmetic is integer only: <code>div_euclid</code> for the floor, a remainder check for the ceiling.
          The extra <code>margin_px</code> covers anti-aliased glyphs that bleed past the control, which this simulation does not paint.
        </p>
      </div>
    </section>
  )
}
