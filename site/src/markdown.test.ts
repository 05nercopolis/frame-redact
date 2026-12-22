import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import readme from '../../README.md?raw'
import security from '../../SECURITY.md?raw'
import { fences, inline, listItems, tableRows } from './markdown'

describe('README.md fences', () => {
  it('finds the CLI commands in the order the page labels them', () => {
    const bash = fences(readme, 'bash')
    expect(bash.slice(0, 4)).toEqual([
      'cargo build --release',
      'frame-redact plan scene.json --margin 2',
      'frame-redact plan scene.json --fail-on-full-frame',
      'frame-redact redact \\\n  --scene scene.json \\\n  --in capture.rgba \\\n  --out redacted.rgba \\\n  --margin 2',
    ])
  })

  it('finds one valid scene.json and one Rust snippet', () => {
    const json = fences(readme, 'json')
    expect(json).toHaveLength(1)
    expect(JSON.parse(json[0]!).display.origin_x).toBe(-1920)
    const rust = fences(readme, 'rust')
    expect(rust).toHaveLength(1)
    expect(rust[0]).toContain('redact_frame(&mut rgba, &scene, DEFAULT_MARGIN_PX)?')
  })
})

describe('SECURITY.md', () => {
  it('parses the STRIDE table', () => {
    const [head, ...rows] = tableRows(security, 'Threat Model (STRIDE Summary)')
    expect(head).toEqual(['Threat', 'Visual-Agent Leak Vector', '`frame-redact` Control', 'Caller Responsibility'])
    expect(rows.map((r) => r[0])).toEqual([
      '**Spoofing**', '**Tampering**', '**Repudiation**', '**Information Disclosure**', '**Denial of Service**', '**Elevation of Privilege**',
    ])
    expect(rows.every((r) => r.length === 4)).toBe(true)
    expect(rows[2]![3]).toBe('Log receipts without logging raw window titles')
  })

  it('parses the CVD steps and response targets without mixing them', () => {
    const steps = listItems(security, 'Coordinated Vulnerability Disclosure (CVD)')
    expect(steps).toHaveLength(2)
    expect(steps[0]).toContain('Report a vulnerability')
    expect(listItems(security, 'Response Targets')).toEqual([
      '**Acknowledgement:** within 48 hours.',
      '**Triage:** within 7 calendar days.',
      '**Patch & regression test:** target within 30 calendar days.',
    ])
  })

  it('throws when a heading is renamed, so the build fails instead of rendering nothing', () => {
    expect(() => tableRows(security, 'Gone')).toThrow('Gone')
  })
})

it('renders inline code and bold, and escapes the rest', () => {
  expect(renderToStaticMarkup(inline('**A** `b == c` <i>'))).toBe('<strong>A</strong> <code>b == c</code> &lt;i&gt;')
})
