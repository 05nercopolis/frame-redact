import { type ReactNode, useEffect, useState } from 'react'
import readme from '../../README.md?raw'
import security from '../../SECURITY.md?raw'
import './docs.css'
import { type RedactReason, SENSITIVE_PROCESSES, SENSITIVE_TITLE_KEYWORDS, SENSITIVE_WINDOW_CLASSES } from './engine/engine'
import { fences, inline, listItems, tableRows } from './markdown'

const REPO = 'https://github.com/05nercopolis/frame-redact'

// Listed in the order plan_redactions evaluates them.
const REASONS: Record<RedactReason, [scope: string, trigger: string]> = {
  invalid_display_geometry: ['Full frame', '`scale_percent` outside `50..=800`, or any logical or frame dimension is `0`'],
  missing_metadata: ['Full frame', '`metadata_complete == false`, or `windows` is empty'],
  no_focused_window: ['Full frame', 'No window satisfies `is_visible && is_focused`'],
  elevated_window: ['Whole window', '`is_elevated == true`'],
  sensitive_process: ['Whole window', '`process_name` is on the process list, after stripping the path and `.exe`, ignoring case'],
  sensitive_window_class: ['Whole window', '`window_class` is on the class list, trimmed, ignoring case'],
  sensitive_title: ['Whole window', '`title` contains a listed keyword as a whole word, ignoring case'],
  password_control: ['Control rect only', '`is_password == true` in a window that no window rule matched'],
  secret_control: ['Control rect only', '`is_secret == true`, and `is_password` is not set, in a window that no window rule matched'],
}

const [build, plan, planStrict, redact] = fences(readme, 'bash')
const [sceneJson] = fences(readme, 'json')
const [rustExample] = fences(readme, 'rust')

const EXIT_CODES = [
  ['0', 'Success.'],
  ['1', '`--fail-on-full-frame` was set and the plan is a fail-closed blackout.'],
  ['2', 'Invalid arguments, malformed JSON, or an I/O or buffer error.'],
] as const

/** Explicit roles keep table semantics when the narrow layout switches cells to display: block. */
function Table({ label, head, rows }: { label: string; head: string[]; rows: ReactNode[][] }) {
  return (
    <table className="docs-table" role="table" aria-label={label}>
      <thead role="rowgroup">
        <tr role="row">{head.map((h) => <th key={h} role="columnheader" scope="col">{inline(h)}</th>)}</tr>
      </thead>
      <tbody role="rowgroup">
        {rows.map((row, r) => (
          <tr key={r} role="row">
            {row.map((cell, c) => c === 0
              ? <th key={c} role="rowheader" scope="row">{cell}</th>
              : <td key={c} role="cell"><span className="docs-cell-label" aria-hidden="true">{inline(head[c]!)}</span><span>{cell}</span></td>)}
          </tr>
        ))}
      </tbody>
    </table>
  )
}

const COPY_TEXT = { idle: 'Copy', copied: 'Copied', failed: 'Copy failed' }

function CodeBlock({ title, code, tall }: { title: string; code: string; tall?: boolean }) {
  const [status, setStatus] = useState<keyof typeof COPY_TEXT>('idle')
  useEffect(() => {
    if (status !== 'copied') return
    const timer = setTimeout(() => setStatus('idle'), 2000)
    return () => clearTimeout(timer)
  }, [status])

  async function copy() {
    try {
      await navigator.clipboard.writeText(code)
      setStatus('copied')
    } catch {
      setStatus('failed')
    }
  }

  return (
    <figure className="docs-code">
      <figcaption>
        <span>{inline(title)}</span>
        <button type="button" onClick={copy} data-status={status} aria-label={`Copy: ${title.replaceAll('`', '')}`}>
          {COPY_TEXT[status]}
        </button>
      </figcaption>
      <pre tabIndex={0} role="region" aria-label={title.replaceAll('`', '')} className={tall ? 'docs-tall' : undefined}><code>{code}</code></pre>
      <p role="status" className={status === 'failed' ? 'docs-copy-error' : 'visually-hidden'}>
        {status === 'copied' && 'Copied to clipboard.'}
        {status === 'failed' && 'The browser refused clipboard access. Select the text and copy it by hand.'}
      </p>
    </figure>
  )
}

const TermList = ({ terms }: { terms: string[] }) => (
  <ul className="docs-terms">
    {terms.map((t) => <li key={t}><code lang={/\p{Script=Devanagari}/u.test(t) ? 'hi' : undefined}>{t}</code></li>)}
  </ul>
)

export function Docs() {
  return (
    <>
      <section id="policy" className="docs-section" aria-labelledby="policy-title">
        <div className="docs-aside">
          <h2 id="policy-title">What gets masked, and why</h2>
          <p>The first three rules black out the whole frame. The rest mask one window or one control. Rules run top to bottom.</p>
        </div>
        <div className="docs-body">
          <Table
            label="RedactReason variants"
            head={['`RedactReason`', 'Masks', 'Trigger']}
            rows={Object.entries(REASONS).map(([reason, [scope, trigger]]) => [<code>{reason}</code>, scope, inline(trigger)])}
          />
          <p className="docs-note">
            {inline('An elevated window is masked on its own: `elevated_window` leaves `fail_closed_full_frame` at `false`. A window gets one reason, the first that matches. Hidden windows are skipped.')}
          </p>

          <div className="docs-lists">
            <div>
              <h3>Sensitive processes</h3>
              <TermList terms={SENSITIVE_PROCESSES} />
            </div>
            <div>
              <h3>Window classes</h3>
              <TermList terms={SENSITIVE_WINDOW_CLASSES} />
            </div>
            <div>
              <h3>Title keywords, English and Hindi</h3>
              <TermList terms={SENSITIVE_TITLE_KEYWORDS} />
              <p>{inline('Matched on word boundaries, so `Design internal architecture` does not trip `sign in`. Hindi vowel signs count as part of the word.')}</p>
            </div>
            <div>
              <h3>Control flags</h3>
              <TermList terms={['is_password', 'is_secret']} />
              <p>{inline('If both are set, the reason is `password_control`.')}</p>
            </div>
          </div>
        </div>
      </section>

      <section id="cli" className="docs-section" aria-labelledby="cli-title">
        <div className="docs-aside">
          <h2 id="cli-title">Run it from the CLI or from Rust</h2>
          <p>{inline('`plan` prints the regions. `redact` masks a raw `RGBA8` file and prints the receipt.')}</p>
          <h3>Exit codes</h3>
          <dl className="docs-exit">
            {EXIT_CODES.map(([exit, meaning]) => <div key={exit}><dt><code>{exit}</code></dt><dd>{inline(meaning)}</dd></div>)}
          </dl>
        </div>
        <div className="docs-body">
          <CodeBlock title="Build the binary" code={build!} />
          <CodeBlock title="Plan redactions from a scene snapshot" code={plan!} />
          <CodeBlock title="Fail a CI job or capture hook on a full-frame blackout" code={planStrict!} />
          <CodeBlock title="Redact a raw RGBA8 frame" code={redact!} />
          <CodeBlock title="Sample `scene.json`: 150% monitor left of the primary" code={sceneJson!} tall />
          <CodeBlock title="Call `redact_frame` from Rust" code={rustExample!} tall />
        </div>
      </section>
    </>
  )
}

const [strideHead, ...strideRows] = tableRows(security, 'Threat Model (STRIDE Summary)')

export function SecurityFooter() {
  return (
    <footer id="security" className="docs-footer">
      <section className="docs-section" aria-labelledby="security-title">
        <div className="docs-aside">
          <h2 id="security-title">Threat model</h2>
          <p>Each threat has a part the engine handles and a part your capture code must handle. This table is read from <a href={`${REPO}/blob/main/SECURITY.md`}>SECURITY.md</a> at build time.</p>
        </div>
        <div className="docs-body">
          <Table label="STRIDE threat model" head={strideHead!} rows={strideRows.map((row) => row.map(inline))} />
        </div>
      </section>

      <section className="docs-section" aria-labelledby="cvd-title">
        <div className="docs-aside">
          <h2 id="cvd-title">Report a leak privately</h2>
          <p>One unmasked pixel is a vulnerability. So is a fail-open path, an integer overflow, or a receipt that leaks metadata.</p>
        </div>
        <div className="docs-body docs-cvd">
          <div>
            <h3>How to report</h3>
            <ol>{listItems(security, 'Coordinated Vulnerability Disclosure (CVD)').map((s) => <li key={s}>{inline(s)}</li>)}</ol>
            <a className="docs-button" href={`${REPO}/security/advisories/new`}>Open a private advisory</a>
          </div>
          <div>
            <h3>Response targets</h3>
            <ul>{listItems(security, 'Response Targets').map((s) => <li key={s}>{inline(s)}</li>)}</ul>
          </div>
        </div>
      </section>

      <nav className="docs-links" aria-label="Project links">
        <a href={REPO}>GitHub</a>
        <a href={`${REPO}/blob/main/SECURITY.md`}>SECURITY.md</a>
        <a href={`${REPO}/blob/main/LICENSE`}>MIT License</a>
      </nav>
    </footer>
  )
}
