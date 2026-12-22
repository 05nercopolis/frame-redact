import { useEffect } from 'react'
import { Docs, SecurityFooter } from './Docs'
import { Studio } from './Studio'

const REPO = 'https://github.com/05nercopolis/frame-redact'

export function App() {
  // The browser resolves #section before React has rendered it, so direct links need a second look.
  useEffect(() => {
    document.getElementById(location.hash.slice(1))?.scrollIntoView({ behavior: 'instant' })
  }, [])

  return (
    <>
      <a className="skip-link" href="#studio">Skip to the studio</a>
      <header className="site-header">
        <div className="site-title">
          <h1>frame-redact</h1>
          <p>Zero-Leak Multi-Monitor DPI Redaction</p>
        </div>
        <code className="lint">unsafe_code = "deny"</code>
        <nav aria-label="Page">
          <a href="#rounding">Rounding</a>
          <a href="#policy">Policy</a>
          <a href="#cli">CLI and Rust</a>
          <a href="#security">Threat model</a>
        </nav>
        <nav aria-label="Project">
          <a href={REPO}>GitHub</a>
          <a href={`${REPO}/blob/main/SECURITY.md`}>SECURITY.md</a>
        </nav>
      </header>
      <main>
        <Studio />
        <Docs />
      </main>
      <SecurityFooter />
    </>
  )
}
