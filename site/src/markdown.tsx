// Just enough Markdown to render README.md and SECURITY.md content straight from the repository.
// shortcut: no escaped pipes, nested lists or links; use a real parser if the docs start using them.
import type { ReactNode } from 'react'

/** Lines between `heading` and the next heading. Throws if it is gone, so a doc edit cannot blank the page. */
function section(md: string, heading: string): string[] {
  const lines = md.split(/\r?\n/)
  const start = lines.findIndex((l) => /^#+ /.test(l) && l.replace(/^#+ /, '') === heading)
  if (start < 0) throw new Error(`heading not found: ${heading}`)
  const end = lines.findIndex((l, i) => i > start && /^#+ /.test(l))
  return lines.slice(start + 1, end < 0 ? undefined : end)
}

export const fences = (md: string, lang: string): string[] =>
  [...md.replace(/\r\n/g, '\n').matchAll(/^```(\w+)\n([\s\S]*?)\n```$/gm)].filter((m) => m[1] === lang).map((m) => m[2]!)

/** Header row first, then body rows; the `|---|` divider is dropped. */
export const tableRows = (md: string, heading: string): string[][] =>
  section(md, heading)
    .filter((l) => l.startsWith('|') && !l.startsWith('|---'))
    .map((l) => l.split('|').slice(1, -1).map((cell) => cell.trim()))

export const listItems = (md: string, heading: string): string[] =>
  section(md, heading).flatMap((l) => l.match(/^(?:-|\d+\.) (.*)$/)?.[1] ?? [])

export const inline = (text: string): ReactNode[] =>
  text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).filter(Boolean).map((part, i) => {
    if (part.startsWith('`')) return <code key={i}>{part.slice(1, -1)}</code>
    if (part.startsWith('**')) return <strong key={i}>{part.slice(2, -2)}</strong>
    return part
  })
