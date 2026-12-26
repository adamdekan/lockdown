import { mkdirSync, writeFileSync } from 'node:fs'

// Notes which packages end up in the page, for the licenses that ship with it
// (scripts/notices.py).
export const bundled = (page: string) => ({
  name: 'bundled',
  apply: 'build' as const,
  generateBundle(this: { environment?: { name: string } }, _: unknown, bundle: Record<string, { type: string, modules?: Record<string, unknown> }>) {
    if (this.environment && this.environment.name !== 'client') return
    const seen = new Set<string>()
    for (const c of Object.values(bundle)) for (const id of Object.keys(c.modules || {})) {
      const m = id.replaceAll('\\', '/').match(/.*\/node_modules\/((?:@[^/]+\/)?[^/]+)\//)
      if (m) seen.add(m[1]!)
    }
    if (!seen.size) return
    mkdirSync(import.meta.dirname + '/.bundled', { recursive: true })
    writeFileSync(`${import.meta.dirname}/.bundled/${page}.json`, JSON.stringify([...seen].sort(), null, 1) + '\n')
  }
})
