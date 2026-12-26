// Takes the time of the build out of the finished pages, so that the same
// source gives the same bytes and anybody can check a release.
import { globSync, readFileSync, writeFileSync } from 'node:fs'

const time = '1000000000000'
for (const d of ['../cmd/lockdown/web', '../internal/phone/web']) {
  let n = 0
  const pin = (f, re) => {
    const old = readFileSync(f, 'utf8')
    const s = old.replace(re, (_, a, b) => { n++; return a + time + b })
    if (s !== old) writeFileSync(f, s)
  }
  for (const f of globSync(d + '/_nuxt/builds/**/*.json')) pin(f, /("timestamp":)\d{13}(\b)/g)
  for (const f of globSync(d + '/*.html')) pin(f, /(,)\d{13}([,\]])/g) // prerenderedAt
  if (n < 5) throw new Error(`${d}: the build looks different now, only ${n} times found`)
}
