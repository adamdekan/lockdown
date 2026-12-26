import { globSync, readFileSync } from 'node:fs'
import { bundled } from '../bundled'

// The page for approvals from a phone. A gateway serves it, see
// docs/security.md for what that means. It shares styles and helpers with the
// console, but nothing of the console itself is in it.
export default defineNuxtConfig({
  buildId: process.env.LOCKDOWN_VERSION || 'dev',
  compatibilityDate: '2026-12-01',
  modules: ['@nuxt/ui'],
  ssr: false,
  devtools: { enabled: false },
  telemetry: false,
  css: ['~/main.css'],
  ui: { fonts: false, theme: { colors: ['primary', 'neutral', 'success', 'warning', 'error'] } },
  icon: { provider: 'none', fallbackToApi: false, clientBundle: { scan: false, sizeLimitKb: 64, icons: icons() } },
  colorMode: { preference: 'system', fallback: 'light', storageKey: 'lockdown-color' },
  app: {
    head: {
      title: 'Lockdown',
      htmlAttrs: { lang: 'en' },
      meta: [
        { name: 'viewport', content: 'width=device-width, initial-scale=1, viewport-fit=cover' },
        { name: 'mobile-web-app-capable', content: 'yes' },
        { name: 'apple-mobile-web-app-title', content: 'Lockdown' },
        { name: 'theme-color', content: '#f6f7f9', media: '(prefers-color-scheme: light)' },
        { name: 'theme-color', content: '#0b0d12', media: '(prefers-color-scheme: dark)' }
      ],
      link: [{ rel: 'icon', type: 'image/svg+xml', href: '/icon.svg' }, { rel: 'apple-touch-icon', href: '/icon-180.png' }, { rel: 'manifest', href: '/manifest.webmanifest' }]
    }
  },
  nitro: { preset: 'static', prerender: { routes: ['/'], crawlLinks: false }, output: { publicDir: '../../internal/phone/web' } },
  vite: { plugins: [bundled('phone')], build: { assetsInlineLimit: 0 } },
  typescript: { strict: true, typeCheck: false }
})

function icons() {
  const here = import.meta.dirname
  const own = [...globSync('app/**/*.{vue,ts}', { cwd: here }), '../app/utils/format.ts'].flatMap(f => [...readFileSync(here + '/' + f, 'utf8').matchAll(/i-lucide-([a-z0-9-]+)/g)].map(m => m[1]!))
  return [...new Set([...own, 'loader-circle', 'x', 'check'])].map(n => 'lucide:' + n)
}
