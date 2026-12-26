import { globSync, readFileSync } from 'node:fs'
import { bundled } from './bundled'

// The page is a static build that the lockdown binary carries and serves on
// the person's own device. No server side code, no request to other hosts.
export default defineNuxtConfig({
  buildId: process.env.LOCKDOWN_VERSION || 'dev',
  compatibilityDate: '2026-12-01',
  modules: ['@nuxt/ui'],
  ssr: false,
  devtools: { enabled: false },
  telemetry: false,
  css: ['~/assets/main.css'],
  ui: { fonts: false, theme: { colors: ['primary', 'neutral', 'success', 'warning', 'error', 'info'] } },
  icon: {
    provider: 'none',
    fallbackToApi: false,
    clientBundle: { scan: false, sizeLimitKb: 512, icons: icons() }
  },
  colorMode: { preference: 'system', fallback: 'light', storageKey: 'lockdown-color' },
  app: {
    head: {
      title: 'Lockdown',
      htmlAttrs: { lang: 'en' },
      meta: [
        { name: 'viewport', content: 'width=device-width, initial-scale=1, viewport-fit=cover' },
        { name: 'theme-color', content: '#ffffff', media: '(prefers-color-scheme: light)' },
        { name: 'theme-color', content: '#0b0d12', media: '(prefers-color-scheme: dark)' }
      ],
      link: [{ rel: 'icon', type: 'image/svg+xml', href: '/icon.svg' }]
    }
  },
  nitro: { preset: 'static', prerender: { routes: ['/'], crawlLinks: false }, output: { publicDir: '../cmd/lockdown/web' } },
  vite: { plugins: [bundled('console')], build: { chunkSizeWarningLimit: 900, assetsInlineLimit: 0 } },
  typescript: { strict: true, typeCheck: false }
})

// The icons in the source, and those the component library uses by default.
// They are bundled, because the page may not load anything from elsewhere.
function icons() {
  const own = globSync('app/**/*.{vue,ts}').flatMap(f => [...readFileSync(f, 'utf8').matchAll(/i-lucide-([a-z0-9-]+)/g)].map(m => m[1]!))
  const library = ['arrow-down', 'arrow-left', 'arrow-right', 'arrow-up', 'arrow-up-right', 'check', 'chevron-down', 'chevron-left', 'chevron-right', 'chevron-up',
    'chevrons-left', 'chevrons-right', 'circle-alert', 'circle-check', 'circle-x', 'copy', 'copy-check', 'ellipsis', 'eye', 'eye-off', 'file', 'folder', 'folder-open',
    'grip-vertical', 'hash', 'info', 'lightbulb', 'loader-circle', 'menu', 'minus', 'monitor', 'moon', 'panel-left-close', 'panel-left-open', 'plus', 'search', 'square',
    'sun', 'triangle-alert', 'upload', 'x']
  return [...new Set([...own, ...library])].map(n => 'lucide:' + n)
}
