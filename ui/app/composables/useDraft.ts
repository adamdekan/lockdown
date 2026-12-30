import type { Doc } from '~/utils/types'

const draft = ref<Doc>()
const base = ref(0)
const reviewing = ref(false)
const store = 'lockdown-draft'

// Changes to the policy are collected here and take effect only after a review
// and an admin's signature. A policy holds no secret values.
export function useDraft() {
  const { net } = useNet()
  // The order of the keys doesn't count: a form adds them in another one than the server.
  const plain = (d?: Doc | null) => JSON.stringify(d, (_, v) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : 1)) : v)
  const same = (a?: Doc | null, b?: Doc | null) => plain(a) === plain(b)
  if (!draft.value) {
    try {
      const s = JSON.parse(sessionStorage.getItem(store) || 'null')
      if (s) { draft.value = s.doc; base.value = s.base }
    } catch { /* a draft from an older version */ }
  }
  const doc = computed<Doc>(() => draft.value || net.value?.policy || { epoch: 0, created: '', dns: {}, cedar: '', offline_max: '24h' })
  const dirty = computed(() => !!draft.value && !same(draft.value, net.value?.policy))
  const stale = computed(() => dirty.value && base.value !== (net.value?.policy?.epoch || 0))
  const sections = computed(() => {
    if (!dirty.value) return []
    const a = (net.value?.policy || {}) as Record<string, unknown>, b = draft.value as unknown as Record<string, unknown>
    const names: Record<string, string> = { resources: 'resources', groups: 'groups', secrets: 'vault', stores: 'secrets managers', cedar: 'rules', tests: 'tests', routes: 'routes', security_keys: 'security keys', phones: 'phone pages', oidc: 'sign-on', dns: 'DNS', control: 'control servers', relays: 'relays', auditors: 'auditors', offline_max: 'offline limit' }
    return Object.keys(names).filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map(k => names[k]!)
  })
  function set(d: Doc) {
    if (!dirty.value) base.value = net.value?.policy?.epoch || 0
    draft.value = d
    sessionStorage.setItem(store, JSON.stringify({ doc: d, base: base.value }))
  }
  function edit(f: (d: Doc) => void) {
    const d = JSON.parse(JSON.stringify(doc.value)) as Doc
    f(d)
    set(d)
  }
  function discard() {
    draft.value = undefined
    sessionStorage.removeItem(store)
  }
  return { doc, dirty, stale, base, sections, edit, set, discard, reviewing, rebase: () => { base.value = net.value?.policy?.epoch || 0; set(doc.value) } }
}
