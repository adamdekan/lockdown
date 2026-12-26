<script setup lang="ts">
import type { AuditEvent } from '~/utils/types'

interface Chain { node: string, kind: string, events: number, last?: string, error?: string }
const { net } = useNet()
const api = useApi()
const route = useRoute()
const toast = useToast()
const f = reactive({ q: String(route.query.q || ''), type: '-flow', outcome: String(route.query.outcome || 'all'), who: String(route.query.who || ''), resource: String(route.query.resource || ''), hours: 0 })
const page = ref(1), size = 50
const params = computed(() => {
  const p = new URLSearchParams()
  for (const k of ['q', 'who', 'resource'] as const) if (f[k]) p.set(k, f[k])
  if (f.type !== 'all') p.set('type', f.type)
  if (f.outcome !== 'all') p.set('outcome', f.outcome)
  if (f.hours) p.set('from', new Date(Date.now() - f.hours * 36e5).toISOString())
  return p
})
const { data, error, refresh } = usePoll(() => { const p = new URLSearchParams(params.value); p.set('limit', String(size)); p.set('offset', String((page.value - 1) * size)); return net.value.is_auditor ? api.get<{ total: number, events: AuditEvent[], chains: Chain[], types: string[] }>('audit?' + p) : Promise.resolve(undefined) }, 4000)
let timer: ReturnType<typeof setTimeout>
watch(f, () => { page.value = 1; clearTimeout(timer); timer = setTimeout(refresh, 250) })
watch(page, refresh)
const bad = computed(() => data.value?.chains.filter(c => c.error) || [])
const sum = computed(() => data.value?.chains.reduce((n, c) => n + c.events, 0) || 0)
async function save(format: string) {
  try { const p = new URLSearchParams(params.value); p.set('format', format); download('audit-log.' + (format === 'json' ? 'jsonl' : 'csv'), await (await api.raw('audit/export?' + p)).blob()) } catch (e) { toast.add({ title: (e as Error).message, color: 'error' }) }
}
const chains = ref(false)
</script>

<template>
  <div>
    <PageHead title="Audit log" text="Every device signs its own entries and links each one to the one before. This page checks all signatures itself."><UDropdownMenu v-if="net.is_auditor" :items="[{ label: 'CSV, for spreadsheets', onSelect: () => save('csv') }, { label: 'JSON lines, for a SIEM', onSelect: () => save('json') }]"><UButton color="neutral" variant="subtle" icon="i-lucide-download" trailing-icon="i-lucide-chevron-down">Export</UButton></UDropdownMenu></PageHead>
    <Panel v-if="!net.is_auditor"><Nothing icon="i-lucide-lock-keyhole" title="Only auditors can read the log" :text="`Auditors here: ${net.policy?.auditors?.map(a => a.user).join(', ') || 'none'}.`" /></Panel>
    <template v-else>
      <button v-if="data" type="button" class="w-full text-left rounded-lg ring px-4 lg:px-5 py-3 mb-4 flex items-center gap-3 cursor-pointer" :class="bad.length ? 'ring-error bg-error/10' : 'ring-default bg-default'" :aria-expanded="chains" @click="chains = !chains"><UIcon :name="bad.length ? 'i-lucide-shield-alert' : 'i-lucide-shield-check'" class="size-6" :class="bad.length ? 'text-error' : 'text-success'" /><span class="flex-1"><b class="font-medium">{{ bad.length ? `The log of ${bad.map(b => b.node).join(', ')} was changed or is incomplete` : 'The log is intact' }}</b><span class="block text-sm text-muted num">{{ plural(sum, 'signed event') }} from {{ plural(data.chains.length, 'device') }} checked</span></span><UIcon name="i-lucide-chevron-down" class="size-5 transition" :class="chains && 'rotate-180'" /></button>
      <Panel v-if="chains" flush class="mb-4"><table class="grid-table"><thead><tr><th>Device</th><th>Events</th><th>Last entry</th><th>Check</th></tr></thead><tbody><tr v-for="c in data!.chains" :key="c.node"><td data-lead><b class="font-medium">{{ c.node }}</b></td><td data-label="Events" class="num">{{ c.events }}</td><td data-label="Last entry">{{ c.last ? stamp(c.last) : '' }}</td><td data-label="Check"><span :class="c.error ? 'text-error' : 'text-success'">{{ c.error || 'complete and signed' }}</span></td></tr></tbody></table></Panel>
      <Panel flush>
        <div class="p-3 lg:px-5 grid grid-cols-2 md:flex md:flex-wrap items-center gap-2"><UInput v-model="f.q" size="sm" icon="i-lucide-search" placeholder="Search in everything" class="col-span-2 md:w-60" aria-label="Search the log" /><USelect v-model="f.outcome" size="sm" class="md:w-40" aria-label="Decision" :items="[{ label: 'All decisions', value: 'all' }, { label: 'Allowed', value: 'allow' }, { label: 'Denied', value: 'deny' }, { label: 'Needs approval', value: 'approval' }, { label: 'Needs sign-on', value: 'sso' }, { label: 'Needs a task', value: 'task' }]" /><USelect v-model="f.type" size="sm" class="md:w-48" aria-label="Kind of event" :items="[{ label: 'All but connections', value: '-flow' }, { label: 'All events', value: 'all' }, ...(data?.types || []).map(t => ({ label: eventName(t), value: t }))]" /><USelect v-model="f.hours" size="sm" class="md:w-36" aria-label="Period" :items="[{ label: 'Any time', value: 0 }, { label: 'Last hour', value: 1 }, { label: 'Last 24 hours', value: 24 }, { label: 'Last 7 days', value: 168 }]" />
          <UBadge v-for="k in (['who', 'resource'] as const).filter(k => f[k])" :key="k" color="primary" variant="subtle" class="gap-1">{{ f[k] }}<button type="button" class="cursor-pointer grid" :aria-label="'Remove filter ' + f[k]" @click="f[k] = ''"><UIcon name="i-lucide-x" class="size-3.5" /></button></UBadge>
          <span class="text-sm text-muted num md:ml-auto">{{ plural(data?.total || 0, 'event') }}</span></div>
        <p v-if="error" role="alert" class="px-5 pb-3 text-sm text-error">{{ error }}</p>
        <EventList :events="data?.events || []" />
        <div v-if="(data?.total || 0) > size" class="p-3 flex justify-center border-t border-default"><UPagination v-model:page="page" :total="data!.total" :items-per-page="size" size="sm" /></div>
      </Panel>
    </template>
  </div>
</template>
