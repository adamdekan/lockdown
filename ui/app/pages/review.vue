<script setup lang="ts">
import type { Cell } from '~/utils/types'

interface Row { who: string, kind: string, user: string, cells: Cell[] }
const { net } = useNet()
const api = useApi()
const { data } = usePoll(() => api.get<Row[]>('matrix'), 10000)
watch(() => net.value.policy?.epoch, () => api.get<Row[]>('matrix').then((r) => { data.value = r }))
interface Approver { who: string, decisions: number, median: number, quick: number, rubber: boolean, resources: string[] }
const { data: speed } = usePoll(() => net.value.is_auditor ? api.get<Approver[]>('approvals?days=30') : Promise.resolve([] as Approver[]), 30000)
const secs = (n: number) => n < 90 ? `${n} s` : n < 5400 ? `${Math.round(n / 60)} min` : `${Math.round(n / 3600)} h`
const q = ref(''), kind = ref('all'), look = ref<{ row: Row, res: string }>()
const cols = computed(() => [...new Set((data.value || []).flatMap(r => r.cells.map(c => c.resource)))])
const rows = computed(() => (data.value || []).filter(r => (kind.value === 'all' || r.kind === kind.value) && r.who.toLowerCase().includes(q.value.toLowerCase())))
const of = (r: Row, res: string) => r.cells.filter(c => c.resource === res)
function sum(r: Row, res: string) {
  const l = of(r, res), a = l.filter(c => c.outcome === 'allow' && !c.limited).length, p = l.filter(c => c.outcome === 'allow').length, n = l.filter(c => c.outcome !== 'allow' && c.outcome !== 'deny').length
  return a === l.length ? 'all' : p ? 'some' : n ? 'ask' : 'none'
}
const marks: Record<string, [string, string, string]> = { all: ['i-lucide-check', 'bg-success/15 text-success', 'Everything'], some: ['i-lucide-check', 'bg-success/8 text-success/80 ring ring-inset ring-success/30', 'Part of it'], ask: ['i-lucide-hand', 'bg-warning/15 text-warning', 'After a step'], none: ['i-lucide-minus', 'text-dimmed/50', 'Nothing'] }
const title = (c: string) => c.replace('secret ', '')
function save() {
  const e = (s: string) => '"' + (/^[=+\-@]/.test(s) ? '\'' : '') + s.replaceAll('"', '""') + '"'
  download(`access-review-policy-${net.value.policy?.epoch}.csv`, [`"Policy version","${net.value.policy?.epoch}","Exported","${new Date().toISOString()}"`, '"Who","Kind","Answers for it","Resource","Action","Login","Decision","Rules","Reviewer decision"',
    ...rows.value.flatMap(r => r.cells.filter(c => c.outcome !== 'deny').map(c => [r.who, r.kind, r.user, c.resource, c.action, c.login || '', c.outcome + (c.limited ? ', with limits' : ''), (c.rules || []).join(' '), ''].map(e).join(',')))].join('\n'), 'text/csv')
}
</script>

<template>
  <div>
    <PageHead title="Access review" :text="`Who can do what under policy version ${net.policy?.epoch}. Computed from the signed rules, not from a list someone keeps.`"><UButton color="neutral" variant="subtle" icon="i-lucide-download" @click="save">Export for review</UButton></PageHead>
    <Panel flush>
      <div class="p-3 lg:px-5 flex flex-wrap gap-2 items-center"><UInput v-model="q" size="sm" icon="i-lucide-search" placeholder="Person or agent" class="w-full sm:w-56" aria-label="Filter" /><USelect v-model="kind" size="sm" class="w-36" aria-label="Kind" :items="[{ label: 'Everyone', value: 'all' }, { label: 'People', value: 'human' }, { label: 'AI agents', value: 'agent' }, { label: 'Services', value: 'service' }]" />
        <div class="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted sm:ml-auto"><span v-for="(m, k) in marks" :key="k" class="inline-flex items-center gap-1.5"><i class="size-5 rounded grid place-items-center not-italic" :class="m[1]"><UIcon :name="m[0]" class="size-3.5" /></i>{{ m[2] }}</span></div></div>
      <div class="overflow-x-auto border-t border-default hidden md:block">
        <table class="text-sm w-full"><thead><tr><th class="text-left font-medium px-5 py-2 sticky left-0 bg-default z-10 align-bottom text-muted text-xs">Who</th><th v-for="c in cols" :key="c" class="h-32 px-1 align-bottom font-medium text-xs"><span class="[writing-mode:vertical-rl] rotate-180 whitespace-nowrap inline-flex items-center gap-1.5"><UIcon v-if="c.startsWith('secret ')" name="i-lucide-lock-keyhole" class="size-3.5 text-muted" />{{ title(c) }}</span></th></tr></thead>
          <tbody><tr v-for="r in rows" :key="r.kind + r.who" class="border-t border-default"><th scope="row" class="text-left font-medium px-5 py-2 sticky left-0 bg-default z-10 whitespace-nowrap max-w-72 truncate">{{ r.who }}</th><td v-for="c in cols" :key="c" class="p-1 text-center"><button type="button" class="size-8 rounded-md inline-grid place-items-center cursor-pointer hover:outline-2 outline-primary" :class="marks[sum(r, c)]![1]" :aria-label="`${r.who}, ${title(c)}: ${marks[sum(r, c)]![2]}`" @click="look = { row: r, res: c }"><UIcon :name="marks[sum(r, c)]![0]" class="size-4" /></button></td></tr></tbody></table>
      </div>
      <div class="md:hidden border-t border-default divide-y divide-default"><details v-for="r in rows" :key="r.kind + r.who" class="px-4"><summary class="py-3 text-sm font-medium flex items-center gap-2 cursor-pointer"><span class="flex-1 break-all">{{ r.who }}</span><span class="text-xs text-muted num">{{ cols.filter(c => sum(r, c) !== 'none').length }} of {{ cols.length }}</span><UIcon name="i-lucide-chevron-down" class="size-4" /></summary>
        <ul class="pb-3 space-y-1.5"><li v-for="c in cols.filter(c => sum(r, c) !== 'none')" :key="c"><button type="button" class="w-full flex items-center gap-2 text-sm text-left" @click="look = { row: r, res: c }"><i class="size-6 rounded grid place-items-center" :class="marks[sum(r, c)]![1]"><UIcon :name="marks[sum(r, c)]![0]" class="size-3.5" /></i>{{ c }}</button></li></ul></details></div>
      <USkeleton v-if="!data" class="h-64 m-4" />
    </Panel>
    <Panel v-if="speed?.length" title="How fast people approve" class="mt-4" flush>
      <p class="px-4 lg:px-5 pb-3 text-sm text-muted">Used approvals of the last 30 days. Whoever mostly takes less than 5 seconds for a call has probably stopped reading.</p>
      <ul class="border-t border-default divide-y divide-default">
        <li v-for="a in speed" :key="a.who" class="px-4 lg:px-5 py-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm"><span class="flex-1 min-w-48"><b class="font-medium break-all">{{ a.who }}</b><span class="block text-xs text-muted">{{ a.resources.join(', ') }}</span></span><span class="num">{{ plural(a.decisions, 'decision') }}</span><span class="num text-muted">typically {{ secs(a.median) }}</span><UBadge :color="a.rubber ? 'warning' : 'neutral'" variant="subtle">{{ a.quick ? `${a.quick} under 5 s` : 'none under 5 s' }}</UBadge></li>
      </ul>
    </Panel>
    <UModal :open="!!look" :title="look?.row.who" :description="look?.res" @update:open="v => { if (!v) look = undefined }"><template #body><ul v-if="look" class="space-y-3 text-sm"><li v-for="c in of(look.row, look.res)" :key="c.action + c.login" class="flex items-center gap-3"><span class="flex-1"><b class="font-medium">{{ actionName(c.action) }}{{ c.login ? ' as ' + c.login : '' }}</b><span v-if="c.rules?.length" class="block text-xs text-muted mono">{{ c.rules.join(', ') }}</span></span><Outcome :value="c.outcome" :limited="c.limited" /></li></ul></template></UModal>
  </div>
</template>
