<script setup lang="ts">
import type { Session } from '~/utils/types'

const { net, now } = useNet()
const api = useApi()
const { sign } = useSign()
const { data, error, refresh } = usePoll(() => api.get<{ sessions: Session[], full: boolean, total: number, silent: string[] }>('sessions'), 3000)
const q = ref(''), type = ref('all'), page = ref(1)
watch([q, type], () => { page.value = 1 })
const all = computed(() => (data.value?.sessions || []).filter(s => (type.value === 'all' || s.type === type.value) && [s.principal, s.user, s.resource, s.purpose, s.action].join(' ').toLowerCase().includes(q.value.toLowerCase())))
const open = computed(() => all.value.filter(s => s.live)), past = computed(() => all.value.filter(s => !s.live))
function end(s: Session) {
  sign({ title: 'End this session', danger: true, button: 'End session', done: 'Session ended', text: 'The connection is cut at once. To keep the person or agent out, remove the access as well.', facts: [['Who', s.principal], ['Where', s.resource], ['Open for', span(s.started, undefined, now.value)]], field: { label: 'Reason', placeholder: 'Shown to the person and kept in the log' },
    run: async (v) => { await api.post('session/end', { id: s.id, reason: v.reason }); refresh() } })
}
const what = (s: Session) => s.summary || actionName(s.action)
</script>

<template>
  <div>
    <PageHead title="Sessions" :text="data?.full === false ? 'Your own sessions and those of your agents. Auditors see all of them.' : 'Everything that was opened through a gateway, with its recording.'">
      <UInput v-model="q" size="sm" icon="i-lucide-search" placeholder="Person, agent, resource" class="w-full sm:w-56" aria-label="Filter sessions" /><USelect v-model="type" size="sm" class="w-36" aria-label="Type" :items="[{ label: 'All types', value: 'all' }, ...['ssh', 'postgres', 'mysql', 'kubernetes', 'http', 'mcp', 'tcp'].map(k => ({ label: kindName[k]!, value: k }))]" />
    </PageHead>
    <UAlert v-if="error" color="error" variant="subtle" :title="error" class="mb-4" />
    <UAlert v-if="data?.silent.length" color="warning" variant="subtle" icon="i-lucide-triangle-alert" class="mb-4" :title="`No answer from ${data.silent.join(', ')}`" description="Sessions that are open there are missing in this list." />
    <Panel title="Open now" flush class="mb-4">
      <div class="divide-y divide-default border-t border-default">
        <div v-for="s in open" :key="s.id" class="px-4 lg:px-5 py-3 flex flex-wrap items-center gap-3">
          <Kind :kind="s.type" />
          <NuxtLink :to="'/sessions/' + s.id" class="flex-1 min-w-48 hover:underline"><p class="text-sm font-medium">{{ s.principal }} on {{ s.resource }}</p><p class="text-xs text-muted truncate">{{ what(s) }}<template v-if="s.purpose">, task: {{ s.purpose }}</template></p></NuxtLink>
          <span class="inline-flex items-center gap-1.5 text-sm num"><i class="size-2 rounded-full bg-success animate-pulse" />{{ span(s.started, undefined, now) }}</span>
          <UButton v-if="s.recorded && net.auditor.present" :to="'/sessions/' + s.id" size="sm" color="neutral" variant="subtle" icon="i-lucide-eye">Watch</UButton>
          <UButton v-if="s.can_end" size="sm" color="error" variant="subtle" @click="end(s)">End</UButton>
        </div>
        <Nothing v-if="data && !open.length" icon="i-lucide-square-terminal" title="No session is open" />
      </div>
    </Panel>
    <Panel v-if="data?.full" title="Past sessions" flush>
      <table class="grid-table border-t border-default">
        <thead><tr><th>Who</th><th>Resource</th><th>What</th><th>Started</th><th>Duration</th><th>Ended because</th></tr></thead>
        <tbody>
          <tr v-for="s in past.slice((page - 1) * 25, page * 25)" :key="s.id" data-click tabindex="0" @click="navigateTo('/sessions/' + s.id)" @keydown.enter="navigateTo('/sessions/' + s.id)">
            <td data-lead><span class="flex items-center gap-3"><Kind :kind="s.type" size="sm" /><b class="font-medium break-all">{{ s.principal }}</b></span></td>
            <td data-label="Resource">{{ s.resource }}</td><td data-label="What">{{ actionName(s.action) }}</td><td data-label="Started" class="whitespace-nowrap">{{ ago(s.started, now) }}</td>
            <td data-label="Duration" class="num whitespace-nowrap">{{ s.ended ? span(s.started, s.ended) : 'unknown' }}</td><td data-label="Ended because"><span class="line-clamp-1" :class="s.reason !== 'closed' && 'text-warning'">{{ s.reason === 'closed' ? 'finished' : s.reason }}</span></td>
          </tr>
        </tbody>
      </table>
      <Nothing v-if="!past.length" icon="i-lucide-history" title="No past sessions" />
      <div v-if="past.length > 25" class="p-3 flex justify-center border-t border-default"><UPagination v-model:page="page" :total="past.length" :items-per-page="25" size="sm" /></div>
    </Panel>
  </div>
</template>
