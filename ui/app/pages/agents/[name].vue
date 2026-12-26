<script setup lang="ts">
import type { AuditEvent, Cell, Task } from '~/utils/types'

const { net, now } = useNet()
const api = useApi()
const revoke = useRevoke()
const name = String(useRoute().params.name)
const n = computed(() => net.value.nodes.find(x => x.name === name && x.kind === 'agent' && !x.dead) || net.value.nodes.find(x => x.name === name && x.kind === 'agent'))
const tasks = computed(() => net.value.tasks.filter(t => t.agent === name))
const running = computed(() => !n.value?.dead && tasks.value.find(t => runs(t, now.value)))
const { data: log } = usePoll(() => net.value.is_auditor ? api.get<{ events: AuditEvent[], total: number }>(`audit?who=agent:${name}&limit=30`) : Promise.resolve(undefined), 4000)
const { data: matrix } = usePoll(() => api.get<{ who: string, cells: Cell[] }[]>('matrix'), 0)
const cells = computed(() => (matrix.value?.find(m => m.who === 'agent:' + name)?.cells || []).filter(c => c.outcome !== 'deny'))
const tasking = ref()
const toast = useToast(), saving = ref('')
async function evidence(t: Task) {
  saving.value = t.id
  try {
    const r = await api.get<{ file: string, net: string, missing?: string[] }>('evidence?task=' + t.id)
    download(`evidence-${name}-${t.id}.jsonl`, new Blob([r.file], { type: 'application/x-ndjson' }))
    toast.add({ title: 'Evidence file saved', description: `Anybody can check it without Lockdown: lockdown-verify --network ${r.net} FILE` + (r.missing?.length ? `. Not in the file: ${r.missing.join('; ')}` : ''), color: 'success', duration: 20000 })
  } catch (e) { toast.add({ title: (e as Error).message, color: 'error' }) } finally { saving.value = '' }
}
const hosts = computed(() => [...new Set([...(net.value.policy?.agent_hosts?.[name] || []), ...(net.value.policy?.agent_hosts?.['*'] || [])])])
const mcp = computed(() => JSON.stringify({ mcpServers: { lockdown: { command: 'lockdown', args: ['mcp'] } } }, null, 2))
</script>

<template>
  <div v-if="n">
    <PageHead :title="n.name" :text="`Answers to ${n.user}. Identity valid until ${day(n.not_after)}.`" back="/agents">
      <template #lead><Kind kind="agent" /></template>
      <template v-if="!n.dead">
        <UButton v-if="n.mine" variant="subtle" icon="i-lucide-play" @click="tasking = n">Give a task</UButton>
        <UButton v-if="n.mine || net.admin.present" color="error" variant="subtle" icon="i-lucide-octagon-x" @click="revoke.node(n)">Stop agent</UButton>
      </template>
    </PageHead>
    <UAlert v-if="n.dead" color="error" variant="subtle" icon="i-lucide-octagon-x" title="This agent has no access" :description="n.dead" class="mb-4" />
    <div class="grid lg:grid-cols-3 gap-4 items-start">
      <div class="lg:col-span-2 space-y-4 min-w-0">
        <Panel title="Tasks" flush>
          <div class="divide-y divide-default border-t border-default">
            <div v-for="t in tasks" :key="t.id" class="px-4 lg:px-5 py-3 flex items-start gap-3">
              <UIcon :name="t === running ? 'i-lucide-circle-play' : 'i-lucide-circle-check'" class="size-5 mt-0.5" :class="t === running ? 'text-success' : 'text-dimmed'" />
              <div class="flex-1 min-w-0"><p class="text-sm font-medium">{{ t.purpose }}</p><p class="text-xs text-muted">{{ t.resources.join(', ') }} · started {{ ago(t.created, now) }} · {{ t === running ? left(t.not_after, now) : 'ended' }}</p><p v-if="t.limits" class="text-xs text-muted">At most {{ [t.limits.calls && plural(t.limits.calls, 'call'), t.limits.rows && plural(t.limits.rows, 'row') + ' read', t.limits.changes && plural(t.limits.changes, 'change')].filter(Boolean).join(', ') }}</p></div>
              <UButton v-if="net.auditor.present" size="xs" color="neutral" variant="ghost" icon="i-lucide-file-check-2" :loading="saving === t.id" :aria-label="`Evidence file for ${t.purpose}`" @click="evidence(t)">Evidence</UButton>
              <UButton v-if="t === running && (n.mine || net.admin.present)" size="xs" color="neutral" variant="subtle" @click="revoke.task(t)">End</UButton>
            </div>
            <Nothing v-if="!tasks.length" icon="i-lucide-clipboard-list" title="No tasks in the last seven days" />
          </div>
        </Panel>
        <Panel v-if="net.is_auditor" title="What it did" :text="log ? plural(log.total, 'event') + ' in the signed log' : ''" flush>
          <template #actions><UButton :to="`/audit?who=agent:${n.name}`" size="sm" color="neutral" variant="ghost" trailing-icon="i-lucide-arrow-right">Open in audit log</UButton></template>
          <EventList :events="log?.events || []" />
        </Panel>
      </div>
      <div class="space-y-4 min-w-0">
        <Panel title="What it may do" text="Its own rules and those of its sponsor, both must allow it">
          <ul class="space-y-2 text-sm">
            <li v-for="c in cells" :key="c.resource + c.action + c.login" class="flex items-center gap-2"><span class="flex-1 min-w-0 truncate">{{ actionName(c.action) }} <span class="text-muted">on {{ c.resource }}</span></span><Outcome :value="c.outcome" :limited="c.limited" /></li>
            <li v-if="matrix && !cells.length" class="text-muted">No rule gives it anything without a specific command, path or tool.</li>
          </ul>
        </Panel>
        <Panel title="Start it confined" text="On Linux">
          <p class="text-sm text-muted mb-3">Run this in the project folder. The agent then sees that folder and its own access, nothing of yours: no keys, no sessions, no other files.</p>
          <CopyBox text="lockdown agent run -- COMMAND" />
          <p class="text-sm font-medium mt-4 mb-1.5">Internet hosts it may reach</p>
          <div v-if="hosts.length" class="flex flex-wrap gap-1.5"><UBadge v-for="h in hosts" :key="h" color="neutral" variant="soft" size="sm" class="mono">{{ h }}</UBadge></div>
          <p v-else class="text-sm text-muted">None. An admin can name some in the policy under <span class="mono">agent_hosts</span>.</p>
        </Panel>
        <Panel title="Connect it">
          <p class="text-sm text-muted mb-3">Add this to the MCP settings of the agent, on the machine where it runs as its own user.</p>
          <CopyBox :text="mcp" />
        </Panel>
      </div>
    </div>
    <TaskDialog v-model="tasking" />
  </div>
  <Panel v-else><Nothing icon="i-lucide-bot" title="No agent with this name"><UButton to="/agents" variant="subtle">All agents</UButton></Nothing></Panel>
</template>
