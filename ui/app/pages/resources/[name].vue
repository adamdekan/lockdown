<script setup lang="ts">
import type { AuditEvent, Cell } from '~/utils/types'

const { net } = useNet()
const { doc, edit } = useDraft()
const api = useApi()
const name = String(useRoute().params.name)
const r = computed(() => doc.value.resources?.find(x => x.name === name))
const live = computed(() => net.value.policy?.resources?.some(x => x.name === name))
const mine = computed(() => net.value.access.find(a => a.resource === name))
const { data: matrix } = usePoll(() => api.get<{ who: string, kind: string, cells: Cell[] }[]>('matrix'), 15000)
const who = computed(() => (matrix.value || []).flatMap(m => m.cells.filter(c => c.resource === name && c.outcome !== 'deny').map(c => ({ ...c, who: m.who }))))
const { data: log } = usePoll(() => net.value.is_auditor ? api.get<{ events: AuditEvent[] }>(`audit?resource=${name}&limit=12`) : Promise.resolve(undefined), 5000)
const editing = ref(false)
function remove() {
  edit((d) => {
    const x = d.resources!.find(y => y.name === name)!
    d.resources = d.resources!.filter(y => y.name !== name)
    // A credential that exists only to be rotated here goes with it.
    d.secrets = d.secrets?.filter(s => !(s.name === x.secret && s.resource === name))
  })
  navigateTo('/resources')
}
const facts = computed<[string, string][]>(() => {
  const x = r.value
  if (!x) return []
  return ([['Target', x.upstream], ['Mesh name', live.value ? `${x.name}.${net.value.domain}` : ''], ['Mesh address', x.vip4], ['Gateways', (net.value.services[x.gateway] || []).join(', ') || 'none online'], ['Database', x.database], ['Logins', x.logins?.join(', ')], ['Credential', x.secret], ['Encryption', x.type === 'ssh' ? 'SSH, host key pinned' : x.tls.mode === 'verify' ? 'TLS, certificate checked' : x.tls.mode === 'off' ? 'None on the last hop' : ''],
    ['Approvers', x.approval.by?.map(b => b.replace('group:', 'group ')).join(', ')], ['Approval covers', x.approval.by?.length ? x.approval.per_request ? 'one exact call' : 'up to ' + dur(x.approval.max_window || '1h') : ''], ['Security key', x.approval.security_key ? 'required to approve' : ''], ['Rows per session', x.limits.rows ? String(x.limits.rows) : ''], ['Calls per minute', x.limits.per_minute ? String(x.limits.per_minute) : ''], ['Session limit', dur(x.limits.max_session || '')]] as [string, string | undefined][]).filter((y): y is [string, string] => !!y[1])
})
</script>

<template>
  <div v-if="r">
    <PageHead :title="r.name" :text="kindName[r.type]" back="/resources"><template #lead><Kind :kind="r.type" /></template>
      <UButton v-if="mine && (['ssh', 'kubernetes'].includes(r.type) || isDb(r.type) || isDesk(r.type))" :to="'/connect/' + name" icon="i-lucide-square-terminal">Connect</UButton><UButton color="neutral" variant="subtle" icon="i-lucide-pencil" @click="editing = true">Edit</UButton><UButton color="neutral" variant="ghost" icon="i-lucide-trash-2" aria-label="Delete" @click="remove" />
    </PageHead>
    <UAlert v-if="!live" color="info" variant="subtle" icon="i-lucide-pencil-line" title="Only in your draft" description="It can be reached after an admin has signed the policy." class="mb-4" />
    <div class="grid lg:grid-cols-3 gap-4 items-start">
      <div class="lg:col-span-2 space-y-4 min-w-0">
        <Panel title="Who can reach it" text="Under the policy in force. Rules on commands, paths and tools can narrow it further." flush>
          <table v-if="who.length" class="grid-table border-t border-default"><thead><tr><th>Who</th><th>What</th><th>Decision</th><th>Rule</th></tr></thead>
            <tbody><tr v-for="(c, i) in who" :key="i"><td data-lead><b class="font-medium break-all">{{ c.who }}</b></td><td data-label="What">{{ actionName(c.action) }}{{ c.login ? ' as ' + c.login : '' }}</td><td data-label="Decision"><Outcome :value="c.outcome" :limited="c.limited" /></td><td data-label="Rule"><span class="text-muted text-xs">{{ c.rules?.filter(x => !x.startsWith('sponsor/')).join(', ') }}</span></td></tr></tbody></table>
          <Nothing v-else icon="i-lucide-user-x" title="Nobody" text="Add a rule on the policy page."><UButton to="/policy" variant="subtle">Policy</UButton></Nothing>
        </Panel>
        <ToolsPanel v-if="r.type === 'mcp' && live" :name="name" />
        <Panel v-if="log" title="Latest events" flush><template #actions><UButton :to="'/audit?resource=' + name" size="sm" color="neutral" variant="ghost" trailing-icon="i-lucide-arrow-right">Audit log</UButton></template><EventList :events="log.events" /></Panel>
      </div>
      <Panel title="Settings">
        <dl class="text-sm divide-y divide-default -my-2.5"><div v-for="[k, v] in facts" :key="k" class="py-2.5 grid grid-cols-[7.5rem_1fr] gap-3"><dt class="text-muted">{{ k }}</dt><dd class="break-words min-w-0">{{ v }}</dd></div></dl>
        <template v-if="r.profiles && Object.keys(r.profiles).length"><p class="text-sm font-medium mt-4 mb-2">Profiles</p><div v-for="(x, k) in r.profiles" :key="k" class="mb-2"><p class="text-sm">{{ k }}</p><pre class="mono text-xs text-muted whitespace-pre-wrap">{{ x.grants.join('\n') }}</pre></div></template>
      </Panel>
    </div>
    <ResourceEditor v-model:open="editing" :resource="r" />
  </div>
  <Panel v-else><Nothing icon="i-lucide-boxes" title="No resource with this name"><UButton to="/resources" variant="subtle">All resources</UButton></Nothing></Panel>
</template>
