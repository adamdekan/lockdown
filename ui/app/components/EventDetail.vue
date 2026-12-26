<script setup lang="ts">
import type { AuditEvent } from '~/utils/types'

const e = defineModel<AuditEvent | undefined>()
const names: Record<string, string> = { reason: 'Reason', duration: 'Duration', recording_chunks: 'Recording parts', recording_sha256: 'Recording hash', recording: 'Recording', keep: 'Kept for', ended: 'Session ended', ended_event: 'Proof of the end', policy: 'Policy', op_sha256: 'Hash of the call', approved_by: 'Approved by', request: 'Request', db_role: 'Database account', rows: 'Rows', statements: 'Statements', status: 'Status', bytes: 'Bytes', to: 'Address', command: 'Program', project: 'Project folder', env: 'Variables passed on', exit: 'Exit code', seconds: 'Seconds', refused: 'Refused connections', runs_later: 'Changed files that run by themselves' }
const facts = computed(() => {
  const x = e.value
  if (!x) return []
  return ([['Who', x.principal], ['Answers for it', x.user && x.user !== x.principal ? x.user : ''], ['Device', x.node_name], ['Resource', x.resource], ['Action', x.action], ['Task', x.purpose], ['Rules that decided', x.policies?.join(', ')],
    ...Object.entries(x.detail || {}).map(([k, v]) => [names[k] || k.replaceAll('_', ' '), v])] as [string, string | undefined][]).filter(f => f[1])
})
</script>

<template>
  <USlideover :open="!!e" :title="e ? eventText(e) : ''" :description="e ? stamp(e.time) : ''" @update:open="v => { if (!v) e = undefined }">
    <template #body>
      <div v-if="e" class="space-y-5">
        <Outcome v-if="e.outcome" :value="e.outcome" />
        <dl class="text-sm divide-y divide-default"><div v-for="[k, v] in facts" :key="k" class="py-2.5 grid grid-cols-[8.5rem_1fr] gap-3"><dt class="text-muted">{{ k }}</dt><dd class="break-words min-w-0" :class="/hash/i.test(k) && 'mono text-xs break-all'">{{ v }}</dd></div></dl>
        <UButton v-if="e.session" :to="'/sessions/' + e.session" variant="subtle" icon="i-lucide-square-terminal">Open session</UButton>
        <div class="rounded-lg bg-muted p-3 text-xs text-muted space-y-1"><p>Event {{ e.seq }} in the log of {{ e.emitter_name }}, type <span class="mono">{{ e.type }}</span>.</p><p>It is signed by that device and linked to the event before it.</p></div>
      </div>
    </template>
  </USlideover>
</template>
