<script setup lang="ts">
import type { AuditEvent, Session } from '~/utils/types'
import type { Frame } from '~/components/TerminalReplay.vue'

const { net, now } = useNet()
const api = useApi()
const id = String(useRoute().params.id)
interface Rec { header: { type: string, width?: number, height?: number, database?: string }, frames: Frame[], ended: boolean, bgr?: boolean, verified: boolean, sha256: string, chunks: number }
const { data: list } = usePoll(() => api.get<{ sessions: Session[] }>('sessions'), 3000)
const s = computed(() => list.value?.sessions.find(x => x.id === id))
const { data: log } = usePoll(() => net.value.is_auditor ? api.get<{ events: AuditEvent[] }>('audit?q=' + encodeURIComponent(id)) : Promise.resolve(undefined), 5000)
const rec = shallowRef<Rec>(), error = ref(''), busy = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined
async function open(quiet = false) {
  clearTimeout(timer)
  if (!quiet) busy.value = true
  try {
    rec.value = await api.post<Rec>('replay', { session: id })
    error.value = ''
    if (!rec.value.ended) timer = setTimeout(() => open(true), 1500)
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
onBeforeUnmount(() => clearTimeout(timer))
onMounted(() => { if (net.value.auditor.until) open() })
const facts = computed<[string, string][]>(() => {
  const x = s.value
  if (!x) return []
  return ([['Who', x.principal], ['Answers for it', x.user !== x.principal ? x.user : ''], ['Device', x.node], ['Resource', x.resource], ['Access', actionName(x.action) + (x.login ? ' as ' + x.login : '')], ['Gateway', x.gateway], ['Started', stamp(x.started)], ['Duration', x.live ? span(x.started, undefined, now.value) : x.ended ? span(x.started, x.ended) : ''],
    ['Ended', x.live ? '' : x.reason === 'closed' ? 'finished' : x.reason], ['Approved by', x.approvers], ['Task', x.purpose], ['Rules', x.rules?.join(', ')], ['Rows', x.detail?.rows], ['Statements', x.detail?.statements], ['One-time account', x.detail?.db_role], ['Clipboard', x.detail?.clipboard], ['Files', x.detail?.files], ['Sign-in on the target', x.detail?.sign_in]] as [string, string | undefined][]).filter((f): f is [string, string] => !!f[1])
})
const text = computed(() => rec.value && !['ssh', 'kubernetes'].includes(rec.value.header.type) && !isDesk(rec.value.header.type))
const times = computed(() => rec.value?.frames.map(f => f.at) || [])
const marks: Record<string, string> = { q: 'Statement', r: 'Result', e: 'Error', x: 'Command', i: 'Request', o: 'Answer' }
</script>

<template>
  <div>
    <PageHead :title="s ? s.principal + ' on ' + s.resource : 'Session'" back="/sessions"><UBadge v-if="s?.live" color="success" variant="subtle" size="lg">Open now</UBadge></PageHead>
    <div class="grid lg:grid-cols-3 gap-4 items-start">
      <div class="lg:col-span-2 min-w-0 space-y-4">
        <Panel v-if="rec" :title="rec.ended ? 'Recording' : 'Live recording'" :flush="!text">
          <template #actions>
            <UBadge v-if="rec.verified" color="success" variant="subtle" icon="i-lucide-badge-check">Matches the signed log</UBadge>
            <UBadge v-else color="warning" variant="subtle">{{ rec.ended ? 'The log has a problem' : 'Updates as it happens' }}</UBadge>
          </template>
          <ol v-if="text" class="space-y-2 max-h-[34rem] overflow-y-auto">
            <li v-for="(f, i) in rec.frames" :key="i" class="flex gap-3 text-sm"><span class="num text-xs text-dimmed w-14 shrink-0 pt-1.5 text-right">{{ f.at.toFixed(2) }} s</span><div class="min-w-0 flex-1 rounded-md px-3 py-1.5" :class="f.kind === 'e' ? 'bg-error/10' : f.kind === 'q' || f.kind === 'i' ? 'bg-muted' : ''"><span class="sr-only">{{ marks[f.kind] }}</span><pre class="mono text-xs whitespace-pre-wrap break-words">{{ f.text }}</pre></div></li>
            <li v-if="!rec.frames.length" class="text-sm text-muted">Nothing was sent in this session.</li>
          </ol>
          <DesktopReplay v-else-if="isDesk(rec.header.type)" :session="id" :kind="rec.header.type" :times="times" :live="!rec.ended" :swapped="!!rec.bgr" />
          <TerminalReplay v-else :frames="rec.frames" :cols="rec.header.width || 80" :rows="rec.header.height || 24" :live="!rec.ended" />
        </Panel>
        <Panel v-else-if="s && !s.recorded"><Nothing icon="i-lucide-video-off" title="Not recorded" text="Plain TCP resources are forwarded without looking inside, so there is nothing to replay." /></Panel>
        <Panel v-else-if="s?.expired"><Nothing icon="i-lucide-calendar-x-2" title="The recording was deleted when its time was over" :text="s.expired[0]!.toUpperCase() + s.expired.slice(1) + '.'" /></Panel>
        <Panel v-else>
          <Nothing icon="i-lucide-lock-keyhole" title="This recording is encrypted" :text="net.auditor.present ? 'Only the auditors can open it. It is decrypted on this device, not on a server.' : 'Only the auditors can open it, with a key that is not on this device.'">
            <UButton v-if="net.auditor.present" icon="i-lucide-lock-open" :loading="busy" @click="open()">Open recording</UButton>
          </Nothing>
          <p v-if="error" role="alert" class="text-sm text-error text-center pb-4">{{ error }}</p>
        </Panel>
        <Panel v-if="log" title="Events of this session" flush><EventList :events="log.events" /></Panel>
      </div>
      <Panel title="Details">
        <dl v-if="s" class="text-sm divide-y divide-default -my-2.5"><div v-for="[k, v] in facts" :key="k" class="py-2.5 grid grid-cols-[7.5rem_1fr] gap-3"><dt class="text-muted">{{ k }}</dt><dd class="break-words min-w-0">{{ v }}</dd></div></dl>
        <p v-else class="text-sm text-muted">Nothing is known about this session on your device.</p>
        <p v-if="rec?.sha256" class="text-xs text-muted mt-4 pt-3 border-t border-default break-all">SHA-256 of the encrypted recording, as signed by the gateway: <span class="mono">{{ rec.sha256 }}</span></p>
      </Panel>
    </div>
  </div>
</template>
