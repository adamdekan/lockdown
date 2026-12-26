<script setup lang="ts">
import type { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import type { Access } from '~/utils/types'

const p = defineProps<{ a: Access, pod?: { namespace: string, pod: string, container: string } }>()
const api = useApi()
const login = ref(String(useRoute().query.login || p.a.logins?.[0] || ''))
const box = ref<HTMLElement>(), state = ref<'idle' | 'connecting' | 'open' | 'closed'>('idle'), note = ref('')
let term: Terminal | undefined, ws: WebSocket | undefined, fit: FitAddon | undefined, seen: ResizeObserver | undefined
const enc = new TextEncoder()
const size = () => JSON.stringify({ cols: term!.cols, rows: term!.rows })
function connect() {
  ws?.close()
  term!.reset()
  note.value = ''
  state.value = 'connecting'
  const w = ws = api.socket('terminal?' + new URLSearchParams({ resource: p.a.resource, ...(p.pod || { login: login.value }) }))
  w.binaryType = 'arraybuffer'
  w.onopen = () => { fit!.fit(); w.send(size()); term!.focus() }
  w.onmessage = (m) => {
    if (typeof m.data === 'string') {
      const j = JSON.parse(m.data)
      note.value = j.error || (j.exit ? `Ended with code ${j.exit}` : 'Session finished')
      return
    }
    state.value = 'open'
    term!.write(new Uint8Array(m.data))
  }
  w.onclose = () => { if (w === ws) { state.value = 'closed'; note.value ||= 'The connection was closed' } }
}
onMounted(async () => {
  await document.fonts.load('13px "JetBrains Mono Variable"').catch(() => {})
  term = makeTerm({ screenReaderMode: false })
  fit = new FitAddon()
  term.loadAddon(fit)
  term.open(box.value!)
  term.onData((d) => { if (ws?.readyState === 1) ws.send(enc.encode(d)) })
  term.onResize(() => { if (ws?.readyState === 1) ws.send(size()) })
  seen = new ResizeObserver(() => fit!.fit())
  seen.observe(box.value!)
  connect()
})
onBeforeUnmount(() => { seen?.disconnect(); const w = ws; ws = undefined; w?.close(); term?.dispose() })
</script>

<template>
  <div class="rounded-lg ring ring-default bg-default overflow-hidden flex flex-col  min-h-80" :class="pod ? 'h-96' : 'h-[calc(100dvh-15rem)]'">
    <div class="flex flex-wrap items-center gap-2 px-3 py-2 border-b border-default">
      <USelect v-if="!pod" v-model="login" size="sm" :items="a.logins" class="w-40" aria-label="Login" @update:model-value="nextTick(connect)" />
      <span class="text-sm text-muted flex items-center gap-2 flex-1 min-w-32"><i class="size-2 rounded-full" :class="{ 'bg-success': state === 'open', 'bg-warning animate-pulse': state === 'connecting', 'bg-accented': state === 'closed' }" /><span role="status">{{ state === 'open' ? 'Connected, recorded' : state === 'connecting' ? 'Connecting…' : note }}</span></span>
      <UButton v-if="state === 'closed'" size="sm" icon="i-lucide-rotate-cw" @click="connect">Connect again</UButton>
      <UButton v-else size="sm" color="neutral" variant="subtle" @click="ws?.close()">Disconnect</UButton>
    </div>
    <div class="flex-1 min-h-0 bg-[#0d0f14] p-2"><div ref="box" class="h-full" /></div>
  </div>
</template>
