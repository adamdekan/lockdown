<script setup lang="ts">
import type { DesktopLink } from '~/utils/desktop'

const p = defineProps<{ session: string, kind: string, times: number[], live: boolean, swapped: boolean }>()
const api = useApi()
const box = ref<HTMLElement>(), playing = ref(!p.live), speed = ref(1), pos = ref(0), ready = ref(false), error = ref('')
const end = computed(() => p.times.at(-1) || 0)
let link: DesktopLink | undefined, clock: WebSocket | undefined, turn = 0, told = -1, last = 0, raf = 0
// The page holds the clock. The program on this device sends the recorded
// screen up to the time that it is told.
function tell() { if (clock?.readyState === 1 && pos.value !== told) { told = pos.value; clock.send(JSON.stringify(told)) } }
async function start() {
  const now = ++turn, id = crypto.randomUUID()
  link?.close()
  clock?.close()
  told = -1
  clock = api.socket('desktop/clock?id=' + id)
  clock.onopen = tell
  const path = 'desktop/replay?' + new URLSearchParams({ session: p.session, id })
  const hooks = { onOpen: () => { ready.value = true }, onClose: () => { if (now === turn && !ready.value) error.value = 'This recording could not be shown' } }
  try {
    const l = await (p.kind === 'rdp' ? openRdp : openVnc)(box.value!, api.socketUrl(path), api.protocols(), hooks)
    if (now === turn) link = l; else l.close()
  } catch { hooks.onClose() }
}
function seek(to: number) {
  const back = to < pos.value
  pos.value = to
  if (back) start(); else tell()
}
function tick(t: number) {
  if (playing.value && last && ready.value) {
    // Long pauses are cut to two seconds.
    let at = pos.value + (t - last) / 1000 * speed.value
    const next = p.times.find(x => x > pos.value)
    if (next && next - at > 2) at = next - 2
    pos.value = Math.min(at, end.value)
    if (at >= end.value) playing.value = false
  }
  if (t - lastTold > 50) { lastTold = t; tell() }
  last = t
  raf = requestAnimationFrame(tick)
}
let lastTold = 0
onMounted(() => {
  // The beginning of the picture, or everything so far when it is still going on.
  pos.value = p.live ? end.value : Math.min(p.times[0] || 0, end.value)
  start()
  raf = requestAnimationFrame(tick)
})
watch(() => p.times, () => { if (p.live) { pos.value = end.value; tell() } })
onBeforeUnmount(() => { turn++; cancelAnimationFrame(raf); link?.close(); clock?.close() })
function toggle() { if (!playing.value && pos.value >= end.value) seek(p.times[0] || 0); playing.value = !playing.value }
const t = (s: number) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`
</script>

<template>
  <div>
    <svg v-if="swapped" class="absolute size-0" aria-hidden="true"><filter id="swap" color-interpolation-filters="sRGB"><feColorMatrix values="0 0 1 0 0  0 1 0 0 0  1 0 0 0 0  0 0 0 1 0" /></filter></svg>
    <p v-if="error" role="alert" class="p-6 text-sm text-error">{{ error }}</p>
    <div v-else class="bg-[#0d0f14] h-64 sm:h-[min(34rem,60dvh)] relative"><div ref="box" class="absolute inset-0 flex items-center justify-center pointer-events-none" :style="swapped ? 'filter:url(#swap)' : ''" /></div>
    <div v-if="!live && !error" class="flex items-center gap-3 px-4 py-3 border-t border-default">
      <UButton :icon="playing ? 'i-lucide-pause' : 'i-lucide-play'" color="neutral" variant="subtle" :aria-label="playing ? 'Pause' : 'Play'" @click="toggle" />
      <input type="range" class="flex-1 accent-primary min-w-0" min="0" :max="end" step="any" :value="pos" aria-label="Position" @change="playing = false; seek(Number(($event.target as HTMLInputElement).value))">
      <span class="text-xs text-muted num">{{ t(pos) }} / {{ t(end) }}</span>
      <USelect v-model="speed" size="sm" class="w-20" aria-label="Speed" :items="[1, 2, 4, 8].map(v => ({ label: v + '×', value: v }))" />
    </div>
  </div>
</template>
