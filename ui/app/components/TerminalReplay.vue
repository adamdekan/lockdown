<script setup lang="ts">
import type { Terminal } from '@xterm/xterm'

export interface Frame { at: number, kind: string, text: string }
const p = defineProps<{ frames: Frame[], cols: number, rows: number, live: boolean }>()
const box = ref<HTMLElement>(), playing = ref(!p.live), speed = ref(1), pos = ref(0)
const end = computed(() => p.frames.at(-1)?.at || 0)
let term: Terminal | undefined, next = 0, last = 0, raf = 0
function feed(to: number) {
  while (next < p.frames.length && p.frames[next]!.at <= to) {
    const f = p.frames[next++]!
    if (f.kind === 'o' || f.kind === 'e') term!.write(f.text)
    else if (f.kind === 'x') term!.write('\x1b[1;34m$ ' + f.text.replaceAll('\n', '\r\n') + '\x1b[0m\r\n')
    else if (f.kind === 'r') { const [c, r] = f.text.split('x').map(Number); if (c && r) term!.resize(c, r) }
  }
  pos.value = to
}
function seek(to: number) { term!.write('\x1bc'); term!.resize(p.cols, p.rows); next = 0; feed(to) }
function tick(t: number) {
  if (playing.value && last) {
    // Long pauses are cut to two seconds.
    let at = pos.value + (t - last) / 1000 * speed.value
    const f = p.frames[next]
    if (f && f.at - at > 2) at = f.at - 2
    feed(Math.min(at, end.value))
    if (at >= end.value) playing.value = false
  }
  last = t
  raf = requestAnimationFrame(tick)
}
onMounted(async () => {
  await document.fonts.load('13px "JetBrains Mono Variable"').catch(() => {})
  term = makeTerm({ disableStdin: true, cols: p.cols, rows: p.rows, cursorBlink: false })
  term.open(box.value!)
  if (p.live) feed(Infinity)
  if (p.live) pos.value = end.value
  raf = requestAnimationFrame(tick)
})
watch(() => p.frames, () => { if (p.live) { feed(Infinity); pos.value = end.value } })
onBeforeUnmount(() => { cancelAnimationFrame(raf); term?.dispose() })
function toggle() { if (!playing.value && pos.value >= end.value) seek(0); playing.value = !playing.value }
const t = (s: number) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`
</script>

<template>
  <div>
    <div class="bg-[#0d0f14] p-3 overflow-x-auto"><div ref="box" /></div>
    <div v-if="!live" class="flex items-center gap-3 px-4 py-3 border-t border-default">
      <UButton :icon="playing ? 'i-lucide-pause' : 'i-lucide-play'" color="neutral" variant="subtle" :aria-label="playing ? 'Pause' : 'Play'" @click="toggle" />
      <input type="range" class="flex-1 accent-primary min-w-0" min="0" :max="end" step="any" :value="pos" aria-label="Position" @input="playing = false; seek(Number(($event.target as HTMLInputElement).value))">
      <span class="text-xs text-muted num">{{ t(pos) }} / {{ t(end) }}</span>
      <USelect v-model="speed" size="sm" class="w-20" aria-label="Speed" :items="[1, 2, 4, 8].map(v => ({ label: v + '×', value: v }))" />
    </div>
  </div>
</template>
