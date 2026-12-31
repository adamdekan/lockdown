<script setup lang="ts">
const p = defineProps<{ before: string, after: string }>()
interface Line { k: ' ' | '+' | '-' | '…', t: string }
// A plain longest common subsequence over lines, with three lines of context.
const lines = computed<Line[]>(() => {
  const a = printable(p.before).split('\n'), b = printable(p.after).split('\n')
  let s = 0
  while (s < a.length && s < b.length && a[s] === b[s]) s++
  let e = 0
  while (e < a.length - s && e < b.length - s && a[a.length - 1 - e] === b[b.length - 1 - e]) e++
  const x = a.slice(s, a.length - e), y = b.slice(s, b.length - e)
  const m = Array.from({ length: x.length + 1 }, () => new Uint32Array(y.length + 1))
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) m[i]![j] = x[i] === y[j] ? m[i + 1]![j + 1]! + 1 : Math.max(m[i + 1]![j]!, m[i]![j + 1]!)
  const all: Line[] = a.slice(0, s).map(t => ({ k: ' ', t }))
  let i = 0, j = 0
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) { all.push({ k: ' ', t: x[i]! }); i++; j++ } else if (i < x.length && (j >= y.length || m[i + 1]![j]! >= m[i]![j + 1]!)) all.push({ k: '-', t: x[i++]! })
    else all.push({ k: '+', t: y[j++]! })
  }
  all.push(...a.slice(a.length - e).map(t => ({ k: ' ' as const, t })))
  const near = all.map((_, i) => all.slice(Math.max(0, i - 3), i + 4).some(l => l.k !== ' '))
  const out: Line[] = []
  all.forEach((l, i) => { if (near[i]) out.push(l); else if (out.at(-1)?.k !== '…') out.push({ k: '…', t: '' }) })
  return out
})
const same = computed(() => lines.value.every(l => l.k === '…'))
</script>

<template>
  <p v-if="same" class="text-sm text-muted">No difference.</p>
  <div v-else class="rounded-lg ring ring-default overflow-x-auto mono text-xs leading-5 py-1">
    <div class="w-max min-w-full">
      <div v-for="(l, i) in lines" :key="i" class="px-3 whitespace-pre" :class="{ 'bg-success/12': l.k === '+', 'bg-error/12': l.k === '-', 'text-dimmed bg-muted my-1': l.k === '…' }"><span class="inline-block w-4 select-none" :class="{ 'text-success': l.k === '+', 'text-error': l.k === '-' }">{{ l.k }}</span>{{ l.k === '…' ? 'unchanged lines' : l.t }}</div>
    </div>
  </div>
</template>
