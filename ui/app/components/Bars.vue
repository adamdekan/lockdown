<script setup lang="ts">
export interface Bucket { at: string, allow: number, deny: number, waited: number }
const p = defineProps<{ buckets: Bucket[], hours: number }>()
const top = computed(() => Math.max(4, ...p.buckets.map(b => b.allow + b.deny + b.waited)))
const at = ref<number>()
const h = (n: number) => n ? Math.max(2, n / top.value * 100) + '%' : '0'
const label = (t: string) => p.hours > 48 ? new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) : new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
const sum = computed(() => p.buckets.reduce((s, b) => ({ allow: s.allow + b.allow, deny: s.deny + b.deny, waited: s.waited + b.waited }), { allow: 0, deny: 0, waited: 0 }))
const cur = computed(() => at.value === undefined ? sum.value : p.buckets[at.value]!)
</script>

<template>
  <div>
    <div class="flex flex-wrap gap-x-5 gap-y-1 text-sm mb-3">
      <span class="flex items-center gap-1.5"><i class="size-2.5 rounded-xs bg-primary" /><b class="num font-semibold">{{ cur.allow }}</b> allowed</span>
      <span class="flex items-center gap-1.5"><i class="size-2.5 rounded-xs bg-amber-500" /><b class="num font-semibold">{{ cur.waited }}</b> held for approval, sign-on or a task</span>
      <span class="flex items-center gap-1.5"><i class="size-2.5 rounded-xs bg-red-500" /><b class="num font-semibold">{{ cur.deny }}</b> denied</span>
      <span class="text-muted ml-auto num">{{ at === undefined ? '' : 'from ' + label(p.buckets[at]!.at) }}</span>
    </div>
    <div class="relative h-40 flex items-end gap-[2px] lg:gap-1 border-b border-default" role="img" :aria-label="`${sum.allow} allowed, ${sum.waited} held, ${sum.deny} denied`" @mouseleave="at = undefined">
      <span class="absolute right-0 top-0 text-xs text-dimmed num">{{ top }}</span>
      <div v-for="(b, i) in buckets" :key="i" class="flex-1 h-full flex flex-col justify-end gap-px rounded-t-sm" :class="at === i && 'bg-elevated/60'" @mouseenter="at = i" @click="at = i">
        <div class="bg-red-500 rounded-t-xs" :style="{ height: h(b.deny) }" />
        <div class="bg-amber-500" :style="{ height: h(b.waited) }" />
        <div class="bg-primary" :style="{ height: h(b.allow) }" />
      </div>
    </div>
    <div class="flex justify-between text-xs text-dimmed mt-1.5 num"><span>{{ label(buckets[0]!.at) }}</span><span>{{ label(buckets[12]!.at) }}</span><span>now</span></div>
  </div>
</template>
