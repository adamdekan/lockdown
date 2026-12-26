<script setup lang="ts">
import type { Req } from '~/composables/usePhone'

const p = defineProps<{ r: Req }>()
const { now } = usePhone()
const tag = computed(() => ({ waiting: ['warning', p.r.need > 1 ? `${p.r.have} of ${p.r.need}` : 'Waiting'], approved: ['success', 'Approved'], denied: ['error', 'Denied'], over: ['neutral', p.r.exact ? 'Used or expired' : 'Expired'] } as const)[p.r.state])
</script>

<template>
  <div class="flex gap-3 text-left">
    <span class="grid place-items-center size-10 rounded-xl shrink-0" :class="r.agent ? 'bg-primary/10 text-primary' : 'bg-elevated text-muted'"><UIcon :name="r.agent ? 'i-lucide-bot' : kindIcon[r.type] || 'i-lucide-server'" class="size-5" /></span>
    <span class="min-w-0 flex-1">
      <span class="flex items-baseline gap-2"><b class="font-semibold truncate flex-1">{{ r.steps ? plural(r.of!, 'step') + ': ' + r.title : actionName(r.action) + ' on ' + r.resource }}</b><span class="text-xs text-muted shrink-0">{{ ago(r.created, now) }}</span></span>
      <span class="block text-sm text-muted truncate">{{ r.who }}</span>
      <span v-if="r.reason" class="block text-sm mt-1 line-clamp-2">{{ r.reason }}</span>
      <code v-if="r.exact && r.summary" class="mono block text-xs text-muted mt-1 line-clamp-1 break-all">{{ r.summary }}</code>
      <UBadge v-if="r.state !== 'waiting' || r.need > 1 || r.mine" :color="tag[0]" variant="subtle" size="sm" class="mt-2">{{ r.mine && r.state === 'waiting' ? 'You approved, ' + tag[1] : tag[1] }}</UBadge>
    </span>
  </div>
</template>
