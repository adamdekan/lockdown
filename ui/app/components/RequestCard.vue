<script setup lang="ts">
import type { Request } from '~/utils/types'

const p = defineProps<{ r: Request }>()
const { now, net } = useNet()
const decide = useDecide()
const waiting = computed(() => p.r.state === 'waiting' || (p.r.state !== 'denied' && p.r.have < p.r.need))
const old = computed(() => waiting.value && now.value - Date.parse(p.r.created) > 24 * 3600e3)
const type = computed(() => net.value.policy?.resources?.find(x => x.name === p.r.resource)?.type || 'tcp')
const tone = computed(() => p.r.state === 'denied' ? ['error', 'Denied'] : waiting.value ? ['warning', p.r.need > 1 ? `${p.r.have} of ${p.r.need} approvals` : 'Waiting'] : p.r.state === 'approved' ? ['success', 'Approved'] : ['neutral', p.r.exact ? 'Used or expired' : 'Expired'])
</script>

<template>
  <article class="px-4 lg:px-5 py-4 flex flex-col md:flex-row gap-3 md:gap-4 md:items-start">
    <Kind :kind="type" class="hidden md:grid" />
    <div class="flex-1 min-w-0">
      <p class="text-[15px] leading-snug"><b class="font-semibold break-all">{{ r.who }}</b> wants <b class="font-semibold">{{ actionName(r.action) }}</b> on <NuxtLink :to="'/resources/' + r.resource" class="font-semibold hover:underline">{{ r.resource }}</NuxtLink></p>
      <p v-if="r.reason" class="text-sm mt-1">{{ r.reason }}</p>
      <pre v-if="r.exact && r.summary" class="mono text-xs bg-muted rounded-md px-3 py-2 mt-2 whitespace-pre-wrap break-all max-h-40 overflow-auto">{{ r.summary }}</pre>
      <p class="text-xs text-muted mt-1.5 flex flex-wrap gap-x-3 gap-y-1">
        <span>{{ ago(r.created, now) }}</span>
        <span v-if="r.exact">only this exact call</span>
        <span v-if="r.who !== r.user">answers to {{ r.user }}</span>
        <span v-if="r.by?.length">{{ r.state === 'denied' ? 'denied by' : 'approved by' }} {{ r.by.join(', ') }}</span>
        <span v-if="r.until">{{ left(r.until, now) }}</span>
      </p>
    </div>
    <div class="flex items-center gap-2 shrink-0">
      <template v-if="waiting && r.can_decide && !old">
        <UButton size="sm" color="neutral" variant="subtle" @click="decide(r, false)">Deny</UButton>
        <UButton size="sm" icon="i-lucide-check" @click="decide(r, true)">Approve</UButton>
      </template>
      <UBadge v-else :color="tone[0] as any" variant="subtle">{{ tone[1] }}</UBadge>
    </div>
  </article>
</template>
