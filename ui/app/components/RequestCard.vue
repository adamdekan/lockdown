<script setup lang="ts">
import type { Request } from '~/utils/types'

const p = defineProps<{ r: Request, steps?: Request[] }>()
const { now, net } = useNet()
const decide = useDecide()
const all = computed(() => p.steps || [p.r])
const whole = computed(() => !p.steps || p.steps.length === p.r.of)
const waiting = computed(() => all.value.some(isWaiting))
const can = computed(() => whole.value && all.value.every(r => r.can_decide))
const unread = computed(() => all.value.some(r => r.unread))
const old = computed(() => waiting.value && now.value - Date.parse(p.r.created) > 24 * 3600e3)
const type = computed(() => net.value.policy?.resources?.find(x => x.name === p.r.resource)?.type || 'tcp')
const tone = computed(() => p.r.state === 'denied' ? ['error', 'Denied'] : waiting.value ? ['warning', p.r.need > 1 ? `${p.r.have} of ${p.r.need} approvals` : 'Waiting'] : p.r.state === 'approved' ? ['success', 'Approved'] : ['neutral', p.r.exact ? 'Used or expired' : 'Expired'])
</script>

<template>
  <article class="px-4 lg:px-5 py-4 flex flex-col md:flex-row gap-3 md:gap-4 md:items-start">
    <Kind :kind="type" class="hidden md:grid" />
    <div class="flex-1 min-w-0">
      <p v-if="steps" class="text-[15px] leading-snug"><b class="font-semibold break-all">{{ r.who }}</b> plans <b class="font-semibold">{{ plural(r.of!, 'step') }}</b>: {{ r.title }}</p>
      <p v-else class="text-[15px] leading-snug"><b class="font-semibold break-all">{{ r.who }}</b> wants <b class="font-semibold">{{ actionName(r.action) }}</b> on <NuxtLink :to="'/resources/' + r.resource" class="font-semibold hover:underline">{{ r.resource }}</NuxtLink></p>
      <p v-if="r.reason" class="text-sm mt-1">{{ r.reason }}</p>
      <ol v-if="steps" class="mt-2 rounded-md bg-muted divide-y divide-default max-h-96 overflow-auto" tabindex="0" aria-label="Steps of the plan">
        <li v-for="s in steps" :key="s.id" class="px-3 py-2 flex gap-3">
          <span class="num text-xs text-muted w-5 shrink-0 text-right pt-0.5">{{ s.step }}</span>
          <div class="min-w-0"><p class="text-xs font-medium">{{ actionName(s.action) }} on {{ s.resource }}</p><pre class="mono text-xs whitespace-pre-wrap break-all mt-0.5">{{ s.summary }}</pre></div>
        </li>
      </ol>
      <pre v-else-if="r.exact && r.summary" class="mono text-xs bg-muted rounded-md px-3 py-2 mt-2 whitespace-pre-wrap break-all max-h-40 overflow-auto">{{ r.summary }}</pre>
      <p v-if="waiting && unread" class="text-sm text-warning mt-1">The text of this call can't be opened with your keys, so it can only be refused. Ask for it again.</p>
      <p class="text-xs text-muted mt-1.5 flex flex-wrap gap-x-3 gap-y-1">
        <span>{{ ago(r.created, now) }}</span>
        <span v-if="steps && !whole" class="text-warning">some steps are missing, so it can't be approved</span>
        <span v-else-if="steps">only these calls, in this order</span>
        <span v-else-if="r.exact">only this exact call</span>
        <span v-if="r.who !== r.user">answers to {{ r.user }}</span>
        <span v-if="r.by?.length">{{ r.state === 'denied' ? 'denied by' : 'approved by' }} {{ r.by.join(', ') }}</span>
        <span v-if="r.until">{{ left(r.until, now) }}</span>
      </p>
    </div>
    <div class="flex items-center gap-2 shrink-0">
      <template v-if="waiting && can && !old">
        <UButton size="sm" color="neutral" variant="subtle" @click="decide(r, false, steps)">Deny</UButton>
        <UButton v-if="!unread" size="sm" icon="i-lucide-check" @click="decide(r, true, steps)">Approve</UButton>
      </template>
      <UBadge v-else :color="tone[0] as any" variant="subtle">{{ tone[1] }}</UBadge>
    </div>
  </article>
</template>
