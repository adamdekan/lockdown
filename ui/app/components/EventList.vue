<script setup lang="ts">
import type { AuditEvent } from '~/utils/types'

const p = defineProps<{ events: AuditEvent[] }>()
const { net, now } = useNet()
// Connections name an address. The device behind it says more.
const names = computed(() => new Map(net.value.nodes.filter(n => !n.dead).flatMap(n => [[n.ip4, n.name], [n.ip6, n.name]] as [string, string][]).concat((net.value.policy?.resources || []).flatMap(r => [[r.vip4, r.name], [r.vip6, r.name]] as [string, string][]))))
const text = (e: AuditEvent) => eventText({ ...e, resource: names.value.get(e.resource || '') || e.resource })
const time = (t: string) => new Date(t).toDateString() === new Date(now.value).toDateString() ? clock(t) : stamp(t)
const open = ref<AuditEvent>()
</script>

<template>
  <div>
    <div class="divide-y divide-default border-t border-default">
      <button v-for="e in p.events" :key="e.emitter + e.seq" type="button" class="w-full text-left px-4 lg:px-5 py-3 flex items-center gap-3 hover:bg-muted cursor-pointer" @click="open = e">
        <span class="size-2 rounded-full shrink-0" :class="{ 'bg-success': ['allow', 'ok'].includes(e.outcome || ''), 'bg-error': ['deny', 'error', 'blocked'].includes(e.outcome || ''), 'bg-warning': ['approval', 'sso', 'task'].includes(e.outcome || ''), 'bg-accented': !e.outcome }" />
        <span class="flex-1 min-w-0"><span class="block text-sm truncate"><b class="font-medium">{{ text(e) }}</b></span><span class="block text-xs text-muted truncate">{{ e.principal || e.emitter_name }}<template v-if="e.purpose">, task: {{ e.purpose }}</template></span></span>
        <span class="text-xs text-muted num shrink-0" :title="ago(e.time, now)">{{ time(e.time) }}</span>
      </button>
      <Nothing v-if="!p.events.length" icon="i-lucide-history" title="No events" />
    </div>
    <EventDetail v-model="open" />
  </div>
</template>
