<script setup lang="ts">
import type { NetNode } from '~/utils/types'

const { net, now, live } = useNet()
const route = useRoute()
const revoke = useRevoke()
const q = ref(String(route.query.name || '')), kind = ref('all'), dead = ref(false), inviting = ref(false), look = ref<string>()
const kinds = [{ label: 'All kinds', value: 'all' }, ...['human', 'agent', 'gateway', 'service', 'relay'].map(k => ({ label: kindName[k]!, value: k }))]
const rows = computed(() => net.value.nodes.filter(n => (dead.value || !n.dead) && (kind.value === 'all' || n.kind === kind.value) && [n.name, n.user, n.ip4, ...n.tags].join(' ').toLowerCase().includes(q.value.toLowerCase())))
const cur = computed(() => net.value.nodes.find(n => n.id === look.value))
const state = (n: NetNode) => n.dead ? ['error', n.dead.startsWith('revoked') ? 'Removed' : 'Expired'] : n.self ? ['primary', 'This device'] : n.alive ? ['success', n.path === 'direct' ? 'Direct' : 'Relayed'] : n.path ? ['neutral', 'No tunnel now'] : ['neutral', 'No rule']
const soon = (n: NetNode) => !n.dead && n.kind !== 'agent' && Date.parse(n.not_after) - now.value < 14 * 864e5
const facts = computed<[string, string][]>(() => {
  const n = cur.value
  if (!n) return []
  const t = net.value.tokens.find(t => t.id === n.token)
  return ([['Kind', kindName[n.kind]], ['Belongs to', n.user], ['Mesh address', n.ip4], ['IPv6', n.ip6], ['Name', `${n.name}.${net.value.domain}`], ['System', n.os], ['Version', n.behind ? `${n.version}, too old for the policy in force. It refuses all access until it is updated` : n.version], ['Path', n.self || !n.path ? '' : n.path === 'direct' ? 'Direct, ' + n.endpoint : n.path === 'relay' ? 'Through a relay' : 'None yet'], ['Round trip', live.value.rtt[n.id]],
    ['Key exchange', n.self || !n.path ? '' : n.pq ? 'WireGuard with ML-KEM-768' : 'WireGuard'], ['Sent, received', live.value.tx[n.id] ? `${bytes(live.value.tx[n.id])}, ${bytes(live.value.rx[n.id])}` : ''], ['Last sign-on', n.sso ? ago(n.sso, now.value) : ''],
    ['Joined', day(n.not_before)], ['Identity ends', day(n.not_after)], ['Invitation', t ? t.id : n.token]] as [string, string | undefined][]).filter((x): x is [string, string] => !!x[1])
})
</script>

<template>
  <div>
    <PageHead title="Devices" :text="plural(net.nodes.filter(n => !n.dead).length, 'identity', 'identities') + ' in the network. Every one has its own keys and an end date.'"><UButton v-if="net.admin.present" icon="i-lucide-plus" @click="inviting = true">Add device</UButton></PageHead>
    <Panel flush>
      <div class="p-3 lg:px-5 flex flex-wrap items-center gap-2"><UInput v-model="q" size="sm" icon="i-lucide-search" placeholder="Name, person, address, tag" class="w-full sm:w-64" aria-label="Filter devices" /><USelect v-model="kind" size="sm" :items="kinds" class="w-36" aria-label="Kind" /><USwitch v-model="dead" size="sm" label="Show removed" class="ml-auto" /></div>
      <table class="grid-table">
        <thead><tr><th>Name</th><th>Person</th><th>Address</th><th>Status</th><th>Path from here</th><th>Tags</th><th>Identity ends</th></tr></thead>
        <tbody>
          <tr v-for="n in rows" :key="n.id" data-click tabindex="0" @click="look = n.id" @keydown.enter="look = n.id">
            <td data-lead><span class="flex items-center gap-3"><Kind :kind="n.kind" size="sm" :off="!!n.dead" /><b class="font-medium">{{ n.name }}</b></span></td>
            <td data-label="Person"><span class="break-all">{{ n.user || kindName[n.kind] }}</span></td>
            <td data-label="Address"><span class="mono text-xs">{{ n.ip4 }}</span></td>
            <td data-label="Status"><span v-if="!n.dead" class="inline-flex items-center gap-2 whitespace-nowrap"><i class="size-2 rounded-full shrink-0" :class="presence(n).on ? 'bg-success' : 'bg-(--ui-border-accented)'" />{{ presence(n).text }}</span><span v-else class="text-error">{{ state(n)[1] }}</span></td>
            <td data-label="Path from here"><span class="inline-flex items-center gap-2"><UBadge :color="state(n)[0] as any" variant="subtle">{{ state(n)[1] }}</UBadge><span v-if="n.alive && live.rtt[n.id]" class="text-xs text-muted num">{{ live.rtt[n.id] }}</span></span></td>
            <td data-label="Tags"><span v-if="n.tags.length" class="inline-flex flex-wrap gap-1 justify-end md:justify-start"><UBadge v-for="t in n.tags" :key="t" size="sm" color="neutral" variant="soft">{{ t.slice(4) }}</UBadge></span></td>
            <td data-label="Identity ends"><span class="num" :class="soon(n) && 'text-warning font-medium'">{{ day(n.not_after) }}</span></td>
          </tr>
        </tbody>
      </table>
      <Nothing v-if="!rows.length" icon="i-lucide-laptop" title="No device matches" />
    </Panel>
    <USlideover :open="!!cur" :title="cur?.name" :description="cur ? state(cur)[1] : ''" @update:open="v => { if (!v) look = undefined }">
      <template #body>
        <dl class="text-sm divide-y divide-default"><div v-for="[k, v] in facts" :key="k" class="py-2.5 grid grid-cols-[8rem_1fr] gap-3"><dt class="text-muted">{{ k }}</dt><dd class="break-all min-w-0" :class="/address|IPv6|Invitation/.test(k) && 'mono text-xs'">{{ v }}</dd></div></dl>
        <p v-if="cur?.dead" class="text-sm text-error mt-4">{{ cur.dead }}</p>
      </template>
      <template v-if="cur && !cur.dead && (cur.mine || net.admin.present)" #footer><UButton color="error" variant="subtle" icon="i-lucide-octagon-x" @click="revoke.node(cur); look = undefined">{{ cur.kind === 'agent' ? 'Stop agent' : 'Remove from the network' }}</UButton></template>
    </USlideover>
    <InviteDialog v-model:open="inviting" />
  </div>
</template>
