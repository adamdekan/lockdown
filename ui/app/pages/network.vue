<script setup lang="ts">
import type { NetNode } from '~/utils/types'

const { net, live } = useNet()
const alive = computed(() => net.value.nodes.filter(n => !n.dead && !n.self))
const me = computed(() => net.value.nodes.find(n => n.self))
const rank: Record<string, number> = { gateway: 0, service: 1, human: 2, agent: 3, relay: 4 }
// This device in the middle, everyone it talks to around it.
const spots = computed(() => {
  const l = [...alive.value].filter(n => n.kind !== 'relay').sort((a, b) => rank[a.kind]! - rank[b.kind]! || a.name.localeCompare(b.name)).slice(0, 40)
  return l.map((n, i) => { const w = (i / l.length) * Math.PI * 2 - Math.PI / 2, far = l.length > 14 && i % 2 ? 0.72 : 1; return { n, x: 400 + Math.cos(w) * 300 * far, y: 225 + Math.sin(w) * 150 * far } })
})
const line = (n: NetNode) => !n.path ? 'stroke-transparent' : !n.alive ? 'stroke-(--ui-border-accented) [stroke-dasharray:4_5]' : n.path === 'direct' ? 'stroke-success' : 'stroke-warning [stroke-dasharray:9_5]'
const routes = computed(() => net.value.policy?.routes || [])
const via = (t: string) => alive.value.concat(me.value || []).filter(n => n.tags.includes(t)).map(n => n.name)
const servers = computed(() => (net.value.policy?.control || []).map(u => new URL(u).host))
const relays = computed(() => (net.value.policy?.relays || []).map(r => new URL(r.url).host))
</script>

<template>
  <div>
    <PageHead title="Topology" :text="me ? 'As seen from this device. Traffic goes directly where the networks allow it, and through a relay otherwise. A relay only sees encrypted packets.' : 'This computer is not a device in the network.'" />
    <Panel v-if="me" flush class="hidden md:block">
      <svg viewBox="0 0 800 440" class="w-full max-h-[30rem] block" role="group" :aria-label="`${alive.filter(n => n.alive).length} peers in reach`">
        <line v-for="s in spots" :key="'l' + s.n.id" x1="400" y1="225" :x2="s.x" :y2="s.y" stroke-width="1.75" fill="none" :class="line(s.n)" />
        <g v-for="s in spots" :key="s.n.id" :transform="`translate(${s.x} ${s.y})`">
          <NuxtLink :to="s.n.kind === 'agent' ? '/agents/' + s.n.name : '/devices?name=' + s.n.name">
            <circle r="21" class="fill-(--ui-bg) stroke-(--ui-border-accented)" stroke-width="1.5" /><foreignObject x="-11" y="-11" width="22" height="22"><UIcon :name="kindIcon[s.n.kind]!" class="size-5.5 block" :class="presence(s.n).on ? 'text-default' : 'text-dimmed'" /></foreignObject>
            <text :y="s.y < 170 ? -44 : 37" text-anchor="middle" class="fill-(--ui-text) text-[12.5px] font-medium">{{ s.n.name }}</text>
            <text v-if="s.n.path" :y="s.y < 170 ? -30 : 51" text-anchor="middle" class="fill-(--ui-text-muted) text-[11px]">{{ s.n.alive ? (s.n.path === 'direct' ? 'direct' : 'relayed') + (live.rtt[s.n.id] ? ', ' + live.rtt[s.n.id] : '') : presence(s.n).on ? 'online, no tunnel now' : 'offline' }}</text>
          </NuxtLink>
        </g>
        <circle cx="400" cy="225" r="28" class="fill-primary" /><foreignObject x="387" y="212" width="26" height="26"><UIcon name="i-lucide-laptop" class="size-6.5 block text-white" /></foreignObject>
        <text x="400" y="270" text-anchor="middle" class="fill-(--ui-text) text-[13px] font-semibold">{{ me.name }}</text>
      </svg>
    </Panel>
    <Panel v-if="me" title="Peers" flush class="md:hidden"><div class="divide-y divide-default border-t border-default"><NuxtLink v-for="{ n } in spots" :key="n.id" :to="'/devices?name=' + n.name" class="flex items-center gap-3 px-4 py-3"><Kind :kind="n.kind" size="sm" /><span class="flex-1 text-sm font-medium">{{ n.name }}</span><span class="text-xs text-muted num">{{ live.rtt[n.id] }}</span><UBadge :color="!n.alive ? 'neutral' : n.path === 'direct' ? 'success' : 'warning'" variant="subtle" size="sm">{{ !n.path ? 'no rule' : !n.alive ? 'no tunnel' : n.path === 'direct' ? 'direct' : 'relayed' }}</UBadge></NuxtLink></div></Panel>
    <div class="grid md:grid-cols-2 xl:grid-cols-3 gap-4 mt-4 items-start">
      <Panel title="Gateways" flush><div class="divide-y divide-default border-t border-default"><div v-for="(g, t) in net.services" :key="t" class="px-5 py-3 text-sm"><p class="font-medium">{{ String(t).slice(4) }}</p><p class="text-muted">{{ g.join(', ') }}</p><p class="text-xs text-muted mt-0.5">{{ g.length > 1 ? 'One can fail without an outage' : 'No spare' }}</p></div><p v-if="!Object.keys(net.services).length" class="px-5 py-4 text-sm text-muted">No gateway has joined.</p></div></Panel>
      <Panel title="Routed networks" flush><template #actions><UButton to="/settings/network" size="sm" color="neutral" variant="ghost">Edit</UButton></template><div class="divide-y divide-default border-t border-default"><div v-for="r in routes" :key="r.name" class="px-5 py-3 text-sm flex justify-between gap-3"><div><p class="font-medium">{{ r.name }}</p><p class="text-muted">through {{ via(r.via).join(', ') || r.via }}</p></div><span class="mono text-xs text-muted">{{ r.cidr === '0.0.0.0/0' ? 'internet' : r.cidr }}</span></div><p v-if="!routes.length" class="px-5 py-4 text-sm text-muted">No routes. Devices reach only each other and the resources.</p></div></Panel>
      <Panel title="Control servers and relays" flush><div class="divide-y divide-default border-t border-default"><div v-for="s in servers" :key="'c' + s" class="px-5 py-3 text-sm flex justify-between"><span class="mono text-xs">{{ s }}</span><span class="text-muted">control</span></div><div v-for="s in relays" :key="'r' + s" class="px-5 py-3 text-sm flex justify-between"><span class="mono text-xs">{{ s }}</span><span class="text-muted">relay</span></div></div></Panel>
    </div>
  </div>
</template>
