<script setup lang="ts">
import type { Bucket } from '~/components/Bars.vue'
import type { Finding, Session } from '~/utils/types'

const { net, now, live } = useNet()
const api = useApi()
const hours = ref(24)
const { data: ins, refresh } = usePoll(() => net.value.is_auditor ? api.get<{ buckets: Bucket[], denied: { name: string, count: number }[], resources: { name: string, count: number }[], sessions: number, rotated: number, by_agents: number, by_people: number }>('insights?hours=' + hours.value) : Promise.resolve(undefined), 5000)
watch(hours, refresh)
const { data: ses } = usePoll(() => api.get<{ sessions: Session[] }>('sessions'), 4000)
const open = computed(() => (ses.value?.sessions || []).filter(s => s.live))
const alive = computed(() => net.value.nodes.filter(n => !n.dead))
const count = (k: string) => alive.value.filter(n => n.kind === k).length
const waiting = computed(() => bundle(net.value.requests.filter(r => r.state === 'waiting' && r.can_decide && now.value - Date.parse(r.created) < 864e5)))
const tasks = computed(() => net.value.tasks.filter(t => Date.parse(t.not_after) > now.value))
const tiles = computed(() => [
  { to: '/sessions', label: 'Open sessions', n: open.value.length, sub: ins.value ? plural(ins.value.sessions, 'session') + (hours.value === 24 ? ' today' : ' in this period') : 'yours and your agents\'' },
  { to: '/requests', label: 'Waiting for you', n: waiting.value.length, sub: waiting.value.length ? 'oldest ' + ago(waiting.value.at(-1)!.r.created, now.value) : 'nothing to decide', hot: waiting.value.length > 0 },
  { to: '/agents', label: 'AI agents', n: count('agent'), sub: plural(tasks.value.length, 'running task') },
  { to: '/devices', label: 'Devices', n: count('human') + count('service'), sub: `${alive.value.filter(n => presence(n).on).length} of ${alive.value.length} online, ${plural(new Set(alive.value.filter(n => n.kind === 'human').map(n => n.user)).size, 'person', 'people')}` }
])
const lv: Record<Finding['level'], string> = { high: 'text-error', medium: 'text-warning', low: 'text-info' }
const all = ref(false)
</script>

<template>
  <div>
    <PageHead title="Overview" :text="`${net.net} · policy version ${net.policy?.epoch ?? 'none'} · ${plural(net.authority.admins.length, 'admin')}, ${net.authority.threshold} must sign`">
      <USelect v-if="net.is_auditor" v-model="hours" size="sm" class="w-36" :items="[{ label: 'Last hour', value: 1 }, { label: 'Last 24 hours', value: 24 }, { label: 'Last 7 days', value: 168 }, { label: 'Last 30 days', value: 720 }]" aria-label="Period" />
      <UButton to="/access" size="sm" icon="i-lucide-square-terminal">Connect</UButton>
    </PageHead>
    <UAlert v-for="p in net.problems" :key="p" class="mb-3" color="error" variant="subtle" icon="i-lucide-triangle-alert" title="The signed state has a problem" :description="p" />

    <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 lg:gap-4">
      <NuxtLink v-for="t in tiles" :key="t.label" :to="t.to" class="rounded-lg bg-default ring p-4 hover:ring-primary/50 transition" :class="t.hot ? 'ring-warning/60' : 'ring-default'">
        <p class="text-sm text-muted">{{ t.label }}</p>
        <p class="text-3xl font-semibold tracking-tight num mt-1" :class="t.hot && 'text-warning'">{{ t.n }}</p>
        <p class="text-xs text-muted mt-1 truncate">{{ t.sub }}</p>
      </NuxtLink>
    </div>

    <div class="grid lg:grid-cols-3 gap-4 mt-4 items-start">
      <div class="lg:col-span-2 space-y-4 min-w-0">
        <Panel v-if="waiting.length" title="Waiting for your decision" flush>
          <div class="divide-y divide-default border-t border-default"><RequestCard v-for="x in waiting.slice(0, 3)" :key="x.r.id" :r="x.r" :steps="x.steps" /></div>
          <NuxtLink v-if="waiting.length > 3" to="/requests" class="block border-t border-default px-5 py-3 text-sm font-medium text-primary">All {{ waiting.length }} requests</NuxtLink>
        </Panel>
        <Panel v-if="net.is_auditor" title="Access decisions" text="Every attempt that reached a gateway or device, from the signed log">
          <Bars v-if="ins" :buckets="ins.buckets" :hours="hours" />
          <USkeleton v-else class="h-52" />
          <div v-if="ins" class="grid sm:grid-cols-2 gap-x-8 gap-y-5 mt-6">
            <div v-for="l in [{ t: 'Most used', d: ins.resources, c: 'bg-primary' }, { t: 'Most denied', d: ins.denied, c: 'bg-error' }]" :key="l.t">
              <p class="text-sm font-medium mb-2">{{ l.t }}</p>
              <p v-if="!l.d.length" class="text-sm text-muted">Nothing in this period.</p>
              <div v-for="x in l.d" :key="x.name" class="py-1">
                <p class="flex justify-between gap-3 text-sm"><span class="truncate" :title="x.name">{{ x.name }}</span><span class="num text-muted">{{ x.count }}</span></p>
                <div class="h-1 rounded-full bg-elevated mt-1"><div class="h-1 rounded-full" :class="l.c" :style="{ width: x.count / l.d[0]!.count * 100 + '%' }" /></div>
              </div>
            </div>
          </div>
          <p v-if="ins" class="text-sm text-muted mt-5 pt-4 border-t border-default">People made <b class="text-default num">{{ ins.by_people }}</b> attempts, AI agents <b class="text-default num">{{ ins.by_agents }}</b>. {{ plural(ins.rotated, 'credential was', 'credentials were') }} rotated.</p>
        </Panel>
        <Panel title="Open now" flush>
          <template #actions><UButton to="/sessions" size="sm" color="neutral" variant="ghost" trailing-icon="i-lucide-arrow-right">All sessions</UButton></template>
          <div class="divide-y divide-default border-t border-default">
            <NuxtLink v-for="s in open.slice(0, 5)" :key="s.id" :to="'/sessions/' + s.id" class="flex items-center gap-3 px-4 lg:px-5 py-3 hover:bg-muted">
              <Kind :kind="s.type" size="sm" />
              <div class="min-w-0 flex-1"><p class="text-sm font-medium truncate">{{ s.principal }} on {{ s.resource }}</p><p class="text-xs text-muted truncate">{{ s.summary || actionName(s.action) }}</p></div>
              <span class="text-xs text-muted num">{{ span(s.started, undefined, now) }}</span>
            </NuxtLink>
            <p v-if="!open.length" class="px-5 py-6 text-sm text-muted">No privileged session is open.</p>
          </div>
        </Panel>
      </div>

      <div class="space-y-4 min-w-0">
        <Panel title="Security posture" text="Computed from the signed state of this network" flush>
          <ul class="border-t border-default divide-y divide-default">
            <li v-for="f in (all ? net.findings : net.findings.slice(0, 5))" :key="f.title">
              <NuxtLink :to="f.to" class="flex gap-3 px-4 lg:px-5 py-3 hover:bg-muted">
                <UIcon :name="f.level === 'high' ? 'i-lucide-octagon-alert' : f.level === 'medium' ? 'i-lucide-triangle-alert' : 'i-lucide-info'" class="size-4.5 mt-0.5 shrink-0" :class="lv[f.level]" />
                <div class="min-w-0"><p class="text-sm font-medium">{{ f.title }}</p><p class="text-xs text-muted mt-0.5">{{ f.detail }}</p><p class="text-xs text-dimmed mt-1">{{ f.control }}</p></div>
              </NuxtLink>
            </li>
            <li v-if="!net.findings.length" class="px-5 py-6 text-sm flex gap-2"><UIcon name="i-lucide-circle-check" class="size-5 text-success" />No open findings.</li>
          </ul>
          <button v-if="net.findings.length > 5" type="button" class="w-full border-t border-default px-5 py-3 text-sm font-medium text-primary text-left cursor-pointer" @click="all = !all">{{ all ? 'Show fewer' : `Show all ${net.findings.length}` }}</button>
        </Panel>
        <Panel v-if="!net.self.no_node" title="This device">
          <dl class="text-sm space-y-2.5">
            <div class="flex justify-between gap-3"><dt class="text-muted">Control server</dt><dd>{{ net.online ? 'Connected' : 'Not reachable' }}</dd></div>
            <div class="flex justify-between gap-3"><dt class="text-muted">Peers in reach</dt><dd class="num">{{ net.nodes.filter(n => n.alive).length }} of {{ net.nodes.filter(n => n.path).length }}</dd></div>
            <div class="flex justify-between gap-3"><dt class="text-muted">Direct traffic</dt><dd class="num">{{ bytes(live.direct) }}</dd></div>
            <div class="flex justify-between gap-3"><dt class="text-muted">Relayed traffic</dt><dd class="num">{{ bytes(live.relayed) }}</dd></div>
            <div v-if="net.policy?.oidc" class="flex justify-between gap-3 items-center"><dt class="text-muted">Single sign-on</dt><dd><span v-if="net.self.sso">{{ ago(net.self.sso_at, now) }}</span><SignOn v-else /></dd></div>
          </dl>
        </Panel>
      </div>
    </div>
  </div>
</template>
