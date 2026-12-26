<script setup lang="ts">
import type { Access } from '~/utils/types'

const p = defineProps<{ a: Access }>()
const api = useApi()
const { now } = useNet()
interface Meta { name: string, namespace: string, creationTimestamp: string, deletionTimestamp?: string }
interface Pod { metadata: Meta, spec: { nodeName?: string, containers: { name: string }[] }, status: { phase: string, reason?: string, containerStatuses?: { ready: boolean, restartCount: number, state: Record<string, { reason?: string }> }[] } }
interface Deploy { metadata: Meta, spec: { replicas?: number }, status: { readyReplicas?: number, updatedReplicas?: number } }
interface Event { metadata: Meta, type: string, reason: string, message: string, lastTimestamp?: string, eventTime?: string, involvedObject: { kind: string, name: string } }
interface Call { label: string, method: string, path: string, body?: string }

const ns = ref(String(useRoute().query.ns || '')), spaces = ref<string[]>([]), tab = ref('pods'), error = ref('')
const items = shallowRef<{ pods: Pod[], deployments: Deploy[], events: Event[] }>({ pods: [], deployments: [], events: [] }), loaded = ref('')
const call = <T>(c: Omit<Call, 'label'>) => api.post<T>('kube', { resource: p.a.resource, method: c.method, path: c.path, body: c.body || '' })
const list = (path: string) => call<{ items: never[] }>({ method: 'GET', path }).then(r => r.items)
const base = computed(() => '/api/v1/namespaces/' + encodeURIComponent(ns.value))
const apps = computed(() => '/apis/apps/v1/namespaces/' + encodeURIComponent(ns.value) + '/deployments')
let timer: ReturnType<typeof setTimeout> | undefined, gone = false
async function load() {
  clearTimeout(timer)
  const n = ns.value, t = tab.value as keyof typeof items.value
  if (!n || gone) return
  try {
    const got = await list(t === 'deployments' ? apps.value : base.value + '/' + t)
    if (n !== ns.value || t !== tab.value) return
    items.value = { ...items.value, [t]: got }
    loaded.value = n + t
    error.value = ''
  } catch (e) { if (n === ns.value) error.value = (e as Error).message }
  if (!gone) timer = setTimeout(load, 4000)
}
onMounted(async () => {
  try { spaces.value = ((await list('/api/v1/namespaces')) as { metadata: Meta }[]).map(x => x.metadata.name) } catch (e) { error.value = (e as Error).message }
  ns.value ||= spaces.value.find(s => !/^(kube-|default$|local-path|lockdown$)/.test(s)) || spaces.value[0] || 'default'
})
watch([ns, tab], load)
onBeforeUnmount(() => { gone = true; clearTimeout(timer) })

const state = (x: Pod) => x.metadata.deletionTimestamp ? 'Terminating' : x.status.containerStatuses?.map(c => c.state.waiting?.reason || c.state.terminated?.reason).find(Boolean) || x.status.reason || x.status.phase
const good = (s: string) => ['Running', 'Succeeded', 'Completed'].includes(s)
const ready = (x: Pod) => `${x.status.containerStatuses?.filter(c => c.ready).length || 0}/${x.spec.containers.length}`

// A change that waits for approval is sent again exactly as it was, because the
// approval covers those bytes and nothing else.
const pending = ref<Call>(), refusal = ref(''), busy = ref(false), done = ref('')
async function change(c: Call) {
  busy.value = true
  done.value = refusal.value = ''
  pending.value = c
  try {
    await call(c)
    done.value = c.label
    pending.value = undefined
    load()
  } catch (e) { refusal.value = (e as Error).message } finally { busy.value = false }
}
const patch = (d: Deploy, label: string, spec: unknown): Call => ({ label, method: 'PATCH', path: `${apps.value}/${d.metadata.name}`, body: JSON.stringify({ spec }) })
const restart = (d: Deploy) => change(patch(d, `Restart ${d.metadata.name}`, { template: { metadata: { annotations: { 'lockdown/restarted-at': new Date().toISOString() } } } }))
const scale = (d: Deploy, by: number) => change(patch(d, `Scale ${d.metadata.name} to ${Math.max(0, (d.spec.replicas ?? 1) + by)}`, { replicas: Math.max(0, (d.spec.replicas ?? 1) + by) }))

const logs = ref<Pod>(), shell = ref<Pod>(), box = ref(''), text = ref(''), logError = ref(''), out = ref<HTMLElement>()
let logTimer: ReturnType<typeof setTimeout> | undefined
async function tail() {
  clearTimeout(logTimer)
  const x = logs.value
  if (!x) return
  try {
    const r = await call<{ text?: string }>({ method: 'GET', path: `${base.value}/pods/${x.metadata.name}/log?tailLines=300&container=${encodeURIComponent(box.value)}` })
    if (logs.value !== x) return
    const end = !out.value || out.value.scrollHeight - out.value.scrollTop - out.value.clientHeight < 40
    text.value = r.text ?? JSON.stringify(r)
    logError.value = ''
    if (end) nextTick(() => out.value?.scrollTo({ top: out.value.scrollHeight }))
  } catch (e) { logError.value = (e as Error).message }
  logTimer = setTimeout(tail, 2000)
}
function show(x: Pod, what: 'logs' | 'shell') {
  box.value = x.spec.containers[0]!.name
  text.value = ''
  if (what === 'shell') { shell.value = x; return }
  logs.value = x
  tail()
}
const logsOpen = computed({ get: () => !!logs.value, set: (v) => { if (!v) { logs.value = undefined; clearTimeout(logTimer) } } })
const may = (a: string) => p.a.actions['k8s:' + a] !== 'deny'
</script>

<template>
  <div class="space-y-4">
    <div class="flex flex-wrap items-center gap-2">
      <UInputMenu v-model="ns" :items="[...new Set([...spaces, ns].filter(Boolean))]" create-item icon="i-lucide-box" class="w-full sm:w-56" aria-label="Namespace" @create="(s: string) => { ns = s }" />
      <UTabs v-model="tab" size="sm" :content="false" :items="[{ label: 'Pods', value: 'pods' }, { label: 'Deployments', value: 'deployments' }, { label: 'Events', value: 'events' }]" />
    </div>
    <UAlert v-if="refusal" color="warning" variant="subtle" icon="i-lucide-hand" :title="pending?.label + ' was not done'" :description="refusal" :actions="[{ label: 'Try again', loading: busy, onClick: () => change(pending!) }]" :close="{ onClick: () => { refusal = '' } }" />
    <UAlert v-if="done" color="success" variant="subtle" icon="i-lucide-circle-check" :title="done + ': done'" :close="{ onClick: () => { done = '' } }" />
    <UAlert v-if="error" color="error" variant="subtle" icon="i-lucide-circle-x" title="The gateway or the cluster refused" :description="error" />
    <Panel v-if="shell" flush :title="'Shell in ' + shell.metadata.name">
      <template #actions><UButton size="sm" color="neutral" variant="ghost" icon="i-lucide-x" @click="shell = undefined">Close</UButton></template>
      <SshTerminal :key="shell.metadata.name" :a="a" :pod="{ namespace: shell.metadata.namespace, pod: shell.metadata.name, container: box }" />
    </Panel>
    <Panel v-if="loaded === ns + tab" flush>
      <template v-if="tab === 'pods'">
        <table v-if="items.pods.length" class="grid-table">
          <thead><tr><th>Pod</th><th>Status</th><th>Ready</th><th>Restarts</th><th>Age</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody><tr v-for="x in items.pods" :key="x.metadata.name">
            <td data-lead class="font-medium break-all">{{ x.metadata.name }}</td>
            <td data-label="Status"><UBadge :color="good(state(x)) ? 'success' : 'warning'" variant="subtle">{{ state(x) }}</UBadge></td>
            <td data-label="Ready" class="num">{{ ready(x) }}</td>
            <td data-label="Restarts" class="num">{{ x.status.containerStatuses?.reduce((n, c) => n + c.restartCount, 0) || 0 }}</td>
            <td data-label="Age" class="num">{{ span(x.metadata.creationTimestamp, undefined, now) }}</td>
            <td><div class="flex gap-1 sm:justify-end">
              <UButton size="xs" color="neutral" variant="subtle" icon="i-lucide-scroll-text" @click="show(x, 'logs')">Logs</UButton>
              <UButton v-if="may('exec')" size="xs" color="neutral" variant="subtle" icon="i-lucide-square-terminal" @click="show(x, 'shell')">Shell</UButton>
              <UButton v-if="may('write')" size="xs" color="error" variant="ghost" icon="i-lucide-trash-2" :aria-label="'Delete ' + x.metadata.name" @click="change({ label: 'Delete ' + x.metadata.name, method: 'DELETE', path: `${base}/pods/${x.metadata.name}` })" />
            </div></td>
          </tr></tbody>
        </table>
        <Nothing v-else icon="i-lucide-box" title="No pods in this namespace" />
      </template>
      <template v-else-if="tab === 'deployments'">
        <table v-if="items.deployments.length" class="grid-table">
          <thead><tr><th>Deployment</th><th>Ready</th><th>Age</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody><tr v-for="x in items.deployments" :key="x.metadata.name">
            <td data-lead class="font-medium break-all">{{ x.metadata.name }}</td>
            <td data-label="Ready" class="num">{{ x.status.readyReplicas || 0 }}/{{ x.spec.replicas ?? 1 }}</td>
            <td data-label="Age" class="num">{{ span(x.metadata.creationTimestamp, undefined, now) }}</td>
            <td><div v-if="may('write')" class="flex gap-1 sm:justify-end">
              <UButton size="xs" color="neutral" variant="subtle" icon="i-lucide-rotate-cw" :disabled="busy" @click="restart(x)">Restart</UButton>
              <UButton size="xs" color="neutral" variant="subtle" icon="i-lucide-minus" :disabled="busy" :aria-label="'One replica less of ' + x.metadata.name" @click="scale(x, -1)" />
              <UButton size="xs" color="neutral" variant="subtle" icon="i-lucide-plus" :disabled="busy" :aria-label="'One replica more of ' + x.metadata.name" @click="scale(x, 1)" />
            </div></td>
          </tr></tbody>
        </table>
        <Nothing v-else icon="i-lucide-layers" title="No deployments in this namespace" />
      </template>
      <ul v-else-if="items.events.length" class="divide-y divide-default">
        <li v-for="x in [...items.events].reverse()" :key="x.metadata.name" class="px-4 py-3 text-sm flex gap-3"><UIcon :name="x.type === 'Warning' ? 'i-lucide-triangle-alert' : 'i-lucide-info'" class="size-4 mt-0.5 shrink-0" :class="x.type === 'Warning' ? 'text-warning' : 'text-dimmed'" /><div class="min-w-0"><p class="font-medium">{{ x.reason }} <span class="font-normal text-muted break-all">{{ x.involvedObject.kind }} {{ x.involvedObject.name }}</span></p><p class="text-muted break-words">{{ x.message }}</p></div></li>
      </ul>
      <Nothing v-else icon="i-lucide-bell" title="No recent events" />
    </Panel>
    <USlideover v-model:open="logsOpen" :title="'Logs of ' + (logs?.metadata.name || '')" description="The last 300 lines, updated every two seconds." :ui="{ content: 'max-w-3xl' }">
      <template #body>
        <USelect v-if="logs && logs.spec.containers.length > 1" v-model="box" :items="logs.spec.containers.map(c => c.name)" class="mb-3 w-56" aria-label="Container" @update:model-value="nextTick(tail)" />
        <p v-if="logError" role="alert" class="text-sm text-error mb-3">{{ logError }}</p>
        <pre ref="out" tabindex="0" aria-label="Log lines" class="mono text-xs whitespace-pre-wrap break-words rounded-lg bg-[#0d0f14] text-[#d6dae3] p-4 h-[calc(100dvh-12rem)] overflow-y-auto">{{ text }}</pre>
      </template>
    </USlideover>
  </div>
</template>
