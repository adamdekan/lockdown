<script setup lang="ts">
const p = defineProps<{ name: string }>()
interface Tool { name: string, state: 'accepted' | 'changed' | 'new' | 'gone' | 'open', digest?: string, now?: string, before?: string }
const api = useApi()
const { doc, edit } = useDraft()
const got = ref<{ upstream: string, pinned: boolean, tools: Tool[] }>(), error = ref(''), busy = ref(false), seen = ref('')
async function load() {
  busy.value = true
  error.value = ''
  try { got.value = await api.get('tools?resource=' + encodeURIComponent(p.name)) } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
onMounted(load)
const drafted = computed(() => doc.value.resources?.find(r => r.name === p.name)?.tools)
const label = { accepted: 'Accepted', changed: 'Changed, blocked', new: 'New, blocked', gone: 'No longer offered', open: 'Not checked' }
const color = { accepted: 'success', changed: 'error', new: 'warning', gone: 'neutral', open: 'warning' } as const
const inDraft = (t: Tool) => t.state !== 'accepted' && !!t.digest && drafted.value?.[t.name] === t.digest
// A changed tool isn't among them: somebody has to look at that one by itself.
const waiting = computed(() => got.value?.tools.filter(t => t.state !== 'changed' && t.digest && drafted.value?.[t.name] !== t.digest) || [])
function accept(ts: Tool[]) {
  edit((d) => {
    const r = d.resources!.find(x => x.name === p.name)!
    r.upstream = got.value!.upstream
    r.tools = { ...r.tools, ...Object.fromEntries(ts.map(t => [t.name, t.digest!])) }
  })
}
const drop = (t: Tool) => edit((d) => {
  const r = d.resources!.find(x => x.name === p.name)!
  r.tools = Object.fromEntries(Object.entries(r.tools || {}).filter(([n]) => n !== t.name))
})
const last = computed(() => Object.keys(drafted.value || {}).length < 2) // an empty list would turn the check off
</script>

<template>
  <Panel title="Tools" text="A model follows what a tool says about itself. Accept what you have read. If the server changes it later, it is blocked." flush>
    <template #actions><UButton size="sm" color="neutral" variant="ghost" icon="i-lucide-refresh-cw" aria-label="Ask the server again" :loading="busy" @click="load" /><UButton v-if="waiting.length > 1" size="sm" variant="subtle" @click="accept(waiting)">Accept all {{ waiting.length }}</UButton></template>
    <UAlert v-if="error" color="error" variant="subtle" icon="i-lucide-circle-alert" title="The tools can't be read" :description="error" class="mx-4 lg:mx-5 mb-4 w-auto" />
    <UAlert v-else-if="got && !got.pinned && !drafted" color="warning" variant="subtle" icon="i-lucide-triangle-alert" title="This server can change its tools unnoticed" description="Agents get whatever it offers, as far as the rules allow." class="mx-4 lg:mx-5 mb-4 w-auto" />
    <ul v-if="got?.tools.length" class="border-t border-default divide-y divide-default">
      <li v-for="t in got.tools" :key="t.name" class="px-4 lg:px-5 py-3">
        <div class="flex flex-wrap items-center gap-x-3 gap-y-2">
          <button type="button" class="flex items-center gap-2 min-w-0 flex-1 text-left cursor-pointer" :aria-expanded="seen === t.name" @click="seen = seen === t.name ? '' : t.name"><UIcon name="i-lucide-chevron-right" class="size-4 shrink-0 text-dimmed transition-transform" :class="{ 'rotate-90': seen === t.name }" /><b class="mono text-sm font-medium break-all">{{ t.name }}</b></button>
          <UBadge v-if="inDraft(t)" color="info" variant="subtle">Accepted in your draft</UBadge><UBadge v-else :color="color[t.state]" variant="subtle">{{ label[t.state] }}</UBadge>
          <UButton v-if="t.digest && drafted?.[t.name] !== t.digest" size="xs" variant="subtle" :aria-label="'Accept ' + t.name" @click="accept([t])">Accept</UButton>
          <UButton v-else-if="drafted?.[t.name] && !last" size="xs" color="neutral" variant="ghost" :aria-label="'Block ' + t.name" @click="drop(t)">Block</UButton>
        </div>
        <div v-if="seen === t.name" class="mt-3">
          <DiffView v-if="t.state === 'changed' && t.before && t.now" :before="t.before" :after="t.now" />
          <template v-else><p v-if="t.state === 'changed'" class="text-xs text-muted mb-2">No gateway has seen the accepted version, so only the new one is shown.</p><pre class="mono text-xs whitespace-pre-wrap break-words rounded-lg ring ring-default p-3">{{ t.now || t.before || 'No gateway has seen it.' }}</pre></template>
        </div>
      </li>
    </ul>
    <Nothing v-else-if="got && !error" icon="i-lucide-plug" title="The server offers no tools" />
  </Panel>
</template>
