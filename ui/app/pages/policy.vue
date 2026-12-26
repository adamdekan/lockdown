<script setup lang="ts">
import type { Check, Doc, PolicyTest, Rule } from '~/utils/types'

const { net } = useNet()
const { doc, edit, set, dirty } = useDraft()
const api = useApi()
const toast = useToast()
const route = useRoute()
const tab = ref(String(route.query.tab || 'rules'))
const check = shallowRef<Check>(), yaml = ref(''), typed = ref(false), yamlError = ref('')
let timer: ReturnType<typeof setTimeout> | undefined, run = 0
async function look() {
  const me = ++run
  const c = await api.post<Check>('policy/check', { doc: doc.value }).catch(() => undefined)
  if (me !== run || !c) return
  check.value = c
  if (!typed.value) yaml.value = c.yaml || ''
}
watch(doc, () => { clearTimeout(timer); timer = setTimeout(look, 200) }, { immediate: true })
// Text is taken over into the draft as soon as it can be read.
watch(yaml, (t) => {
  if (t === check.value?.yaml) { yamlError.value = ''; return }
  typed.value = true
  clearTimeout(timer)
  timer = setTimeout(async () => {
    const me = ++run
    const c = await api.post<Check>('policy/check', { yaml: t }).catch(() => undefined)
    if (me !== run || !c) return
    check.value = { ...c, yaml: t }
    yamlError.value = c.error || ''
    if (c.doc) set({ ...c.doc, epoch: doc.value.epoch, created: doc.value.created } as Doc)
  }, 500)
})
watch(tab, () => { typed.value = false; look() })
const q = ref(''), editing = ref(false), rule = ref<Rule>()
const rules = computed(() => (check.value?.rules || []).map(r => ({ r, t: tell(r) })).filter(x => (x.r.id + x.r.text).toLowerCase().includes(q.value.toLowerCase())))
const old = computed(() => new Set([...(net.value.policy?.cedar || '').matchAll(/@id\("([^"]+)"\)/g)].map(m => m[1])))
const drop = (r: Rule) => edit((d) => { d.cedar = splice(d.cedar, r, '') })

const results = ref<string[]>([])
watch(() => [tab.value, doc.value] as const, async ([t]) => { if (t === 'tests') results.value = await Promise.all((doc.value.tests || []).map(x => api.post<{ outcome: string }>('simulate', { as: x.as, tags: x.tags || [], action: x.action, resource: x.resource, with: x.with || {}, doc: doc.value }).then(r => r.outcome, e => (e as Error).message))) }, { immediate: true })
const sim = ref({ as: '', action: '', resource: '', sso: false, approved: false, task: false, login: '', command: '', path: '', tool: '', namespace: '' })
const verdict = ref<{ outcome: string, needs: string[] | null, rules: string[] | null, errors: string[] | null }>(), simError = ref('')
const people = computed(() => [...new Set(Object.values(doc.value.groups || {}).flat())].concat([...new Set(net.value.nodes.filter(n => n.kind === 'agent' && !n.dead).map(n => `agent:${n.name}@${n.user}`))]))
const where = computed(() => [...(doc.value.resources || []).map(r => r.name), ...(doc.value.secrets || []).map(s => s.name)])
const acts = computed(() => { const r = doc.value.resources?.find(r => r.name === sim.value.resource); return r ? [...actionsOf(r), 'session:end'] : ['reveal', 'rotate'] })
const target = computed(() => doc.value.resources?.find(r => r.name === sim.value.resource))
watch(() => sim.value.resource, () => { if (!acts.value.includes(sim.value.action)) sim.value.action = acts.value[0] || ''; sim.value.login = target.value?.logins?.[0] || '' })
const facts = () => { const s = sim.value, w: Record<string, unknown> = {}; for (const k of ['sso', 'approved', 'task'] as const) if (s[k]) w[k] = true; for (const k of ['login', 'command', 'path', 'tool', 'namespace'] as const) if (s[k]) w[k] = s[k]; if (s.command && !/[;&|<>$`(){}\\\n]/.test(s.command)) w.simple = true; return w }
watch([sim, doc], async () => {
  verdict.value = undefined
  simError.value = ''
  if (!sim.value.as || !sim.value.action || !sim.value.resource) return
  try { verdict.value = await api.post('simulate', { as: sim.value.as, action: sim.value.action, resource: sim.value.resource, with: facts(), doc: doc.value }) } catch (e) { simError.value = (e as Error).message }
}, { deep: true })
function keep() {
  const t: PolicyTest = { as: sim.value.as, action: sim.value.action, resource: sim.value.resource, with: facts(), expect: verdict.value!.outcome }
  edit((d) => { (d.tests ||= []).push(t) })
  toast.add({ title: 'Added as a test', description: 'A policy that changes this answer can no longer be published.', color: 'success', icon: 'i-lucide-flask-conical' })
}
interface Version { epoch: number, created: string, signers: string[], active: boolean, yaml: string }
const { data: past, refresh: again } = usePoll(() => api.get<Version[]>('history'), 8000)
watch(() => net.value.policy?.epoch, () => again())
const seen = ref<number>()
async function restore(v: Version) {
  const c = await api.post<Check>('policy/check', { yaml: v.yaml })
  if (c.doc) { set({ ...c.doc, epoch: net.value.policy?.epoch || 0, created: net.value.policy?.created || '' } as Doc); toast.add({ title: `Version ${v.epoch} is in your draft`, icon: 'i-lucide-history' }) }
}
const waits = (e: number) => net.value.pending.some(p => p.kind === 'policy' && Number(p.id) === e)
</script>

<template>
  <div>
    <PageHead title="Policy" :text="`Version ${net.policy?.epoch ?? 'none'}, enforced by every device and gateway on its own. A change needs ${plural(net.authority.threshold, 'admin signature')}.`"><UButton v-if="tab === 'rules'" icon="i-lucide-plus" @click="rule = undefined; editing = true">New rule</UButton></PageHead>
    <div class="overflow-x-auto -mx-4 px-4 mb-4"><UTabs v-model="tab" size="sm" :content="false" class="min-w-max sm:w-fit" :items="[{ label: 'Rules', value: 'rules', icon: 'i-lucide-list-checks' }, { label: 'Text', value: 'text', icon: 'i-lucide-code' }, { label: 'Try it', value: 'try', icon: 'i-lucide-flask-conical' }, { label: 'Tests', value: 'tests', icon: 'i-lucide-clipboard-check' }, { label: 'History', value: 'history', icon: 'i-lucide-history' }]" /></div>
    <UAlert v-if="dirty && check?.error && tab !== 'text'" color="error" variant="subtle" icon="i-lucide-circle-x" title="Your draft can't be published yet" :description="check.error" class="mb-4" :ui="{ description: 'whitespace-pre-wrap' }" />

    <Panel v-if="tab === 'rules'" flush>
      <div class="p-3 lg:px-5"><UInput v-model="q" size="sm" icon="i-lucide-search" placeholder="Filter rules" class="w-full sm:w-64" aria-label="Filter rules" /></div>
      <ul class="divide-y divide-default border-t border-default">
        <li v-for="{ r, t } in rules" :key="r.id" class="px-4 lg:px-5 py-3.5 flex gap-3 items-start">
          <UIcon :name="r.effect === 'permit' ? 'i-lucide-circle-check' : 'i-lucide-ban'" class="size-5 shrink-0 mt-0.5" :class="r.effect === 'permit' ? 'text-success' : 'text-error'" />
          <div class="flex-1 min-w-0">
            <p class="text-[15px] leading-snug break-words"><b class="font-semibold">{{ t.who }}</b> <span class="text-muted">{{ r.effect === 'permit' ? 'may' : 'may never' }}</span> <b class="font-semibold">{{ t.what }}</b> <span class="text-muted">on</span> <b class="font-semibold">{{ t.where }}</b></p>
            <p v-if="t.when.length" class="text-sm text-muted mt-0.5 break-words">{{ t.when.map(w => w.startsWith('unless') ? w : 'when ' + w).join(', ') }}</p>
            <p class="text-xs text-dimmed mt-1 mono">{{ r.id }}</p>
          </div>
          <UBadge v-if="!old.has(r.id)" size="sm" variant="subtle">Draft</UBadge>
          <UButton size="sm" color="neutral" variant="ghost" icon="i-lucide-pencil" :aria-label="'Edit ' + r.id" @click="rule = r; editing = true" /><UButton size="sm" color="neutral" variant="ghost" icon="i-lucide-trash-2" :aria-label="'Delete ' + r.id" @click="drop(r)" />
        </li>
      </ul>
      <Nothing v-if="check && !rules.length" icon="i-lucide-list-checks" title="No rules" text="Without a rule nobody can reach anything." />
    </Panel>

    <Panel v-else-if="tab === 'text'" title="The whole policy" text="The same draft as in the forms. The rules are Cedar." flush>
      <template #actions><UBadge v-if="yamlError || check?.error" color="error" variant="subtle">Has an error</UBadge><UBadge v-else color="success" variant="subtle">Valid, {{ plural(check?.tests || 0, 'test') }} passed</UBadge><UButton size="sm" color="neutral" variant="ghost" icon="i-lucide-download" @click="download('policy.yaml', yaml, 'text/yaml')">Download</UButton></template>
      <pre v-if="yamlError || check?.error" role="alert" class="px-5 py-3 text-xs mono text-error bg-error/10 whitespace-pre-wrap">{{ yamlError || check?.error }}</pre>
      <div class="border-t border-default h-[calc(100dvh-22rem)] min-h-96"><CodeEditor v-if="check" v-model="yaml" label="Policy text" /></div>
    </Panel>

    <div v-else-if="tab === 'try'" class="grid lg:grid-cols-2 gap-4 items-start">
      <Panel title="Could somebody do this?" :text="dirty ? 'Answered with your draft' : 'Answered with the policy in force'">
        <div class="space-y-4">
          <UFormField label="Who" name="as"><UInputMenu v-model="sim.as" :items="people" create-item placeholder="Person or agent" @create="(t: string) => { sim.as = t }" /></UFormField>
          <div class="grid sm:grid-cols-2 gap-3"><UFormField label="Resource or secret" name="rs"><USelectMenu v-model="sim.resource" :items="where" placeholder="Choose" /></UFormField><UFormField label="Action" name="ac"><USelect v-model="sim.action" :items="acts.map(a => ({ label: actionName(a), value: a }))" /></UFormField></div>
          <div class="flex flex-wrap gap-x-6 gap-y-3"><USwitch v-model="sim.sso" label="Signed in" /><USwitch v-model="sim.approved" label="Approved" /><USwitch v-model="sim.task" label="Task running" /></div>
          <UFormField v-if="target?.type === 'ssh'" label="Login" name="lo"><USelect v-model="sim.login" :items="target.logins" /></UFormField>
          <UFormField v-if="sim.action === 'ssh:exec'" label="Command" name="co"><UInput v-model="sim.command" class="mono" /></UFormField>
          <UFormField v-if="target?.type === 'http'" label="Path" name="pa"><UInput v-model="sim.path" class="mono" /></UFormField>
          <UFormField v-if="target?.type === 'kubernetes'" label="Namespace" name="ns"><UInput v-model="sim.namespace" class="mono" /></UFormField>
          <UFormField v-if="sim.action === 'mcp:call'" label="Tool" name="to"><UInput v-model="sim.tool" class="mono" /></UFormField>
        </div>
      </Panel>
      <Panel title="Answer">
        <div v-if="verdict" class="space-y-4">
          <p class="text-2xl font-semibold flex items-center gap-2.5" role="status"><UIcon :name="verdict.outcome === 'allow' ? 'i-lucide-circle-check' : verdict.outcome === 'deny' ? 'i-lucide-ban' : 'i-lucide-hand'" class="size-7" :class="{ 'text-success': verdict.outcome === 'allow', 'text-error': verdict.outcome === 'deny', 'text-warning': !['allow', 'deny'].includes(verdict.outcome) }" />{{ verdict.needs?.length ? outcomeText('needs ' + verdict.needs.join(' and ')) : outcomeText(verdict.outcome) }}</p>
          <p v-if="verdict.rules?.length" class="text-sm"><span class="text-muted">Decided by</span> <span class="mono">{{ verdict.rules.join(', ') }}</span></p><p v-else class="text-sm text-muted">No rule permits it as it stands.</p>
          <p v-for="e in verdict.errors || []" :key="e" class="text-sm text-error">{{ e }}</p>
          <UButton variant="subtle" icon="i-lucide-flask-conical" @click="keep">Keep this answer as a test</UButton>
        </div>
        <p v-else class="text-sm" :class="simError ? 'text-error' : 'text-muted'">{{ simError || 'Choose who, where and what.' }}</p>
      </Panel>
    </div>

    <Panel v-else-if="tab === 'tests'" title="Tests" text="Checked before every signature, on the admin's device and again on the servers" flush>
      <table v-if="doc.tests?.length" class="grid-table border-t border-default"><thead><tr><th>Who</th><th>Does</th><th>With</th><th>Must be</th><th>Result</th><th /></tr></thead>
        <tbody><tr v-for="(t, i) in doc.tests" :key="i"><td data-lead><b class="font-medium break-all">{{ t.as }}</b></td><td data-label="Does">{{ actionName(t.action) }} on {{ t.resource }}</td><td data-label="With"><span class="text-muted">{{ Object.entries(t.with || {}).map(([k, v]) => v === true ? k : `${k} ${v}`).join(', ') }}</span></td><td data-label="Must be"><Outcome :value="t.expect" /></td>
          <td data-label="Result"><span v-if="results[i]" class="inline-flex items-center gap-1.5" :class="results[i] === t.expect ? 'text-success' : 'text-error'"><UIcon :name="results[i] === t.expect ? 'i-lucide-check' : 'i-lucide-x'" class="size-4" />{{ results[i] === t.expect ? 'passes' : 'is ' + outcomeText(results[i]).toLowerCase() }}</span></td><td data-end><UButton size="xs" color="neutral" variant="ghost" icon="i-lucide-trash-2" :aria-label="'Delete test ' + (i + 1)" @click="edit(d => { d.tests!.splice(i, 1) })" /></td></tr></tbody></table>
      <Nothing v-else icon="i-lucide-clipboard-check" title="No tests yet" text="Use “Try it” and keep an answer as a test."><UButton variant="subtle" @click="tab = 'try'">Try it</UButton></Nothing>
    </Panel>

    <Panel v-else title="Signed versions" flush>
      <ol class="divide-y divide-default border-t border-default">
        <li v-for="(v, i) in past || []" :key="v.epoch" class="px-4 lg:px-5 py-3">
          <div class="flex flex-wrap items-center gap-x-3 gap-y-2"><p class="font-medium">Version {{ v.epoch }}</p><UBadge v-if="v.active" color="success" variant="subtle">In force</UBadge><UBadge v-else-if="waits(v.epoch)" color="warning" variant="subtle">Waiting for signatures</UBadge><p class="text-sm text-muted flex-1 min-w-40">{{ stamp(v.created) }}, signed by {{ v.signers.join(', ') || 'former admins' }}</p>
            <UButton size="sm" color="neutral" variant="ghost" @click="seen = seen === v.epoch ? undefined : v.epoch">{{ seen === v.epoch ? 'Hide' : 'Changes' }}</UButton><UButton v-if="!v.active" size="sm" color="neutral" variant="subtle" @click="restore(v)">Load into draft</UButton></div>
          <div v-if="seen === v.epoch" class="mt-3"><DiffView :before="past?.[i + 1]?.yaml || ''" :after="v.yaml" /></div>
        </li>
      </ol>
    </Panel>
    <RuleEditor v-model:open="editing" :rule="rule" />
  </div>
</template>
