<script setup lang="ts">
import type { Check, Rule } from '~/utils/types'
import type { Build } from '~/utils/cedar'

const open = defineModel<boolean>('open', { required: true })
const p = defineProps<{ rule?: Rule }>()
const { net } = useNet()
const { doc, edit } = useDraft()
const api = useApi()
const mode = ref('form'), text = ref(''), error = ref(''), busy = ref(false)
const blank = (): Build => ({ id: '', effect: 'permit', whoType: 'Group', who: '', actions: [], whereType: 'Resource', where: '', sso: false, approved: false, task: false, logins: [], command: '', path: '', namespaces: [], tools: [], from: '', to: '' })
const b = ref(blank())
watch(open, (v) => { if (v) { b.value = blank(); text.value = p.rule?.text || ''; mode.value = p.rule ? 'text' : 'form'; error.value = '' } })
const groups = computed(() => Object.keys(doc.value.groups || {}))
const agents = computed(() => [...new Set(net.value.nodes.filter(n => n.kind === 'agent').map(n => n.name))])
const tags = computed(() => [...new Set([...net.value.nodes.flatMap(n => n.tags), ...(doc.value.resources || []).flatMap(r => r.tags || [])])])
const users = computed(() => [...new Set(Object.values(doc.value.groups || {}).flat())])
const whoItems = computed(() => ({ Group: groups.value, User: users.value, Agent: agents.value, Tag: tags.value } as Record<string, string[]>)[b.value.whoType])
const whereItems = computed(() => ({ Resource: (doc.value.resources || []).map(r => r.name), Secret: (doc.value.secrets || []).map(s => s.name), Tag: tags.value, Route: (doc.value.routes || []).map(r => r.name), Host: net.value.nodes.filter(n => !n.dead).map(n => n.name) } as Record<string, string[]>)[b.value.whereType])
const target = computed(() => b.value.whereType === 'Resource' ? doc.value.resources?.find(r => r.name === b.value.where) : undefined)
const acts = computed(() => {
  if (target.value) return [...actionsOf(target.value), 'session:end']
  if (b.value.whereType === 'Secret' || b.value.whereType === 'anySecret') return ['reveal', 'rotate']
  if (b.value.whereType === 'Host' || b.value.whereType === 'Route') return ['connect']
  return ['ssh:shell', 'ssh:exec', 'ssh:sftp', ...new Set((doc.value.resources || []).flatMap(r => isDb(r.type) ? actionsOf(r) : [])), 'http:read', 'http:write', 'mcp:list', 'mcp:call', 'mcp:read', 'k8s:read', 'k8s:write', 'k8s:exec', 'k8s:connect', 'k8s:secrets', 'tcp:connect', 'session:end', 'connect']
})
watch(() => [b.value.whereType, b.value.where], () => { b.value.actions = b.value.actions.filter(a => acts.value.includes(a)) })
watch(() => b.value.whoType, (t) => { b.value.who = ''; if (t === 'Agent' || t === 'anyAgent') b.value.task = true })
const ids = computed(() => [...doc.value.cedar.matchAll(/@id\("([^"]+)"\)/g)].map(m => m[1]))
const ready = computed(() => mode.value === 'text' ? !!text.value.trim() : !!b.value.id && !!b.value.actions.length && (['all', 'anyAgent'].includes(b.value.whoType) || !!b.value.who) && (b.value.whereType.startsWith('any') || !!b.value.where))
const code = computed(() => mode.value === 'text' ? text.value : ready.value ? write(b.value) : '')
const db = computed(() => b.value.actions.some(a => a.startsWith('ssh')))
async function save() {
  error.value = ''
  if (mode.value === 'form' && ids.value.includes(b.value.id)) { error.value = 'There is already a rule with this name'; return }
  busy.value = true
  const d = JSON.parse(JSON.stringify(doc.value))
  d.cedar = splice(doc.value.cedar, p.rule, code.value)
  try {
    const c = await api.post<Check>('policy/check', { doc: d })
    if (c.error && !/^test \d/.test(c.error)) { error.value = c.error; return }
    edit((x) => { x.cedar = d.cedar })
    open.value = false
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
function toText() { if (mode.value === 'text' && !text.value && ready.value) text.value = write(b.value) }
</script>

<template>
  <USlideover v-model:open="open" :title="rule ? 'Edit rule ' + rule.id : 'New rule'" description="Everything that no rule permits is denied. A forbid wins over every permit." :ui="{ content: 'max-w-xl' }">
    <template #body>
      <form id="rule" class="space-y-5" @submit.prevent="save">
        <UTabs v-if="!rule" v-model="mode" size="sm" :content="false" :items="[{ label: 'Form', value: 'form' }, { label: 'Cedar text', value: 'text' }]" @update:model-value="v => { text = v === 'text' && code ? code : text; toText() }" />
        <template v-if="mode === 'form'">
          <div class="grid grid-cols-[1fr_9rem] gap-3"><UFormField label="Name of the rule" name="id" required><UInput v-model="b.id" pattern="[a-zA-Z0-9_\-]+" placeholder="dba-read" /></UFormField><UFormField label="Effect" name="ef"><USelect v-model="b.effect" :items="[{ label: 'Permit', value: 'permit' }, { label: 'Forbid', value: 'forbid' }]" /></UFormField></div>
          <div class="grid grid-cols-[11rem_1fr] gap-3"><UFormField label="Who" name="wt"><USelect v-model="b.whoType" :items="[{ label: 'Group', value: 'Group' }, { label: 'Person', value: 'User' }, { label: 'AI agent', value: 'Agent' }, { label: 'Any AI agent', value: 'anyAgent' }, { label: 'Machines with a tag', value: 'Tag' }, { label: 'Everyone', value: 'all' }]" /></UFormField><UFormField :label="({ Group: 'Group', User: 'Person', Agent: 'Agent', Tag: 'Tag' } as Record<string, string>)[b.whoType]" v-if="whoItems" name="who"><USelectMenu v-model="b.who" :items="whoItems" placeholder="Choose" /></UFormField></div>
          <div class="grid grid-cols-[11rem_1fr] gap-3"><UFormField label="Where" name="wh"><USelect v-model="b.whereType" :items="[{ label: 'Resource', value: 'Resource' }, { label: 'Any resource', value: 'anyResource' }, { label: 'Secret', value: 'Secret' }, { label: 'Any secret', value: 'anySecret' }, { label: 'Device', value: 'Host' }, { label: 'Routed network', value: 'Route' }, { label: 'Tag', value: 'Tag' }]" @update:model-value="b.where = ''" /></UFormField><UFormField :label="({ Resource: 'Resource', Secret: 'Secret', Host: 'Device', Route: 'Network', Tag: 'Tag' } as Record<string, string>)[b.whereType] + ' name'" v-if="whereItems" name="where"><USelectMenu v-model="b.where" :items="whereItems" placeholder="Choose" /></UFormField></div>
          <fieldset><legend class="text-sm font-medium mb-2">May do</legend><div class="flex flex-wrap gap-2"><label v-for="a in acts" :key="a" class="flex items-center gap-2 rounded-md ring px-3 h-9 text-sm cursor-pointer" :class="b.actions.includes(a) ? 'ring-primary bg-primary/10' : 'ring-default hover:bg-muted'"><input v-model="b.actions" type="checkbox" :value="a" class="accent-primary">{{ actionName(a) }}</label></div></fieldset>
          <fieldset class="rounded-lg ring ring-default p-4 space-y-3"><legend class="text-sm font-medium px-1">Only when</legend>
            <USwitch v-model="b.approved" label="Somebody approved it" /><USwitch v-model="b.sso" label="The person signed in with single sign-on" /><USwitch v-model="b.task" label="The agent has a running task" />
            <UFormField v-if="db" label="Login is" name="lg"><UInputTags v-model="b.logins" placeholder="Any" /></UFormField>
            <UFormField v-if="b.actions.includes('ssh:exec')" label="Command matches" name="cm" description="A star stands for anything. Pipes and other shell characters are refused then."><UInput v-model="b.command" class="mono" placeholder="systemctl status *" /></UFormField>
            <UFormField v-if="b.actions.some(a => a.startsWith('http'))" label="Path matches" name="pt"><UInput v-model="b.path" class="mono" placeholder="/api/tickets*" /></UFormField>
            <UFormField v-if="b.actions.some(a => a.startsWith('k8s'))" label="Namespace is" name="nm"><UInputTags v-model="b.namespaces" placeholder="Any" /></UFormField>
            <UFormField v-if="b.actions.includes('mcp:call')" label="Tool is" name="tl"><UInputTags v-model="b.tools" placeholder="Any" /></UFormField>
            <div class="grid grid-cols-2 gap-3"><UFormField label="From hour, UTC" name="fr"><UInput v-model="b.from" type="number" min="0" max="23" placeholder="Any" /></UFormField><UFormField label="Until hour, UTC" name="to"><UInput v-model="b.to" type="number" min="1" max="24" placeholder="Any" /></UFormField></div>
          </fieldset>
          <CopyBox v-if="code" label="The rule as text" :text="code" wrap />
        </template>
        <div v-else class="rounded-lg ring ring-default h-72"><CodeEditor v-model="text" label="Cedar rule" plain /></div>
        <p v-if="error" role="alert" class="text-sm text-error whitespace-pre-wrap">{{ error }}</p>
      </form>
    </template>
    <template #footer><UButton color="neutral" variant="ghost" @click="open = false">Cancel</UButton><UButton type="submit" form="rule" :disabled="!ready" :loading="busy">{{ rule ? 'Change in draft' : 'Add to draft' }}</UButton></template>
  </USlideover>
</template>
