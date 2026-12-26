<script setup lang="ts">
const open = defineModel<boolean>('open', { required: true })
const p = withDefaults(defineProps<{ kind?: string, user?: string }>(), { kind: 'human', user: '' })
const { net } = useNet()
const api = useApi()
const blank = () => ({ kind: p.kind, user: p.user, name: '', tags: [] as string[], uses: 1, hours: 24, days: 0 })
const f = ref(blank()), error = ref(''), busy = ref(false), made = ref<{ token: string, id: string, need: number }>(), os = ref('linux')
watch(open, (v) => { if (v) { f.value = blank(); error.value = ''; made.value = undefined } })
const known = computed(() => [...new Set([...(net.value.policy?.resources || []).map(r => r.gateway), ...(net.value.policy?.routes || []).map(r => r.via), ...net.value.nodes.flatMap(n => n.tags), ...[...(net.value.policy?.cedar || '').matchAll(/Tag::"(tag:[a-z0-9-]+)"/g)].map(m => m[1]!)])].sort())
const people = computed(() => [...new Set([...Object.values(net.value.policy?.groups || {}).flat(), ...net.value.nodes.map(n => n.user || '')])].filter(Boolean).sort())
const kinds = [{ label: 'Person', value: 'human', icon: 'i-lucide-laptop' }, { label: 'AI agent', value: 'agent', icon: 'i-lucide-bot' }, { label: 'Service', value: 'service', icon: 'i-lucide-server' }, { label: 'Gateway', value: 'gateway', icon: 'i-lucide-shield' }, { label: 'Relay', value: 'relay', icon: 'i-lucide-radio-tower' }]
async function go() {
  busy.value = true
  error.value = ''
  try { made.value = await api.post('admin/invite', { ...f.value }) } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
const cmd = computed(() => {
  const t = made.value?.token || ''
  const run = f.value.kind === 'relay' ? 'relay' : 'up'
  return ({
    linux: `umask 077 && printf %s '${t}' > join.token\nsudo lockdown ${run} --token-file join.token`,
    docker: `docker run -d --name lockdown --cap-add NET_ADMIN --device /dev/net/tun \\\n  -v lockdown:/data lockdown ${run} --dir /data --token ${t}`,
    windows: `.\\lockdown.exe ${run} --token ${t}`
  } as Record<string, string>)[os.value]!
})
</script>

<template>
  <UModal v-model:open="open" :title="made ? 'Invitation ready' : 'Add to the network'" :description="made ? 'The token is shown only now. Send it over a channel you trust.' : 'Creates a one-time token. The device makes its own keys, they never leave it.'" :ui="{ content: 'max-w-xl' }">
    <template #body>
      <form v-if="!made" id="invite" class="space-y-4" @submit.prevent="go">
        <div class="grid grid-cols-3 sm:grid-cols-5 gap-2" role="radiogroup" aria-label="Kind">
          <button v-for="k in kinds" :key="k.value" type="button" role="radio" :aria-checked="f.kind === k.value" class="rounded-lg ring py-3 grid justify-items-center gap-1 text-xs font-medium cursor-pointer" :class="f.kind === k.value ? 'ring-primary bg-primary/10 text-primary' : 'ring-default hover:bg-muted'" @click="f.kind = k.value"><UIcon :name="k.icon" class="size-5" />{{ k.label }}</button>
        </div>
        <UFormField v-if="f.kind === 'human' || f.kind === 'agent'" :label="f.kind === 'agent' ? 'Person who answers for it' : 'Work email address'" name="user" required><UInput v-model="f.user" type="email" required list="people" autocomplete="off" /><datalist id="people"><option v-for="u in people" :key="u" :value="u" /></datalist></UFormField>
        <UFormField :label="f.kind === 'human' ? 'Device name' : 'Name'" name="name" :required="f.kind !== 'human'" :description="f.kind === 'human' ? 'Leave empty to use the name of the computer' : 'Lower case letters, digits and dashes. A star at the end allows several.'"><UInput v-model="f.name" :required="f.kind !== 'human'" pattern="[a-z0-9*\-]+" autocomplete="off" /></UFormField>
        <UFormField label="Tags" name="tags" description="Rules, gateways and routes refer to tags"><USelectMenu v-model="f.tags" multiple create-item :items="known" placeholder="None" @create="(t: string) => { f.tags.push(t.startsWith('tag:') ? t : 'tag:' + t) }" /></UFormField>
        <div class="grid grid-cols-2 gap-3">
          <UFormField label="Token works for" name="hours"><USelect v-model="f.hours" :items="[{ label: '1 hour', value: 1 }, { label: '24 hours', value: 24 }, { label: '7 days', value: 168 }]" /></UFormField>
          <UFormField label="How many can join" name="uses"><UInput v-model.number="f.uses" type="number" min="1" max="1000" /></UFormField>
          <UFormField label="Identity valid for" name="days"><USelect v-model="f.days" :items="[{ label: f.kind === 'agent' ? 'Default, 7 days' : 'Default, 180 days', value: 0 }, { label: '1 day', value: 1 }, { label: '30 days', value: 30 }, { label: '365 days', value: 365 }]" /></UFormField>
        </div>
        <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
      </form>
      <div v-else class="space-y-4">
        <UAlert v-if="made.need" color="warning" variant="subtle" icon="i-lucide-pen-line" :title="`${plural(made.need, 'more admin')} must sign first`" description="They find it under Approvals. Until then the token does not work." />
        <UTabs v-model="os" size="sm" :content="false" :items="[{ label: 'Linux, macOS', value: 'linux' }, { label: 'Docker', value: 'docker' }, { label: 'Windows', value: 'windows' }]" />
        <CopyBox :text="cmd" />
        <CopyBox label="Only the token" :text="made.token" wrap />
      </div>
    </template>
    <template #footer>
      <template v-if="!made"><UButton color="neutral" variant="ghost" @click="open = false">Cancel</UButton><UButton type="submit" form="invite" :loading="busy">Create invitation</UButton></template>
      <UButton v-else @click="open = false">Done</UButton>
    </template>
  </UModal>
</template>
