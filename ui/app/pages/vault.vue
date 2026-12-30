<script setup lang="ts">
import type { SecretDecl, SecretInfo } from '~/utils/types'

const { net, now } = useNet()
const { doc, edit } = useDraft()
const api = useApi()
const unlock = useUnlock()
const toast = useToast()
const kinds: Record<string, string> = { postgres: 'PostgreSQL account', mysql: 'MySQL account', 'ssh-ca': 'SSH certificate authority', 'ssh-key': 'SSH key', password: 'Password', token: 'API token' }
const rows = computed(() => (doc.value.secrets || []).map(d => ({ d, i: net.value.secrets.find(s => s.name === d.name), used: (doc.value.resources || []).filter(r => r.secret === d.name).map(r => r.name) })))
const can = (d: SecretDecl) => rotates(d.kind) && !d.from
// Where a credential stays in another manager. The names of its fields differ from company to company.
const place = ref<SecretDecl>(), w = reactive({ store: '', mount: '', path: '', kv: '2', user: '', names: {} as Record<string, string> })
const fieldsOf = (k: string) => k === 'token' ? ['token'] : k.startsWith('ssh') ? ['private_key'] : ['username', 'password']
const storesFor = (d: SecretDecl) => (doc.value.stores || []).filter(s => s.gateway === d.gateway).map(s => s.name)
const azure = computed(() => doc.value.stores?.find(s => s.name === w.store)?.type === 'azure')
function move(d: SecretDecl) {
  const x = d.from
  Object.assign(w, { store: x?.store || storesFor(d)[0] || '', mount: x?.mount || 'secret', path: x?.path || '', kv: String(x?.kv || 2), user: x?.user || '', names: Object.fromEntries(fieldsOf(d.kind).map(k => [k, x?.names?.[k] || (doc.value.stores?.find(s => s.name === (x?.store || storesFor(d)[0]))?.type === 'azure' ? '' : k)])) })
  place.value = d
}
function keep() {
  const n = place.value!.name
  edit((d) => {
    const s = d.secrets!.find(x => x.name === n)!
    const names = Object.fromEntries(Object.entries(w.names).filter(([k, v]) => v.trim() && (azure.value || v !== k) && !(k === 'username' && w.user)))
    s.from = { store: w.store, mount: azure.value ? '' : w.mount.trim(), path: w.path.trim().replace(/^\/+|\/+$/g, ''), kv: azure.value ? 0 : Number(w.kv), ...(w.user ? { user: w.user } : {}), ...(Object.keys(names).length ? { names } : {}) }
    delete s.rotate_every
  })
  place.value = undefined
}
const here = (n: string) => edit((d) => { delete d.secrets!.find(x => x.name === n)!.from })
const store = ref<SecretDecl>(), f = reactive({ username: '', value: '' }), error = ref(''), busy = ref('')
const shown = ref<{ name: string, fields: Record<string, string>, until: number }>(), bare = ref(false)
watch(now, (t) => { if (shown.value && t > shown.value.until) shown.value = undefined })
async function put() {
  busy.value = 'put'
  error.value = ''
  const d = store.value!
  const fields: Record<string, string> = d.kind === 'token' ? { token: f.value.trim() } : d.kind.startsWith('ssh') ? { private_key: f.value.trimEnd() + '\n' } : { password: f.value, ...(f.username ? { username: f.username } : {}) }
  try {
    const r = await api.post<{ version: number, gateways: number }>('admin/secret', { name: d.name, fields })
    toast.add({ title: `${d.name} stored, version ${r.version}`, description: `${plural(r.gateways, 'gateway')} can open it.`, color: 'success', icon: 'i-lucide-check' })
    store.value = undefined
  } catch (e) { error.value = (e as Error).message } finally { busy.value = ''; f.value = '' }
}
async function reveal(s: SecretInfo) {
  busy.value = s.name
  try { shown.value = { name: s.name, fields: await api.post('secret/reveal', { name: s.name }), until: now.value + 30000 }; bare.value = false } catch (e) { toast.add({ title: 'Not shown', description: (e as Error).message, color: 'error' }) } finally { busy.value = '' }
}
async function rotate(s: SecretInfo) {
  busy.value = s.name
  try { await api.post('secret/rotate', { name: s.name }); toast.add({ title: s.name + ' was rotated', description: 'The old value no longer works on the target.', color: 'success', icon: 'i-lucide-refresh-cw' }) } catch (e) { toast.add({ title: 'Not rotated', description: (e as Error).message, color: 'error' }) } finally { busy.value = '' }
}
const every = (d: SecretDecl) => (d.rotate_every || '').replace(/(\D)0[ms]/g, '$1').replace(/(\D)0[ms]/g, '$1') || 'off'
const steps = ['off', '1h', '24h', '168h', '720h'], names: Record<string, string> = { off: 'Off', '1h': 'Every hour', '24h': 'Every day', '168h': 'Every week', '720h': 'Every 30 days' }
const setEvery = (n: string, v: string) => edit((d) => { const s = d.secrets!.find(x => x.name === n)!; if (v === 'off') delete s.rotate_every; else s.rotate_every = v })
</script>

<template>
  <div>
    <PageHead title="Vault" text="Credentials are encrypted for the gateways that use them. No server and no agent can read them.">
      <UButton v-if="net.admin.present && !net.admin.until" color="neutral" variant="subtle" icon="i-lucide-lock-open" @click="unlock.ask('admin')">Unlock to see versions</UButton>
    </PageHead>
    <div class="grid md:grid-cols-2 gap-4">
      <article v-for="{ d, i, used } in rows" :key="d.name" class="rounded-lg bg-default ring ring-default p-4 lg:p-5" :aria-label="d.name">
        <div class="flex items-start gap-3"><span class="size-9 rounded-lg bg-elevated grid place-items-center shrink-0"><UIcon :name="d.kind.startsWith('ssh') ? 'i-lucide-key-round' : isDb(d.kind) ? 'i-lucide-database' : 'i-lucide-lock-keyhole'" class="size-5" /></span>
          <div class="flex-1 min-w-0"><h2 class="font-semibold truncate">{{ d.name }}</h2><p class="text-xs text-muted">{{ kinds[d.kind] }}, used by {{ used.join(', ') || 'nothing yet' }}</p></div>
          <UBadge v-if="!i" variant="subtle">Draft</UBadge>
          <UBadge v-else-if="d.from" color="info" variant="subtle">In {{ d.from.store }}</UBadge>
          <UBadge v-else-if="i.cut_off" color="warning" variant="subtle">Rotation cut off</UBadge>
          <UBadge v-else-if="net.admin.until" :color="i.versions.length ? 'success' : 'error'" variant="subtle">{{ i.versions.length ? 'Version ' + i.versions[0]!.version : 'No value' }}</UBadge>
        </div>
        <dl class="text-sm mt-4 space-y-2">
          <div class="flex justify-between gap-3"><dt class="text-muted">Gateways that can open it</dt><dd>{{ (net.services[d.gateway] || []).join(', ') || 'none' }}</dd></div>
          <div v-if="d.from" class="flex justify-between gap-3"><dt class="text-muted">Place in {{ d.from.store }}</dt><dd class="mono text-xs break-all text-right">{{ d.from.mount ? d.from.mount + '/' : '' }}{{ d.from.path }}</dd></div>
          <div v-else-if="i?.versions.length" class="flex justify-between gap-3"><dt class="text-muted">Last change</dt><dd>{{ ago(i.versions[0]!.created, now) }} by {{ i.versions[0]!.by }}</dd></div>
          <div v-if="can(d)" class="flex justify-between gap-3 items-center"><dt class="text-muted">Automatic rotation</dt><dd><USelect size="sm" class="w-36" :model-value="every(d)" :items="[...new Set([...steps, every(d)])].map(v => ({ label: names[v] || 'Every ' + v, value: v }))" :aria-label="'Rotation of ' + d.name" @update:model-value="v => setEvery(d.name, String(v))" /></dd></div>
        </dl>
        <div v-if="i" class="flex flex-wrap gap-2 mt-4">
          <UButton v-if="net.admin.present && !d.from" size="sm" variant="subtle" icon="i-lucide-upload" @click="store = d; f.username = ''; f.value = ''; error = ''">Store value</UButton>
          <UButton v-if="can(d) && i.rotate !== 'deny'" size="sm" color="neutral" variant="subtle" icon="i-lucide-refresh-cw" :loading="busy === d.name" @click="rotate(i)">Rotate now</UButton>
          <UButton v-if="i.reveal !== 'deny'" size="sm" color="neutral" variant="ghost" icon="i-lucide-eye" :disabled="!!busy" @click="reveal(i)">Reveal</UButton>
          <UButton v-if="net.admin.present && storesFor(d).length" size="sm" color="neutral" variant="ghost" icon="i-lucide-map-pin" :aria-label="(d.from ? 'Change place: ' : 'Take from a manager: ') + d.name" @click="move(d)">{{ d.from ? 'Change place' : 'Take from a manager' }}</UButton>
          <UButton v-if="net.admin.present && d.from" size="sm" color="neutral" variant="ghost" :aria-label="'Keep it here instead: ' + d.name" @click="here(d.name)">Keep it here instead</UButton>
        </div>
      </article>
    </div>
    <Panel v-if="!rows.length"><Nothing icon="i-lucide-vault" title="No credentials yet" text="Add a resource first. Its credential appears here, ready to take a value." /></Panel>

    <StoresPanel v-if="net.admin.present || doc.stores?.length" class="mt-4" />
    <UModal :open="!!place" :title="'Take ' + place?.name + ' from a manager'" description="The value stays there. Lockdown keeps only the place." @update:open="v => { if (!v) place = undefined }">
      <template #body><form v-if="place" id="place" class="space-y-4" autocomplete="off" @submit.prevent="keep">
        <UFormField label="Manager" name="st" required><USelect v-model="w.store" :items="storesFor(place)" /></UFormField>
        <div v-if="!azure" class="grid sm:grid-cols-2 gap-4"><UFormField label="Mount" name="mo" required><UInput v-model="w.mount" required /></UFormField><UFormField label="Engine" name="kv"><USelect v-model="w.kv" :items="[{ label: 'Key/value, version 2', value: '2' }, { label: 'Key/value, version 1', value: '1' }]" /></UFormField></div>
        <UFormField :label="azure ? 'Name of the secret' : 'Path'" name="pa" required :description="azure ? undefined : `As in: bao kv get -mount=${w.mount || 'secret'} PATH`"><UInput v-model="w.path" required :placeholder="azure ? 'tickets' : 'apps/tickets'" /></UFormField>
        <UFormField v-for="k in Object.keys(w.names)" :key="k" :label="'Name of the ' + k.replace('_', ' ') + ' there'" :name="k" :description="azure ? 'Only if the secret is a JSON object with several values' : undefined"><UInput v-model="w.names[k]" :disabled="k === 'username' && !!w.user" /></UFormField>
        <UFormField v-if="'username' in w.names" label="User name" name="us" description="Only if the manager doesn't hold it"><UInput v-model="w.user" /></UFormField>
      </form></template>
      <template #footer><UButton color="neutral" variant="ghost" @click="place = undefined">Cancel</UButton><UButton type="submit" form="place">Add to draft</UButton></template>
    </UModal>
    <UModal :open="!!store" :title="'Store a value for ' + store?.name" description="It is encrypted on this device before it leaves it." @update:open="v => { if (!v) store = undefined }">
      <template #body><form v-if="store" id="put" class="space-y-4" autocomplete="off" @submit.prevent="put">
        <UFormField v-if="(isDb(store.kind) || store.kind === 'password')" label="User name" name="un" :required="isDb(store.kind)"><UInput v-model="f.username" :required="isDb(store.kind)" autocomplete="off" /></UFormField>
        <UFormField v-if="store.kind.startsWith('ssh')" label="Private key" name="val" required description="OpenSSH or PEM format"><UTextarea v-model="f.value" required :rows="6" class="mono" autocomplete="off" /></UFormField>
        <UFormField v-else :label="store.kind === 'token' ? 'Token' : 'Password'" name="val" required><UInput v-model="f.value" type="password" required autocomplete="new-password" /></UFormField>
        <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
      </form></template>
      <template #footer><UButton color="neutral" variant="ghost" @click="store = undefined">Cancel</UButton><UButton type="submit" form="put" :loading="busy === 'put'">Encrypt and store</UButton></template>
    </UModal>
    <UModal :open="!!shown" :title="shown?.name" description="This view is in the audit log. It closes by itself after 30 seconds." @update:open="v => { if (!v) shown = undefined }">
      <template #body><div v-if="shown" class="space-y-3"><UAlert v-if="shown.fields.warning" color="warning" variant="subtle" icon="i-lucide-triangle-alert" title="Not sure which value works" :description="shown.fields.warning" /><CopyBox v-for="[k, v] in Object.entries(shown.fields).filter(([k]) => k !== 'warning').sort()" :key="k" :label="k.replaceAll('_', ' ')" :text="bare || k === 'username' ? v : '•'.repeat(16)" wrap /><USwitch v-model="bare" label="Show in clear" /><p class="text-sm text-muted num">Closes in {{ Math.max(0, Math.ceil((shown.until - now) / 1000)) }} s. Consider rotating it afterwards.</p></div></template>
    </UModal>
  </div>
</template>
