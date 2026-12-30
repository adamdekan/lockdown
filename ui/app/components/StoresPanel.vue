<script setup lang="ts">
import type { Store } from '~/utils/types'

const { net } = useNet()
const { doc, edit } = useDraft()
const api = useApi()
const toast = useToast()
const rows = computed(() => (doc.value.stores || []).map(s => ({ s, live: !!net.value.policy?.stores?.some(x => x.name === s.name), used: (doc.value.secrets || []).filter(x => x.from?.store === s.name).map(x => x.name) })))
const open = ref(false), f = reactive({ name: '', address: '', gateway: '', ca: '', namespace: '', type: 'vault', auth: 'certificate', tenant: '', client: '', authority: '' }), old = ref('')
const gateways = computed(() => [...new Set([...Object.keys(net.value.services), ...(doc.value.secrets || []).map(s => s.gateway), f.gateway])].filter(Boolean))
const cloud = computed(() => /\.vault\.(azure\.net|usgovcloudapi\.net|azure\.cn)\/*$/.test(f.address.trim()))
const id = '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}'
function start(s?: Store) {
  old.value = s?.name || ''
  Object.assign(f, { name: s?.name || '', address: s?.address || '', gateway: s?.gateway || doc.value.secrets?.[0]?.gateway || '', ca: s?.tls?.ca || '', namespace: s?.namespace || '', type: s?.type || 'vault', auth: s?.type === 'azure' ? s.auth : 'certificate', tenant: s?.tenant || '', client: s?.client || '', authority: s?.authority || '' })
  open.value = true
}
function save() {
  edit((d) => {
    const was = d.stores?.find(x => x.name === old.value)
    const same = was?.type === f.type ? was : undefined, az = f.type === 'azure', cert = az && f.auth === 'certificate'
    const s: Store = { ...(az ? { role: '' } : { auth: 'lockdown', role: 'lockdown' }), ...same, ...(az ? { auth: f.auth } : {}), name: f.name.trim(), type: f.type, address: f.address.trim().replace(/\/+$/, ''), gateway: f.gateway, tls: { ...was?.tls, ca: f.ca.trim() ? f.ca.trim() + '\n' : undefined }, namespace: !az && f.namespace.trim() || undefined, client: az ? f.client.trim().toLowerCase() : undefined, tenant: cert ? f.tenant.trim().toLowerCase() : undefined, authority: cert && !cloud.value && f.authority.trim() || undefined } as Store
    if (!s.tls!.ca && !s.tls!.server_name) delete s.tls
    if (was) Object.assign(was, s, { tls: s.tls }); else (d.stores ||= []).push(s)
  })
  open.value = false
}
const remove = (n: string) => edit((d) => { d.stores = d.stores!.filter(s => s.name !== n); if (!d.stores.length) delete d.stores })
const setup = ref<{ name: string, text: string }>()
async function show(n: string) {
  try { setup.value = { name: n, text: (await api.get<{ text: string }>('store-setup?name=' + encodeURIComponent(n))).text } } catch (e) { toast.add({ title: 'No commands', description: (e as Error).message, color: 'error' }) }
}
</script>

<template>
  <Panel title="Secrets managers" text="Credentials can stay in your OpenBao, HashiCorp Vault or Azure Key Vault. A gateway reads one when it needs it and keeps it in memory for five minutes at most." flush>
    <template #actions><UButton size="sm" variant="subtle" icon="i-lucide-plus" @click="start()">Add manager</UButton></template>
    <ul v-if="rows.length" class="border-t border-default divide-y divide-default">
      <li v-for="{ s, live, used } in rows" :key="s.name" class="px-4 lg:px-5 py-3 flex flex-wrap items-center gap-x-3 gap-y-2">
        <div class="flex-1 min-w-48"><p class="font-medium">{{ s.name }}</p><p class="text-xs text-muted break-all">{{ s.address }}, {{ used.length ? 'holds ' + used.join(', ') : 'not used yet' }}</p></div>
        <UBadge v-if="!live" color="info" variant="subtle">Draft</UBadge>
        <UButton v-else size="sm" color="neutral" variant="subtle" icon="i-lucide-terminal" :aria-label="'Setup commands for ' + s.name" @click="show(s.name)">Setup commands</UButton>
        <UButton size="sm" color="neutral" variant="ghost" icon="i-lucide-pencil" :aria-label="'Edit ' + s.name" @click="start(s)" />
        <UButton v-if="!used.length" size="sm" color="neutral" variant="ghost" icon="i-lucide-trash-2" :aria-label="'Remove ' + s.name" @click="remove(s.name)" />
      </li>
    </ul>
    <UModal v-model:open="open" :title="old ? 'Edit ' + old : 'Add a secrets manager'" description="Gateways sign in with their own keys. No password for the manager is stored.">
      <template #body><form id="store" class="space-y-4" autocomplete="off" @submit.prevent="save">
        <UFormField label="Name" name="n" required><UInput v-model="f.name" required pattern="[a-z0-9][a-z0-9\-]*" :disabled="!!old" placeholder="bao" /></UFormField>
        <UFormField label="Kind" name="t"><USelect v-model="f.type" :disabled="!!old" :items="[{ label: 'OpenBao or HashiCorp Vault', value: 'vault' }, { label: 'Azure Key Vault', value: 'azure' }]" /></UFormField>
        <UFormField label="Address" name="a" required description="As the gateways reach it, not through this network"><UInput v-model="f.address" required pattern="https://[^\/]+\/*" :placeholder="f.type === 'azure' ? 'https://NAME.vault.azure.net' : 'https://bao.example.internal:8200'" /></UFormField>
        <template v-if="f.type === 'azure'">
          <UFormField label="Gateways sign in with" name="au"><USelect v-model="f.auth" :items="[{ label: 'A certificate of their own', value: 'certificate' }, { label: 'The managed identity of their machine in Azure', value: 'managed' }]" /></UFormField>
          <UFormField :label="f.auth === 'managed' ? 'Client ID of the managed identity' : 'Application (client) ID'" name="cl" required :description="f.auth === 'managed' ? undefined : 'An app registration that nothing else uses'"><UInput v-model="f.client" required :pattern="id" class="mono" /></UFormField>
          <UFormField v-if="f.auth === 'certificate'" label="Directory (tenant) ID" name="te" required><UInput v-model="f.tenant" required :pattern="id" class="mono" /></UFormField>
          <UFormField v-if="f.auth === 'certificate' && f.address && !cloud" label="Sign-in address" name="lo" required description="This isn't an address of Microsoft's clouds, so say where to sign in"><UInput v-model="f.authority" required pattern="https://[^\/]+" /></UFormField>
        </template>
        <UFormField label="Read by" name="g" required description="Tag of the gateways"><USelect v-model="f.gateway" :items="gateways" /></UFormField>
        <UFormField label="Certificate authority" name="c" description="PEM. Leave it empty for a public certificate"><UTextarea v-model="f.ca" :rows="4" class="mono" /></UFormField>
        <UFormField v-if="f.type === 'vault'" label="Namespace" name="ns" description="Only if your manager uses them"><UInput v-model="f.namespace" /></UFormField>
      </form></template>
      <template #footer><UButton color="neutral" variant="ghost" @click="open = false">Cancel</UButton><UButton type="submit" form="store">Add to draft</UButton></template>
    </UModal>
    <UModal :open="!!setup" :title="'Setup commands for ' + setup?.name" description="An admin of the manager runs them. They hold public keys or certificates only, no secret." :ui="{ content: 'max-w-3xl' }" @update:open="v => { if (!v) setup = undefined }">
      <template #body><CopyBox v-if="setup" :text="setup.text" wrap /></template>
    </UModal>
  </Panel>
</template>
