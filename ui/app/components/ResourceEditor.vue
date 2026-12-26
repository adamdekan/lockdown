<script setup lang="ts">
import type { Resource } from '~/utils/types'

const open = defineModel<boolean>('open', { required: true })
const p = defineProps<{ resource?: Resource }>()
const { net } = useNet()
const { doc, edit } = useDraft()
const blank = (): Resource => ({ name: '', type: 'ssh', gateway: Object.keys(net.value.services)[0] || 'tag:gw', upstream: '', logins: [], profiles: {}, tls: { mode: 'verify' }, approval: { by: [], count: 1, max_window: '1h' }, limits: {} })
const f = ref<Resource>(blank()), key = ref(''), newSecret = ref(''), error = ref('')
const profiles = ref<{ name: string, grants: string }[]>([])
const auth = ref<'none' | 'bearer' | 'basic' | 'header'>('bearer')
const firstProfile = (t: string) => ({ name: 'read', grants: t === 'mysql' ? 'GRANT SELECT ON shop.* TO {{role}}' : 'GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{role}}' })
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x))
watch(open, (v) => {
  if (!v) return
  f.value = Object.assign(blank(), p.resource ? clone(p.resource) : {})
  f.value.approval.by ||= []
  f.value.logins ||= []
  profiles.value = Object.entries(f.value.profiles || {}).map(([name, x]) => ({ name, grants: x.grants.join('\n') }))
  if (!profiles.value.length) profiles.value = [firstProfile(f.value.type)]
  auth.value = !f.value.secret && p.resource ? 'none' : f.value.inject?.format === '{{basic}}' || f.value.inject?.format === 'Basic {{basic}}' ? 'basic' : f.value.inject && f.value.inject.header !== 'Authorization' ? 'header' : 'bearer'
  key.value = f.value.secret || ''
  newSecret.value = ''
  error.value = ''
})
const kinds = { ssh: ['ssh-ca', 'ssh-key'], postgres: ['postgres'], mysql: ['mysql'], rdp: ['password'], vnc: ['password'], kubernetes: ['token'], http: ['token', 'password'], mcp: ['token', 'password'], tcp: [] } as Record<string, string[]>
const secrets = computed(() => [...(doc.value.secrets || []).filter(s => kinds[f.value.type]!.includes(s.kind) && s.gateway === f.value.gateway).map(s => ({ label: s.name, value: s.name })), { label: 'New credential…', value: '+' }])
const needs = computed(() => ['ssh', 'kubernetes', 'rdp', 'vnc'].includes(f.value.type) || isDb(f.value.type) || (['http', 'mcp'].includes(f.value.type) && auth.value !== 'none'))
const people = computed(() => [...Object.keys(doc.value.groups || {}).map(g => 'group:' + g), ...new Set(Object.values(doc.value.groups || {}).flat())])
const web = computed(() => ['http', 'mcp'].includes(f.value.type))
const secretKind = ref('')
watch(() => f.value.type, (t) => { secretKind.value = kinds[t]![0] || ''; if (!p.resource) { key.value = ''; profiles.value = [firstProfile(t)] } }, { immediate: true })
const hint = computed(() => ({ ssh: '10.0.0.5:22', postgres: '10.0.0.6:5432', mysql: '10.0.0.6:3306', rdp: '10.0.0.7:3389', vnc: '10.0.0.7:5900', kubernetes: 'https://10.0.0.8:6443', http: 'https://api.example.internal', mcp: 'https://tools.example.internal/mcp', tcp: '10.0.0.9:9000' }[f.value.type]))
function save() {
  error.value = ''
  const r = clone(f.value)
  if (!p.resource && doc.value.resources?.some(x => x.name === r.name)) { error.value = 'There is already a resource with this name'; return }
  if (!isDb(r.type)) { delete r.profiles; delete r.database } else r.profiles = Object.fromEntries(profiles.value.filter(x => x.name).map(x => [x.name, { grants: x.grants.split('\n').map(g => g.trim()).filter(Boolean) }]))
  if (r.type !== 'ssh') delete r.logins
  if (r.type !== 'ssh' && !isDesk(r.type)) delete r.host_key
  if (isDesk(r.type)) { r.host_key = 'sha256:' + (r.host_key || '').replace(/^sha256:/i, '').replace(/[^0-9a-f]/gi, '').toLowerCase(); r.tls = { mode: 'verify' } }
  if (r.type === 'ssh' || r.type === 'tcp') r.tls = {}
  if (r.type === 'kubernetes') r.tls.mode = 'verify'
  if (web.value && r.upstream.startsWith('http://')) r.tls.mode = 'off'
  delete r.secret
  let made = ''
  if (needs.value) {
    if (!key.value) { error.value = 'Choose the credential the gateway uses'; return }
    r.secret = key.value === '+' ? newSecret.value : key.value
    if (key.value === '+') made = newSecret.value
  }
  if (web.value && needs.value) r.inject = auth.value === 'basic' ? { header: 'Authorization', format: 'Basic {{basic}}' } : auth.value === 'header' ? { header: r.inject?.header || 'X-Api-Key', format: '{{secret}}' } : { header: 'Authorization', format: 'Bearer {{secret}}' }
  else delete r.inject
  if (!r.approval.by?.length) delete r.approval.by
  for (const k of ['rows', 'per_minute'] as const) if (!r.limits[k]) delete r.limits[k]
  edit((d) => {
    d.resources ||= []
    const i = d.resources.findIndex(x => x.name === (p.resource?.name || r.name))
    if (i < 0) d.resources.push(r); else d.resources[i] = r
    if (made) (d.secrets ||= []).push({ name: made, kind: secretKind.value, gateway: r.gateway, ...(rotates(secretKind.value) ? { resource: r.name } : {}) })
  })
  open.value = false
  if (!p.resource) navigateTo('/resources/' + r.name)
}
</script>

<template>
  <USlideover v-model:open="open" :title="resource ? 'Edit ' + resource.name : 'Add resource'" description="Goes into your draft. An admin reviews and signs it." :ui="{ content: 'max-w-xl' }">
    <template #body>
      <form id="res" class="space-y-5" @submit.prevent="save">
        <div v-if="!resource" class="grid grid-cols-3 sm:grid-cols-4 gap-2" role="radiogroup" aria-label="Type"><button v-for="t in (['ssh', 'postgres', 'mysql', 'rdp', 'vnc', 'kubernetes', 'http', 'mcp', 'tcp'] as const)" :key="t" type="button" role="radio" :aria-checked="f.type === t" class="rounded-lg ring py-3 grid justify-items-center gap-1 text-xs font-medium cursor-pointer" :class="f.type === t ? 'ring-primary bg-primary/10 text-primary' : 'ring-default hover:bg-muted'" @click="f.type = t"><UIcon :name="kindIcon[t]!" class="size-5" />{{ isDesk(t) ? t.toUpperCase() : kindName[t]!.split(' ')[0] }}</button></div>
        <div class="grid sm:grid-cols-2 gap-4">
          <UFormField label="Name" name="name" required description="People and agents use this name"><UInput v-model="f.name" required :disabled="!!resource" pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" placeholder="orders-db" /></UFormField>
          <UFormField label="Reached through" name="gateway" required description="Tag of the gateways"><UInputMenu v-model="f.gateway" create-item :items="[...new Set([...Object.keys(net.services), f.gateway])]" @create="(t: string) => { f.gateway = t }" /></UFormField>
        </div>
        <UFormField :label="f.type === 'kubernetes' ? 'Address of the API server' : web ? 'Address of the service' : 'Host and port'" name="upstream" required description="As the gateway reaches it"><UInput v-model="f.upstream" required :placeholder="hint" class="mono" /></UFormField>
        <UFormField v-if="f.type === 'tcp'" label="Port inside the network" name="port" required><UInput v-model.number="f.port" type="number" min="1" max="65535" required /></UFormField>
        <template v-if="f.type === 'ssh'">
          <UFormField label="Logins on the server" name="logins" required><UInputTags v-model="f.logins" placeholder="deploy, then Enter" /></UFormField>
          <UFormField label="Host key of the server" name="hk" required description="From /etc/ssh/ssh_host_ed25519_key.pub. The gateway refuses any other server."><UTextarea v-model="f.host_key" required :rows="2" class="mono" placeholder="ssh-ed25519 AAAA…" /></UFormField>
        </template>
        <UFormField v-if="isDesk(f.type)" label="Fingerprint of the server's certificate" name="pin" required :description="f.type === 'rdp' ? 'SHA-256. On the Windows computer: (Get-ChildItem \'Cert:/LocalMachine/Remote Desktop\').GetCertHashString(\'SHA256\')' : 'SHA-256. The VNC server must offer encryption with a certificate (X509Vnc or X509Plain).'"><UTextarea v-model="f.host_key" required :rows="2" class="mono" placeholder="9F86D081884C7D65…" /></UFormField>
        <template v-if="isDb(f.type)">
          <UFormField label="Database" name="db" required><UInput v-model="f.database" required /></UFormField>
          <div><p class="text-sm font-medium">Profiles</p><p class="text-xs text-muted mb-2">Every session gets its own account with exactly these rights, removed at the end.</p>
            <div v-for="(x, i) in profiles" :key="i" class="flex gap-2 mb-2"><UInput v-model="x.name" class="w-28" placeholder="read" :aria-label="'Name of profile ' + (i + 1)" /><UTextarea v-model="x.grants" :rows="1" autoresize class="flex-1 mono" :aria-label="'Rights of profile ' + (i + 1)" /><UButton icon="i-lucide-x" color="neutral" variant="ghost" aria-label="Remove profile" @click="profiles.splice(i, 1)" /></div>
            <UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-plus" @click="profiles.push({ name: '', grants: '' })">Add profile</UButton>
          </div>
        </template>
        <template v-if="f.type === 'kubernetes'">
          <UFormField label="Certificate authority of the cluster" name="ca" required description="The certificate-authority-data of the kubeconfig, decoded"><UTextarea v-model="f.tls.ca" required :rows="4" class="mono" placeholder="-----BEGIN CERTIFICATE-----" /></UFormField>
          <CopyBox label="Prepare the cluster once with your own admin access, then store the token it creates" text="lockdown admin kube-setup | kubectl apply -f -
kubectl -n lockdown get secret gateway -o jsonpath='{.data.token}' | base64 -d" wrap />
        </template>
        <UFormField v-if="web" label="How the gateway signs in" name="auth"><USelect v-model="auth" :items="[{ label: 'Bearer token', value: 'bearer' }, { label: 'User name and password', value: 'basic' }, { label: 'Own header', value: 'header' }, { label: 'Not at all', value: 'none' }]" /></UFormField>
        <UFormField v-if="web && auth === 'header'" label="Header" name="hd"><UInput :model-value="f.inject?.header || 'X-Api-Key'" @update:model-value="v => { f.inject = { header: String(v), format: '{{secret}}' } }" /></UFormField>
        <div v-if="needs" class="grid sm:grid-cols-2 gap-4">
          <UFormField label="Credential" name="secret" required description="Only gateways can open it"><USelect v-model="key" :items="secrets" placeholder="Choose" /></UFormField>
          <UFormField v-if="key === '+'" label="Name of the credential" name="ns" required description="Store the value in the vault afterwards"><UInput v-model="newSecret" required pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" :placeholder="(f.name || 'orders') + '-key'" /></UFormField>
          <UFormField v-if="key === '+' && kinds[f.type]!.length > 1" label="Kind" name="sk"><USelect v-model="secretKind" :items="kinds[f.type]" /></UFormField>
        </div>
        <UFormField v-if="isDb(f.type) || (web && f.upstream.startsWith('https'))" label="Encryption to the target" name="tls"><USelect v-model="f.tls.mode" :items="[{ label: 'TLS, certificate is checked', value: 'verify' }, ...(web ? [] : [{ label: 'None, only for trusted networks', value: 'off' }])]" /></UFormField>
        <fieldset class="rounded-lg ring ring-default p-4 space-y-4">
          <legend class="text-sm font-medium px-1">Approval, for rules that ask for it</legend>
          <UFormField label="Who may approve" name="by"><USelectMenu v-model="f.approval.by" multiple :items="people" placeholder="Nobody" /></UFormField>
          <div class="grid grid-cols-2 gap-4"><UFormField label="How many must agree" name="cnt"><UInput v-model.number="f.approval.count" type="number" min="1" max="9" /></UFormField><UFormField label="Longest time window" name="mw"><USelect v-model="f.approval.max_window" :items="[...new Set(['15m', '30m', '1h', '4h', '8h', '24h', f.approval.max_window || '1h'])]" /></UFormField></div>
          <USwitch v-model="f.approval.per_request" label="Approve every single call" description="The approval covers one exact command, request or SQL statement and nothing else" />
          <USwitch v-model="f.approval.no_sponsor" label="A sponsor can't approve their own agent" />
          <USwitch v-model="f.approval.security_key" label="Only with a security key" description="Approvals from people without a FIDO2 key don't count" />
        </fieldset>
        <div class="grid grid-cols-2 gap-4"><UFormField label="Calls per minute" name="pm" description="Empty for no limit"><UInput v-model.number="f.limits.per_minute" type="number" min="0" /></UFormField><UFormField v-if="isDb(f.type)" label="Rows per session" name="rows" description="Empty for no limit"><UInput v-model.number="f.limits.rows" type="number" min="0" /></UFormField></div>
        <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
      </form>
    </template>
    <template #footer><UButton color="neutral" variant="ghost" @click="open = false">Cancel</UButton><UButton type="submit" form="res">Add to draft</UButton></template>
  </USlideover>
</template>
