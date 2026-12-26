<script setup lang="ts">
import type { Doc, Phone } from '~/utils/types'

const { doc, edit } = useDraft()
const toast = useToast()
const f = ref({ control: '', relays: '', upstreams: '', split: '', issuer: '', client: '', claim: '', age: '8h', ca: '', port: undefined as number | undefined, offline: '24h', keep: '', hold: '', keepFor: [] as { name: string, days: string }[], routes: [] as { name: string, cidr: string, via: string }[], auditors: [] as { user: string, recipient: string }[], phones: [] as Phone[] })
const short = (d = '') => d.replace(/(\D)0[ms]/g, '$1').replace(/(\D)0[ms]/g, '$1')
// Whole days are written as a number, anything else stays as it is.
const toDays = (d = '') => { const h = Number(/^(\d+)h(0m0s)?$/.exec(d)?.[1]); return h && h % 24 === 0 ? String(h / 24) : short(d) }
const fromDays = (s: string) => /^\d+$/.test(s.trim()) ? Number(s) * 24 + 'h0m0s' : s.trim()
function load(d: Doc) {
  f.value = { control: (d.control || []).join('\n'), relays: (d.relays || []).map(r => r.url + (r.stun ? ' ' + r.stun : '')).join('\n'), upstreams: (d.dns?.upstreams || []).join('\n'), split: Object.entries(d.dns?.split || {}).map(([k, v]) => k + ' ' + v).join('\n'),
    issuer: d.oidc?.issuer || '', client: d.oidc?.client_id || '', claim: d.oidc?.claim || '', age: short(d.oidc?.max_age) || '8h', ca: d.oidc?.ca || '', port: d.oidc?.redirect_port, offline: short(d.offline_max) || '24h', keep: toDays(d.recordings?.keep), hold: (d.recordings?.hold || []).join('\n'), keepFor: Object.entries(d.recordings?.by_resource || {}).map(([name, k]) => ({ name, days: toDays(k) })), routes: (d.routes || []).map(r => ({ ...r })), auditors: (d.auditors || []).map(a => ({ ...a })), phones: (d.phones || []).map(p => ({ ...p })) }
}
watch(doc, load, { immediate: true })
const lines = (s: string) => s.split('\n').map(l => l.trim()).filter(Boolean)
function save() {
  const v = f.value
  edit((d) => {
    d.control = lines(v.control)
    d.relays = lines(v.relays).map((l) => { const [url, stun] = l.split(/\s+/); return { url: url!, ...(stun ? { stun } : {}) } })
    const up = lines(v.upstreams), sp = Object.fromEntries(lines(v.split).map(l => l.split(/\s+/) as [string, string]))
    d.dns = { ...(up.length ? { upstreams: up } : {}), ...(Object.keys(sp).length ? { split: sp } : {}) }
    if (v.issuer) d.oidc = { ...d.oidc, issuer: v.issuer, client_id: v.client, max_age: v.age, ...(v.claim ? { claim: v.claim } : {}), ca: v.ca || undefined, redirect_port: v.port || undefined }
    else delete d.oidc
    d.offline_max = v.offline
    const own = v.keepFor.filter(k => k.name && k.days)
    if (v.keep) d.recordings = { keep: fromDays(v.keep), ...(own.length ? { by_resource: Object.fromEntries(own.map(k => [k.name, fromDays(k.days)])) } : {}), ...(lines(v.hold).length ? { hold: lines(v.hold) } : {}) }
    else delete d.recordings
    d.routes = v.routes.filter(r => r.name).map(r => ({ ...r }))
    d.phones = v.phones.filter(p => p.host).map(p => ({ ...p, host: p.host.trim().toLowerCase().replace(/^https:\/\//, '').replace(/\/$/, '') }))
    d.auditors = v.auditors.filter(a => a.user).map(a => ({ ...a }))
  })
  toast.add({ title: 'In your draft', description: 'Review and sign it to make it real.', icon: 'i-lucide-pencil-line' })
}
</script>

<template>
  <form class="grid lg:grid-cols-2 gap-4 items-start" @submit.prevent="save">
    <Panel title="Single sign-on" text="Any OpenID Connect provider, such as Entra ID, Okta, Keycloak or Google"><div class="space-y-4"><UFormField label="Issuer address" name="is"><UInput v-model="f.issuer" type="url" placeholder="https://login.example.com" /></UFormField><div class="grid sm:grid-cols-2 gap-3"><UFormField label="Client ID" name="ci" description="A public client with PKCE, no secret"><UInput v-model="f.client" :required="!!f.issuer" /></UFormField><UFormField label="Sign in again after" name="ma" description="For rules that ask for it"><USelect v-model="f.age" :items="[...new Set(['1h', '4h', '8h', '12h', '24h', f.age])]" /></UFormField></div><UFormField label="Fixed port for the way back" name="rp" description="Only when the provider wants one exact address, http://127.0.0.1:PORT/callback"><UInput v-model.number="f.port" type="number" min="1024" max="65535" placeholder="Any" /></UFormField><UFormField label="Certificate of a private CA" name="ca" description="Only when the provider uses one"><UTextarea v-model="f.ca" :rows="2" class="mono" /></UFormField></div></Panel>
    <Panel title="Auditors" text="They read the log and hold a key that opens recordings"><div class="space-y-3"><div v-for="(a, i) in f.auditors" :key="i" class="grid grid-cols-[1fr_auto] gap-2"><UInput v-model="a.user" type="email" placeholder="Work email address" :aria-label="'Auditor ' + (i + 1)" /><UButton icon="i-lucide-x" color="neutral" variant="ghost" aria-label="Remove auditor" @click="f.auditors.splice(i, 1)" /><UInput v-model="a.recipient" class="mono col-span-2" placeholder="Public key from: lockdown keygen" :aria-label="'Public key of auditor ' + (i + 1)" /></div><UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-plus" @click="f.auditors.push({ user: '', recipient: '' })">Add auditor</UButton></div></Panel>
    <Panel title="Recordings" text="When their time is over, the gateway has them deleted and signs a record of it. Nobody can have one deleted earlier."><div class="space-y-4"><UFormField label="Keep for, in days" name="kd" description="Leave it empty to keep them forever"><UInput v-model="f.keep" inputmode="numeric" placeholder="180" class="w-32" /></UFormField><div class="space-y-3"><div v-for="(k, i) in f.keepFor" :key="i" class="grid grid-cols-[2fr_1fr_auto] gap-2"><UInput v-model="k.name" placeholder="Resource" :aria-label="'Resource with its own time ' + (i + 1)" /><UInput v-model="k.days" inputmode="numeric" placeholder="Days" :aria-label="'Days for resource ' + (i + 1)" /><UButton icon="i-lucide-x" color="neutral" variant="ghost" aria-label="Remove own time" @click="f.keepFor.splice(i, 1)" /></div><UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-plus" :disabled="!f.keep" @click="f.keepFor.push({ name: '', days: '' })">Another time for one resource</UButton></div><UFormField label="Never delete these sessions" name="kh" description="For a legal hold or an open incident. One session id per line."><UTextarea v-model="f.hold" :rows="2" class="mono" :disabled="!f.keep" /></UFormField></div></Panel>
    <Panel title="Routed networks" text="Networks behind a device, or the whole internet as an exit"><div class="space-y-3"><div v-for="(r, i) in f.routes" :key="i" class="grid grid-cols-[1fr_1fr_1fr_auto] gap-2"><UInput v-model="r.name" placeholder="office" :aria-label="'Name of route ' + (i + 1)" /><UInput v-model="r.cidr" class="mono" placeholder="10.0.0.0/8" :aria-label="'Network of route ' + (i + 1)" /><UInput v-model="r.via" class="mono" placeholder="tag:router" :aria-label="'Through, route ' + (i + 1)" /><UButton icon="i-lucide-x" color="neutral" variant="ghost" aria-label="Remove route" @click="f.routes.splice(i, 1)" /></div><UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-plus" @click="f.routes.push({ name: '', cidr: '', via: '' })">Add route</UButton></div></Panel>
    <Panel title="Approvals from a phone" text="A gateway serves the page. What a phone approves counts only for resources behind that gateway."><div class="space-y-3"><div v-for="(p, i) in f.phones" :key="i" class="grid grid-cols-[3fr_2fr_auto] gap-2"><UInput v-model="p.host" class="mono" placeholder="approve.example.com" :aria-label="'Address of phone page ' + (i + 1)" /><UInput v-model="p.gateway" class="mono" placeholder="tag:gw" :aria-label="'Gateway of phone page ' + (i + 1)" /><UButton icon="i-lucide-x" color="neutral" variant="ghost" aria-label="Remove phone page" @click="f.phones.splice(i, 1)" /><UTextarea v-model="p.ca" :rows="1" class="mono col-span-2" placeholder="Certificate of a private CA, if it uses one" :aria-label="'Private CA of phone page ' + (i + 1)" /></div><UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-plus" @click="f.phones.push({ host: '', gateway: 'tag:gw' })">Add phone page</UButton><p class="text-xs text-muted">Start that gateway with --phone-listen, --phone-cert and --phone-key.</p></div></Panel>
    <Panel title="Names" text="Devices and resources always have names. This adds others."><div class="space-y-4"><UFormField label="DNS servers" name="up" description="One address per line"><UTextarea v-model="f.upstreams" :rows="2" class="mono" placeholder="9.9.9.9:53" /></UFormField><UFormField label="Servers for single domains" name="sp" description="Domain and address, one per line"><UTextarea v-model="f.split" :rows="2" class="mono" placeholder="corp.example 10.0.0.53:53" /></UFormField></div></Panel>
    <Panel title="Servers" text="They carry signed statements and encrypted packets. None of them can grant access." class="lg:col-span-2"><div class="grid lg:grid-cols-2 gap-4"><UFormField label="Control servers" name="cs" description="Address and certificate pin, one per line"><UTextarea v-model="f.control" :rows="3" class="mono" /></UFormField><UFormField label="Relays" name="rl" description="Address with pin, then the STUN address"><UTextarea v-model="f.relays" :rows="3" class="mono" /></UFormField><UFormField label="Gateways work without a control server for" name="of" description="A removal can be delayed by at most this long"><USelect v-model="f.offline" :items="[...new Set(['15m', '1h', '4h', '24h', '72h', f.offline])]" class="w-40" /></UFormField></div></Panel>
    <div class="lg:col-span-2"><UButton type="submit">Add to draft</UButton></div>
  </form>
</template>
