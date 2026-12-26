<script setup lang="ts">
const { net, now } = useNet()
const { doc, edit } = useDraft()
const route = useRoute()
const revoke = useRevoke()
const q = ref(''), look = ref(String(route.query.user || '')), inviting = ref(false), adding = ref(false), group = ref(''), tab = ref('people')
watch(() => route.query.user, (u) => { if (u) look.value = String(u) })
const roles = (u: string) => [net.value.authority.admins.some(a => a.name === u) && 'Admin', net.value.policy?.auditors?.some(a => a.user === u) && 'Auditor', (net.value.policy?.resources || []).some(r => r.approval.by?.some(b => b === u || (b.startsWith('group:') && doc.value.groups?.[b.slice(6)]?.includes(u)))) && 'Approver'].filter(Boolean) as string[]
const people = computed(() => {
  const all = new Set([...Object.values(doc.value.groups || {}).flat(), ...net.value.nodes.filter(n => n.kind === 'human').map(n => n.user!), ...(doc.value.auditors || []).map(a => a.user), ...net.value.authority.admins.map(a => a.name)].map(u => u.toLowerCase()))
  return [...all].sort().map((u) => {
    const mine = net.value.nodes.filter(n => n.user === u)
    return { u, groups: Object.entries(doc.value.groups || {}).filter(g => g[1].includes(u)).map(g => g[0]).sort(), devices: mine.filter(n => n.kind === 'human' && !n.dead), agents: mine.filter(n => n.kind === 'agent' && !n.dead), roles: roles(u), gone: mine.length > 0 && mine.every(n => n.dead), sso: mine.map(n => n.sso || '').sort().at(-1) }
  }).filter(p => p.u.includes(q.value.toLowerCase()))
})
const cur = computed(() => people.value.find(p => p.u === look.value) || (look.value ? { u: look.value, groups: [], devices: [], agents: [], roles: [], gone: false, sso: '' } : undefined))
const groups = computed(() => Object.keys(doc.value.groups || {}).sort())
const uses = (g: string) => doc.value.cedar.split(`Group::"${g}"`).length - 1 + (doc.value.resources || []).filter(r => r.approval.by?.includes('group:' + g)).length
function toggle(g: string, u: string) { edit((d) => { const l = d.groups![g]!; d.groups![g] = l.includes(u) ? l.filter(x => x !== u) : [...l, u] }) }
const email = ref('')
function add() {
  const u = email.value.trim().toLowerCase()
  edit((d) => { d.groups ||= {}; const l = d.groups[group.value] ||= []; if (!l.includes(u)) l.push(u) })
  adding.value = false
  email.value = ''
  look.value = u
}
const fresh = ref('')
function create() { const g = fresh.value.trim(); if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(g)) { edit((d) => { d.groups ||= {}; d.groups[g] ||= [] }); fresh.value = '' } }
const drop = (g: string) => edit((d) => { d.groups = Object.fromEntries(Object.entries(d.groups!).filter(x => x[0] !== g)) })
</script>

<template>
  <div>
    <PageHead title="People" text="Groups decide what a person can reach. Changes are collected and take effect when an admin signs them.">
      <UButton color="neutral" variant="subtle" icon="i-lucide-user-plus" @click="group = groups[0] || ''; adding = true">Add person</UButton><UButton v-if="net.admin.present" icon="i-lucide-send" @click="inviting = true">Invite device</UButton>
    </PageHead>
    <UTabs v-model="tab" :content="false" size="sm" class="mb-4 w-full sm:w-72" :items="[{ label: 'People', value: 'people', badge: people.length }, { label: 'Groups', value: 'groups', badge: groups.length }]" />
    <Panel v-if="tab === 'people'" flush>
      <div class="p-3 lg:px-5"><UInput v-model="q" size="sm" icon="i-lucide-search" placeholder="Filter" class="w-full sm:w-64" aria-label="Filter people" /></div>
      <table class="grid-table">
        <thead><tr><th>Person</th><th>Groups</th><th>Role</th><th>Devices</th><th>AI agents</th><th>Last sign-on</th></tr></thead>
        <tbody>
          <tr v-for="p in people" :key="p.u" data-click tabindex="0" @click="look = p.u" @keydown.enter="look = p.u">
            <td data-lead><span class="flex items-center gap-3 min-w-0"><UAvatar :alt="p.u" size="sm" /><b class="font-medium break-all">{{ p.u }}</b><UBadge v-if="p.gone" color="error" variant="subtle" size="sm">Offboarded</UBadge></span></td>
            <td data-label="Groups"><span v-if="p.groups.length" class="inline-flex flex-wrap gap-1 justify-end md:justify-start"><UBadge v-for="g in p.groups" :key="g" size="sm" color="neutral" variant="soft">{{ g }}</UBadge></span><span v-else class="text-dimmed">none</span></td>
            <td data-label="Role">{{ p.roles.join(', ') || 'User' }}</td><td data-label="Devices" class="num">{{ p.devices.length }}</td><td data-label="AI agents" class="num">{{ p.agents.length }}</td><td data-label="Last sign-on">{{ p.sso ? ago(p.sso, now) : 'never' }}</td>
          </tr>
        </tbody>
      </table>
    </Panel>
    <div v-else class="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
      <article v-for="g in groups" :key="g" class="rounded-lg bg-default ring ring-default p-4">
        <div class="flex items-center gap-2"><UIcon name="i-lucide-users" class="size-5 text-muted" /><h2 class="font-semibold flex-1 truncate">{{ g }}</h2><UButton size="xs" color="neutral" variant="ghost" icon="i-lucide-trash-2" :aria-label="'Delete group ' + g" :disabled="uses(g) > 0" :title="uses(g) ? 'Still used by rules or approvals' : ''" @click="drop(g)" /></div>
        <p class="text-xs text-muted">used in {{ plural(uses(g), 'place') }}</p>
        <ul class="mt-3 space-y-1"><li v-for="u in doc.groups![g]" :key="u" class="flex items-center gap-2 text-sm"><span class="flex-1 truncate">{{ u }}</span><UButton size="xs" color="neutral" variant="ghost" icon="i-lucide-x" :aria-label="`Remove ${u} from ${g}`" @click="toggle(g, u)" /></li></ul>
        <UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-plus" class="mt-3" @click="group = g; adding = true">Add person</UButton>
      </article>
      <form class="rounded-lg ring ring-dashed ring-accented p-4 flex flex-col justify-center gap-2" @submit.prevent="create"><UFormField label="New group" name="group"><UInput v-model="fresh" placeholder="platform-team" pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" /></UFormField><UButton type="submit" variant="subtle" class="self-start" :disabled="!fresh">Create group</UButton></form>
    </div>

    <USlideover :open="!!cur" :title="cur?.u" :description="cur?.roles.join(', ') || 'User'" @update:open="v => { if (!v) look = '' }">
      <template #body>
        <div v-if="cur" class="space-y-6">
          <section><h3 class="text-sm font-medium mb-2">Groups</h3>
            <div class="rounded-lg ring ring-default divide-y divide-default"><label v-for="g in groups" :key="g" class="flex items-center gap-3 px-3 py-2.5 text-sm cursor-pointer hover:bg-muted"><input type="checkbox" class="size-4 accent-primary" :checked="cur.groups.includes(g)" @change="toggle(g, cur.u)">{{ g }}</label></div>
          </section>
          <section><h3 class="text-sm font-medium mb-2">Devices and agents</h3>
            <NuxtLink v-for="n in [...cur.devices, ...cur.agents]" :key="n.id" :to="n.kind === 'agent' ? '/agents/' + n.name : '/devices?name=' + n.name" class="flex items-center gap-3 py-2 text-sm hover:underline"><Kind :kind="n.kind" size="sm" />{{ n.name }}</NuxtLink>
            <p v-if="!cur.devices.length && !cur.agents.length" class="text-sm text-muted">None.</p>
          </section>
          <PersonAccess :who="cur.u" />
        </div>
      </template>
      <template v-if="cur && net.admin.present" #footer><UButton color="error" variant="subtle" icon="i-lucide-user-x" @click="revoke.user(cur.u); look = ''">Offboard</UButton></template>
    </USlideover>
    <UModal v-model:open="adding" title="Add a person to a group" description="They still need an invitation for their first device.">
      <template #body><form id="add" class="space-y-4" @submit.prevent="add"><UFormField label="Work email address" name="email" required><UInput v-model="email" type="email" required autofocus autocomplete="off" /></UFormField><UFormField label="Group" name="g" required><USelect v-model="group" :items="groups" /></UFormField></form></template>
      <template #footer><UButton color="neutral" variant="ghost" @click="adding = false">Cancel</UButton><UButton type="submit" form="add" :disabled="!group">Add to draft</UButton></template>
    </UModal>
    <InviteDialog v-model:open="inviting" :user="look" />
  </div>
</template>
