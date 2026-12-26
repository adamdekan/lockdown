<script setup lang="ts">
import type { Access } from '~/utils/types'

const { net, now } = useNet()
const api = useApi()
const toast = useToast()
const q = ref('')
const rows = computed(() => net.value.access.filter(a => (a.resource + a.type + kindName[a.type]).toLowerCase().includes(q.value.toLowerCase())))
const asking = ref<{ a: Access, action: string }>(), reason = ref(''), minutes = ref(60), busy = ref(false), error = ref('')
function ask(a: Access, action: string) { asking.value = { a, action }; reason.value = ''; error.value = '' }
async function file() {
  busy.value = true
  error.value = ''
  try {
    await api.post('request', { resource: asking.value!.a.resource, action: asking.value!.action, reason: reason.value, minutes: minutes.value })
    asking.value = undefined
    toast.add({ title: 'Request sent', description: 'The approvers see it now.', color: 'success', icon: 'i-lucide-send' })
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
const mine = (a: Access, action: string) => net.value.requests.find(r => r.user === net.value.self.user && r.who === net.value.self.principal && r.resource === a.resource && r.action === action && r.state === 'waiting')
// One line per login or profile. Actions of a login are listed apart only when
// they differ.
function lines(a: Access) {
  if (a.type !== 'ssh') return a.cells.map(c => ({ label: actionName(c.action), action: c.action, outcome: c.outcome, limited: c.limited }))
  return (a.logins || []).flatMap((l) => {
    const of = a.cells.filter(c => c.login === l)
    return of.every(c => c.outcome === of[0]?.outcome && c.limited === of[0]?.limited) ? [{ label: 'As ' + l, action: 'ssh:shell', outcome: of[0]!.outcome, limited: of[0]!.limited }] : of.map(c => ({ label: `${actionName(c.action)} as ${l}`, action: c.action, outcome: c.outcome, limited: c.limited }))
  })
}
const each = (a: Access) => net.value.policy?.resources?.find(r => r.name === a.resource)?.approval.per_request
const approvers = (a: Access) => net.value.policy?.resources?.find(r => r.name === a.resource)?.approval.by?.map(b => b.replace('group:', 'group ')).join(', ')
const fw = ref<Access>(), port = ref(0)
async function forward() {
  try {
    const r = await api.post<{ listen: string }>('forward', { resource: fw.value!.resource, port: Number(port.value) || 0 })
    fw.value = undefined
    toast.add({ title: 'Listening on ' + r.listen, icon: 'i-lucide-cable', color: 'success' })
  } catch (e) { error.value = (e as Error).message }
}
const stop = (id: string) => api.post('forward/stop', { id }).catch(e => toast.add({ title: e.message, color: 'error' }))
</script>

<template>
  <div>
    <PageHead title="My access" text="What you can open now, and what somebody has to approve first. No password or key is needed, and none is shown.">
      <UInput v-model="q" size="sm" icon="i-lucide-search" placeholder="Filter" class="w-44" aria-label="Filter resources" />
    </PageHead>
    <Panel v-if="net.forwards.length" title="Local ports" text="Programs on this device can use these addresses with your identity" flush class="mb-4">
      <div class="divide-y divide-default border-t border-default">
        <div v-for="f in net.forwards" :key="f.id" class="flex items-center gap-3 px-4 lg:px-5 py-3">
          <Kind :kind="f.type" size="sm" /><div class="flex-1 min-w-0"><p class="text-sm font-medium mono">{{ f.listen }}</p><p class="text-xs text-muted">to {{ f.resource }}, {{ ago(f.since, now) }}</p></div>
          <UButton size="sm" color="neutral" variant="subtle" @click="stop(f.id)">Close</UButton>
        </div>
      </div>
    </Panel>
    <div class="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
      <article v-for="a in rows" :key="a.resource" class="rounded-lg bg-default ring ring-default flex flex-col">
        <div class="flex items-start gap-3 p-4 pb-3">
          <Kind :kind="a.type" />
          <div class="min-w-0 flex-1"><h2 class="font-semibold truncate"><NuxtLink :to="'/resources/' + a.resource" class="hover:underline">{{ a.resource }}</NuxtLink></h2><p class="text-xs text-muted">{{ kindName[a.type] }}<template v-if="a.database">, database {{ a.database }}</template></p></div>
          <UDropdownMenu :items="[[{ label: 'Copy address', icon: 'i-lucide-copy', onSelect: () => copy(a.address) }, { label: 'Open a local port', icon: 'i-lucide-cable', onSelect: () => { fw = a; port = 0; error = '' } }]]">
            <UButton icon="i-lucide-ellipsis" color="neutral" variant="ghost" size="sm" :aria-label="'More for ' + a.resource" />
          </UDropdownMenu>
        </div>
        <ul class="px-4 pb-3 space-y-2 flex-1">
          <li v-for="x in lines(a)" :key="x.label" class="flex items-center gap-2 text-sm min-h-7">
            <span class="flex-1 truncate">{{ x.label }}</span>
            <UBadge v-if="mine(a, x.action)" color="warning" variant="subtle">Requested</UBadge>
            <SignOn v-else-if="x.outcome.includes('sso') && net.self.kind === 'human'" />
            <UBadge v-else-if="x.outcome.includes('approval') && each(a)" color="warning" variant="subtle">Approval for each call</UBadge>
            <UButton v-else-if="x.outcome.includes('approval') && net.self.kind === 'human'" size="xs" variant="subtle" @click="ask(a, x.action)">Request</UButton>
            <Outcome v-else :value="x.outcome" :limited="x.limited" />
          </li>
        </ul>
        <div class="border-t border-default p-3">
          <UFieldGroup v-if="a.type === 'ssh'" class="w-full">
            <UButton v-for="l in a.logins" :key="l" :to="`/connect/${a.resource}?login=${l}`" block color="neutral" variant="subtle" icon="i-lucide-square-terminal"><span class="truncate">{{ l }}</span></UButton>
          </UFieldGroup>
          <UButton v-else-if="isDesk(a.type)" :to="'/connect/' + a.resource" block color="neutral" variant="subtle" icon="i-lucide-monitor">Open desktop</UButton>
          <UButton v-else-if="isDb(a.type)" :to="'/connect/' + a.resource" block color="neutral" variant="subtle" icon="i-lucide-database">Open SQL workbench</UButton>
          <UButton v-else-if="a.type === 'kubernetes'" :to="'/connect/' + a.resource" block color="neutral" variant="subtle" icon="i-lucide-boxes">Open cluster</UButton>
          <UButton v-else block color="neutral" variant="subtle" icon="i-lucide-cable" @click="() => { fw = a; port = 0; error = '' }">Open a local port</UButton>
        </div>
      </article>
    </div>
    <Panel v-if="!rows.length"><Nothing icon="i-lucide-key-round" title="Nothing to open here" text="The policy gives you no access to a resource yet. An admin can add you to a group." /></Panel>

    <UModal :open="!!asking" title="Request access" :description="asking ? `${actionName(asking.action)} on ${asking.a.resource}. Decided by ${approvers(asking.a) || 'the approvers'}.` : ''" @update:open="v => { if (!v) asking = undefined }">
      <template #body>
        <form id="ask" class="space-y-4" @submit.prevent="file">
          <UFormField label="Why do you need it?" name="why" required><UTextarea v-model="reason" required autofocus :rows="3" placeholder="Ticket and what you are going to do" /></UFormField>
          <UFormField label="For how long" name="for"><USelect v-model="minutes" :items="[{ label: '15 minutes', value: 15 }, { label: '30 minutes', value: 30 }, { label: '1 hour', value: 60 }, { label: '4 hours', value: 240 }, { label: '8 hours', value: 480 }]" /></UFormField>
          <p class="text-sm text-muted">The resource may set a shorter limit. The reason is encrypted for the approvers.</p>
          <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
        </form>
      </template>
      <template #footer><UButton color="neutral" variant="ghost" @click="asking = undefined">Cancel</UButton><UButton type="submit" form="ask" icon="i-lucide-send" :loading="busy">Send request</UButton></template>
    </UModal>
    <UModal :open="!!fw" title="Open a local port" :description="`Programs on this device then reach ${fw?.resource} without any credential.`" @update:open="v => { if (!v) fw = undefined }">
      <template #body>
        <form id="fw" class="space-y-4" @submit.prevent="forward">
          <UFormField label="Port on this device" name="port" description="0 picks a free one"><UInput v-model="port" type="number" min="0" max="65535" /></UFormField>
          <p class="text-sm text-muted">Every program and user on this computer can use the port with your identity while it is open. It closes with the console.</p>
          <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
        </form>
      </template>
      <template #footer><UButton color="neutral" variant="ghost" @click="fw = undefined">Cancel</UButton><UButton type="submit" form="fw">Open port</UButton></template>
    </UModal>
  </div>
</template>
