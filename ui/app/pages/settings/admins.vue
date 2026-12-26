<script setup lang="ts">
const { net } = useNet()
const { sign } = useSign()
const api = useApi()
const toast = useToast()
const keys = ref(false), mine = computed(() => net.value.authority.admins.find(a => a.me))
const adding = ref(false), pub = ref(''), error = ref(''), busy = ref('')
const wait = (need: number) => need ? `Waiting for ${plural(need, 'more signature')}` : 'Done, the change is in force'
async function add() {
  busy.value = 'add'
  error.value = ''
  try { const r = await api.post<{ need: number }>('admin/authority', { admin: pub.value }); toast.add({ title: wait(r.need), color: 'success' }); adding.value = false; pub.value = '' } catch (e) { error.value = (e as Error).message } finally { busy.value = '' }
}
const remove = (n: string) => sign({ title: 'Remove admin ' + n, danger: true, button: 'Remove', text: 'Their key can no longer sign anything new.', run: () => api.post('admin/authority', { name: n }) })
const unlock = useUnlock()
// Which of the admins this is shows only once the key is open.
async function openKeys() {
  if (!mine.value && !await unlock.ask('admin')) return
  if (mine.value) keys.value = true
  else watch(mine, () => { keys.value = true }, { once: true })
}
const unprotect = (n: string) => sign({ title: 'Remove the security keys of ' + n, danger: true, button: 'Sign', text: 'Only when they have lost all of them. Their admin key and passphrase alone are then enough again.', run: () => api.post('admin/keys', { name: n }) })
const threshold = (k: number) => sign({ title: `Require ${plural(k, 'signature')}`, text: k > net.value.authority.threshold ? 'Every change of the policy, of admins and every new gateway then needs this many admins.' : 'Fewer admins can then change the network.', button: 'Sign', danger: k < net.value.authority.threshold, run: () => api.post('admin/authority', { threshold: k }) })
async function resign() { busy.value = 're'; try { const r = await api.post<{ signed: number }>('admin/resign'); toast.add({ title: r.signed ? plural(r.signed, 'statement') + ' signed' : 'Everything already has your signature', color: 'success' }) } catch (e) { toast.add({ title: (e as Error).message, color: 'error' }) } finally { busy.value = '' } }
async function backup() { busy.value = 'bk'; try { download(`lockdown-${net.value.net}-backup.json`, await (await api.raw('admin/backup', {})).blob()) } catch (e) { toast.add({ title: (e as Error).message, color: 'error' }) } finally { busy.value = '' } }
const me = computed(() => net.value.admin.present)
</script>

<template>
  <div class="grid lg:grid-cols-2 gap-4 items-start">
    <Panel title="Admins" :text="`Generation ${net.authority.epoch}. ${net.authority.threshold} of ${net.authority.admins.length} must sign a change.`" flush>
      <template #actions><UButton v-if="me" size="sm" icon="i-lucide-user-plus" @click="adding = true; error = ''">Add admin</UButton></template>
      <ul class="divide-y divide-default border-t border-default"><li v-for="a in net.authority.admins" :key="a.key" class="px-5 py-3 flex flex-wrap items-center gap-3"><UAvatar :alt="a.name" size="sm" /><div class="flex-1 min-w-40"><p class="text-sm font-medium break-all">{{ a.name }}</p><p class="text-xs text-muted"><span class="mono">key {{ a.key }}…</span><template v-if="a.security_keys.length"> with {{ plural(a.security_keys.length, 'security key') }}</template></p></div><UBadge v-if="a.security_keys.length" color="success" variant="subtle" icon="i-lucide-shield-check">Protected</UBadge><UBadge v-else color="warning" variant="subtle">Passphrase only</UBadge><UButton v-if="me && !a.me && a.security_keys.length" size="sm" color="neutral" variant="ghost" @click="unprotect(a.name)">Keys lost</UButton><UButton v-if="me && net.authority.admins.length > 1" size="sm" color="neutral" variant="ghost" @click="remove(a.name)">Remove</UButton></li></ul>
      <div v-if="me" class="border-t border-default px-5 py-4 flex flex-wrap items-center gap-3 text-sm"><span class="flex-1 min-w-40">Signatures needed for a change</span><UFieldGroup><UButton v-for="k in net.authority.admins.length" :key="k" size="sm" :color="k === net.authority.threshold ? 'primary' : 'neutral'" variant="subtle" :disabled="k === net.authority.threshold" :aria-label="`Require ${k}`" @click="threshold(k)">{{ k }}</UButton></UFieldGroup></div>
    </Panel>
    <div v-if="me" class="space-y-4">
      <Panel title="Protect my admin key" text="Security keys make sure that a stolen admin key and its passphrase can't change anything."><UButton variant="subtle" icon="i-lucide-usb" @click="openKeys">{{ mine?.security_keys.length ? 'Change my security keys' : 'Use security keys' }}</UButton></Panel>
      <Panel title="Sign existing statements" text="After a new admin was added, each admin signs what is already there. Only then can the number of signatures go up."><UButton variant="subtle" icon="i-lucide-pen-line" :loading="busy === 're'" @click="resign">Add my signature everywhere</UButton></Panel>
      <Panel title="Backup" text="Contains the whole signed state. Credentials in it stay encrypted for the gateways and the admins' recovery keys."><UButton variant="subtle" icon="i-lucide-download" :loading="busy === 'bk'" @click="backup">Download backup</UButton></Panel>
    </div>
    <AdminKeys v-if="mine" v-model:open="keys" :admin="mine" />
    <UModal v-model:open="adding" title="Add an admin" description="The new admin makes the key on their own computer. Only the public part comes here.">
      <template #body><form id="adm" class="space-y-4" @submit.prevent="add"><CopyBox label="They run" text="lockdown admin new --name name@example.com" /><UFormField label="Content of their admin.pub" name="pub" required><UTextarea v-model="pub" :rows="5" class="mono" required /></UFormField><p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p></form></template>
      <template #footer><UButton color="neutral" variant="ghost" @click="adding = false">Cancel</UButton><UButton type="submit" form="adm" :loading="busy === 'add'">Sign and add</UButton></template>
    </UModal>
  </div>
</template>
