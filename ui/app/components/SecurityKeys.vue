<script setup lang="ts">
// A person's own security keys: the ones in force, and the ones that wait for
// an admin.
const { net, now } = useNet()
const { create, touching } = useKeys()
const api = useApi()
const toast = useToast()
const mine = computed(() => (net.value.policy?.security_keys || []).filter(k => k.user === net.value.self.user.toLowerCase()))
const waiting = computed(() => net.value.key_offers.filter(o => o.key.user === net.value.self.user.toLowerCase()))
const pages = computed(() => net.value.policy?.phones || [])
const adding = ref(false)
const open = ref(false), busy = ref(false), error = ref('')
const f = reactive({ name: '', passphrase: '' })
const made = ref<{ id: string, key: string }>()
watch(open, () => { Object.assign(f, { name: '', passphrase: '' }); error.value = ''; made.value = undefined })
async function go() {
  busy.value = true
  error.value = ''
  try {
    made.value ||= await create(net.value.self.user, [...mine.value, ...waiting.value.map(o => o.key)].filter(k => !k.phone))
    await api.post('securitykey', { name: f.name, fields: made.value, passphrase: f.passphrase })
    open.value = false
    toast.add({ title: 'Sent to the admins', description: 'The key counts as soon as an admin has accepted it.', icon: 'i-lucide-check', color: 'success' })
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false; f.passphrase = '' }
}
</script>

<template>
  <Panel title="Security keys" text="A FIDO2 key confirms your approvals and tasks here. A phone can approve on its own.">
    <ul v-if="mine.length || waiting.length" class="divide-y divide-default -mt-3 mb-3">
      <li v-for="k in mine" :key="k.id" class="py-3 text-sm flex gap-3 items-center"><UIcon :name="k.phone ? 'i-lucide-smartphone' : 'i-lucide-usb'" class="size-5 text-muted" /><div class="flex-1 min-w-0"><p class="font-medium truncate">{{ k.name }}</p><KeyCode :of="k" /></div><UBadge color="success" variant="subtle">In force</UBadge></li>
      <li v-for="o in waiting" :key="o.id" class="py-3 text-sm flex gap-3 items-center"><UIcon :name="o.key.phone ? 'i-lucide-smartphone' : 'i-lucide-usb'" class="size-5 text-muted" /><div class="flex-1 min-w-0"><p class="font-medium truncate">{{ o.key.name }}</p><KeyCode :of="o.key" /><p class="text-muted">sent {{ ago(o.created, now) }}. Read the code to your admin.</p></div><UBadge color="warning" variant="subtle">Waiting</UBadge></li>
    </ul>
    <p v-else class="text-sm text-muted mb-3">You have none. Your decisions are signed with your passphrase alone.</p>
    <div class="flex flex-wrap gap-2"><UButton variant="subtle" icon="i-lucide-plus" @click="open = true">Add security key</UButton><UButton v-if="pages.length" variant="subtle" icon="i-lucide-smartphone" @click="adding = true">Add phone</UButton></div>
    <p v-if="!pages.length" class="text-xs text-muted mt-3">To approve from a phone, an admin first sets up a phone page under Settings, Network.</p>
    <AddPhone v-model:open="adding" :pages="pages" />
    <UModal v-model:open="open" title="Add a security key" description="Any FIDO2 key with a PIN or fingerprint works, and so does the one built into many laptops." :dismissible="!busy">
      <template #body>
        <form id="hw" class="space-y-4" @submit.prevent="go">
          <UFormField label="Name" name="name" required><UInput v-model="f.name" required maxlength="60" autofocus autocomplete="off" placeholder="Blue key on my key ring" /></UFormField>
          <UFormField label="Approval passphrase" name="passphrase" description="Proves to the admins that this key comes from you." required><UInput v-model="f.passphrase" type="password" required autocomplete="off" /></UFormField>
          <TouchHint />
          <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
        </form>
      </template>
      <template #footer><UButton color="neutral" variant="ghost" :disabled="busy" @click="open = false">Cancel</UButton><UButton type="submit" form="hw" :loading="busy || touching">Continue</UButton></template>
    </UModal>
  </Panel>
</template>
