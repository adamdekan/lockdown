<script setup lang="ts">
// The security keys that protect this admin's key. Changes are collected here
// and signed together with one touch.
import type { SecurityKey } from '~/utils/types'

const props = defineProps<{ admin: { name: string, security_keys: SecurityKey[] } }>()
const open = defineModel<boolean>('open', { required: true })
const { createHard } = useKeys()
const api = useApi()
const toast = useToast()
const list = ref<SecurityKey[]>([]), name = ref(''), error = ref(''), busy = ref('')
watch(open, () => { list.value = [...props.admin.security_keys]; name.value = ''; error.value = '' })
const had = computed(() => props.admin.security_keys)
const changed = computed(() => list.value.map(k => k.id).join() !== had.value.map(k => k.id).join())
const fits = computed(() => changed.value && list.value.length !== 1)

async function step(what: string, f: () => Promise<void>) {
  busy.value = what
  error.value = ''
  try { await f() } catch (e) { error.value = (e as Error).message } finally { busy.value = '' }
}
const add = () => step('add', async () => {
  const k = await createHard(props.admin.name, [...list.value, ...had.value])
  list.value.push({ user: props.admin.name, name: name.value, ...k })
  name.value = ''
})
const save = () => step('save', async () => {
  const r = await api.post<{ need: number }>('admin/keys', { keys: list.value })
  open.value = false
  toast.add({ title: r.need ? `Waiting for ${plural(r.need, 'more signature')}` : list.value.length ? 'Your admin key now needs a security key' : 'Your admin key works without a security key again', icon: 'i-lucide-check', color: 'success' })
})
</script>

<template>
  <UModal v-model:open="open" title="Protect my admin key" description="What you sign as an admin then counts only with a touch of one of these keys. A stolen admin key and its passphrase can't change the network any more." :dismissible="!busy">
    <template #body>
      <div class="space-y-4">
        <ul v-if="list.length" class="divide-y divide-default rounded-lg ring ring-default">
          <li v-for="k in list" :key="k.id" class="px-4 py-3 flex items-center gap-3 text-sm"><UIcon name="i-lucide-usb" class="size-5 text-muted" /><div class="flex-1 min-w-0"><p class="font-medium truncate">{{ k.name }}</p><KeyCode :of="k" /></div><UBadge v-if="!had.some(o => o.id === k.id)" color="warning" variant="subtle">New</UBadge><UButton size="sm" color="neutral" variant="ghost" :aria-label="'Remove ' + k.name" :disabled="!!busy" @click="list = list.filter(o => o.id !== k.id)">Remove</UButton></li>
        </ul>
        <form class="flex gap-2 items-end" @submit.prevent="add">
          <UFormField label="Name of the key" name="key-name" class="flex-1" required><UInput v-model="name" required maxlength="60" autocomplete="off" :placeholder="list.length ? 'Spare key in the safe' : 'Key on my key ring'" class="w-full" /></UFormField>
          <UButton type="submit" variant="subtle" icon="i-lucide-plus" :loading="busy === 'add'" :disabled="!!busy">Register</UButton>
        </form>
        <ul class="text-sm text-muted space-y-1 list-disc pl-5">
          <li>Register at least two, and keep one of them somewhere else. If all are lost, only the other admins can help.</li>
          <li>Revoking still works with the admin key alone, so that you can always stop something.</li>
          <li>From then on you sign in this console. The command line can only revoke.</li>
          <li>The admin key can still open the stored credentials in a backup. Keep it as safe as before.</li>
        </ul>
        <TouchHint />
        <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
      </div>
    </template>
    <template #footer>
      <p v-if="list.length === 1" class="text-sm text-muted mr-auto">One more key is needed.</p>
      <UButton color="neutral" variant="ghost" :disabled="!!busy" @click="open = false">Cancel</UButton>
      <UButton :color="list.length ? 'primary' : 'error'" icon="i-lucide-pen-line" :disabled="!fits || !!busy" :loading="busy === 'save'" @click="save">{{ list.length || !had.length ? 'Sign with a touch' : 'Remove the protection' }}</UButton>
    </template>
  </UModal>
</template>
