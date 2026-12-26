<script setup lang="ts">
import { renderSVG } from 'uqr'
import type { Phone } from '~/utils/types'

// The phone opens a one-time address, makes a passkey and hands its public
// half to the gateway. This page fetches it, the person compares both screens
// and signs the key with the approval key. An admin then accepts it.
const open = defineModel<boolean>('open', { default: false })
const p = defineProps<{ pages: Phone[] }>()
const api = useApi()
const toast = useToast()
const host = ref(''), ticket = ref(''), got = ref<{ id: string, key: string }>(), error = ref(''), busy = ref(false)
const f = reactive({ name: '', passphrase: '' })
const url = computed(() => `https://${host.value}/#add=${ticket.value}`)
const qr = computed(() => 'data:image/svg+xml,' + encodeURIComponent(renderSVG(url.value, { border: 2 })))
let timer: ReturnType<typeof setTimeout>
function fresh() {
  clearTimeout(timer)
  got.value = undefined
  error.value = ''
  ticket.value = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18)))).replace(/\+/g, '-').replace(/\//g, '_')
  poll()
}
async function poll() {
  if (!open.value || got.value) return
  try {
    const r = await api.get<{ waiting?: boolean, id: string, key: string }>(`phone?host=${encodeURIComponent(host.value)}&ticket=${ticket.value}`)
    error.value = ''
    if (!r.waiting) { got.value = r; return }
  } catch (e) { error.value = (e as Error).message }
  timer = setTimeout(poll, 1500)
}
watch(open, (v) => { clearTimeout(timer); Object.assign(f, { name: '', passphrase: '' }); if (v) { host.value = p.pages[0]!.host; fresh() } })
watch(host, (_, was) => { if (was && open.value) fresh() })
onUnmounted(() => clearTimeout(timer))
async function go() {
  busy.value = true
  error.value = ''
  try {
    await api.post('securitykey', { name: f.name, fields: { ...got.value, phone: host.value }, passphrase: f.passphrase })
    open.value = false
    toast.add({ title: 'Sent to the admins', description: 'The phone can approve as soon as an admin has accepted it.', icon: 'i-lucide-check', color: 'success' })
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false; f.passphrase = '' }
}
</script>

<template>
  <UModal v-model:open="open" title="Add a phone" :description="got ? 'Your phone has made a passkey.' : 'Scan this with the camera of your phone.'" :dismissible="!busy">
    <template #body>
      <div v-if="!got" class="space-y-4">
        <UFormField v-if="pages.length > 1" label="Phone page" name="host"><USelect v-model="host" :items="pages.map(x => x.host)" /></UFormField>
        <img :src="qr" alt="Code for your phone" class="w-56 mx-auto rounded-lg">
        <p class="mono text-xs text-muted break-all text-center" data-url>{{ url }}</p>
        <p class="text-sm text-muted">It works once and for ten minutes. Don't show it to anyone.</p>
      </div>
      <form v-else id="phone" class="space-y-4" @submit.prevent="go">
        <div class="rounded-lg bg-muted p-4 text-center"><p class="text-sm text-muted mb-1">Is this the code on your phone?</p><KeyCode :of="got" class="text-xl! text-default!" /></div>
        <p class="text-sm text-muted">If it is another one, cancel. Then someone else has used your code.</p>
        <UFormField label="Name" name="name" required><UInput v-model="f.name" required maxlength="60" autofocus autocomplete="off" placeholder="My iPhone" /></UFormField>
        <UFormField label="Approval passphrase" name="passphrase" description="Proves to the admins that this phone is yours." required><UInput v-model="f.passphrase" type="password" required autocomplete="off" /></UFormField>
      </form>
      <p v-if="error" role="alert" class="text-sm text-error mt-4">{{ error }}</p>
    </template>
    <template #footer><UButton color="neutral" variant="ghost" :disabled="busy" @click="open = false">Cancel</UButton><UButton v-if="got" type="submit" form="phone" :loading="busy">It is the same, sign it</UButton></template>
  </UModal>
</template>
