<script setup lang="ts">
// iPhones offer notifications only to pages on the home screen.
const { state } = usePhone()
const can = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window
const apple = /iPhone|iPad/.test(navigator.userAgent), installed = matchMedia('(display-mode: standalone)').matches
const on = ref(false), busy = ref(false), error = ref(''), hidden = ref(localStorage.getItem('no-notify') === '1')
async function subscribe() {
  const reg = await navigator.serviceWorker.register('/sw.js')
  await navigator.serviceWorker.ready
  const s = await reg.pushManager.getSubscription() || await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: state.value!.push })
  await call('push', { endpoint: s.endpoint })
  on.value = true
}
onMounted(() => { if (can && Notification.permission === 'granted') subscribe().catch((e) => { error.value = (e as Error).message }) })
async function ask() {
  busy.value = true
  error.value = ''
  try {
    if (await Notification.requestPermission() !== 'granted') throw new Error('Notifications are switched off for this page in the settings of the phone.')
    await subscribe()
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
function hide() { hidden.value = true; localStorage.setItem('no-notify', '1') }
</script>

<template>
  <aside v-if="!on && !hidden && (can || (apple && !installed))" class="mt-4 rounded-2xl bg-primary/8 ring ring-primary/20 p-4 flex gap-3">
    <UIcon name="i-lucide-bell" class="size-5 text-primary mt-0.5 shrink-0" />
    <div class="flex-1 text-sm">
      <p class="font-medium">Know when someone asks</p>
      <p class="text-muted mt-0.5">{{ can ? 'The message says only that something waits, never what.' : 'Tap Share, then Add to Home Screen, and open Lockdown from there.' }}</p>
      <p v-if="error" role="alert" class="text-error mt-1">{{ error }}</p>
      <UButton v-if="can" class="mt-3" size="sm" :loading="busy" @click="ask">Turn on notifications</UButton>
    </div>
    <UButton icon="i-lucide-x" color="neutral" variant="ghost" size="sm" aria-label="Hide" class="self-start" @click="hide" />
  </aside>
</template>
