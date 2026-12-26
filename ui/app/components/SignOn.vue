<script setup lang="ts">
const { net } = useNet()
const api = useApi()
const toast = useToast()
const busy = ref(false)
async function go() {
  busy.value = true
  const w = window.open('about:blank', '_blank')
  try {
    const r = await api.post<{ url: string }>('login')
    if (w) { w.opener = null; w.location.href = r.url } else location.href = r.url
  } catch (e) {
    w?.close()
    toast.add({ title: 'Sign-on could not start', description: (e as Error).message, color: 'error' })
  } finally { busy.value = false }
}
watch(() => net.value.login_error, (e) => { if (e) toast.add({ title: 'Sign-on failed', description: e, color: 'error' }) })
</script>

<template><UButton size="sm" variant="subtle" icon="i-lucide-log-in" :loading="busy" @click="go">Sign in</UButton></template>
