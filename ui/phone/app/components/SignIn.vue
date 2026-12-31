<script setup lang="ts">
const { load } = usePhone()
const busy = ref(false), error = ref('')
let ready: Promise<{ challenge: string, nonce: string }> | undefined, at = 0
// Fetched ahead, because Safari wants the passkey right after the tap.
function prepare() { at = Date.now(); ready = call<{ challenge: string, nonce: string }>('login/start', {}); ready.catch(() => {}) }
onMounted(prepare)
async function go() {
  busy.value = true
  error.value = ''
  try {
    if (Date.now() - at > 90e3) prepare()
    const { challenge, nonce } = await ready!
    const a = await assertion(challenge, location.hostname)
    await call('login', { challenge, nonce, ...a })
    await load()
  } catch (e) { error.value = explain(e) } finally { busy.value = false; prepare() }
}
</script>

<template>
  <main class="min-h-full flex flex-col justify-center px-6 py-10 gap-6 max-w-md mx-auto">
    <Mark class="size-14" />
    <div><h1 class="text-2xl font-semibold">Lockdown approvals</h1><p class="mt-2 text-muted">Decide on requests for access, and stop your AI agents.</p></div>
    <p v-if="error" role="alert" class="text-error">{{ error }}</p>
    <UButton size="xl" block icon="i-lucide-scan-face" :loading="busy" @click="go">Sign in with passkey</UButton>
    <p class="text-sm text-muted">First time? Open Settings in the console on your computer and choose Add phone.</p>
  </main>
</template>
