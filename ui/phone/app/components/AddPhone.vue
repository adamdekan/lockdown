<script setup lang="ts">
// The computer shows a code with a one-time ticket. This phone makes a passkey
// and hands over the public half. The owner then signs it at the computer.
const p = defineProps<{ ticket: string }>()
const emit = defineEmits<{ done: [] }>()
const busy = ref(false), error = ref(''), code = ref('')
const made = ref<{ id: string, key: string }>()
async function add() {
  busy.value = true
  error.value = ''
  try {
    made.value ||= await credential(location.hostname, 'Lockdown approvals', [], 'required')
    await call('join', { join: p.ticket, ...made.value })
    code.value = await keyCode(made.value.key)
  } catch (e) { error.value = explain(e) } finally { busy.value = false }
}
</script>

<template>
  <main class="min-h-full flex flex-col justify-center px-6 py-10 gap-6 max-w-md mx-auto">
    <Mark class="size-14" />
    <template v-if="!code">
      <div><h1 class="text-2xl font-semibold">Approve with this phone</h1><p class="mt-2 text-muted">It gets a passkey for this page. The passkey signs your decisions after it has seen your face or finger.</p></div>
      <p v-if="error" role="alert" class="text-error">{{ error }}</p>
      <UButton size="xl" block icon="i-lucide-scan-face" :loading="busy" @click="add">Create passkey</UButton>
    </template>
    <template v-else>
      <div><h1 class="text-2xl font-semibold">Compare this code</h1><p class="mt-2 text-muted">Your computer must show the same one. If it doesn't, stop there: someone else has used your code.</p></div>
      <p class="mono text-3xl text-center rounded-xl bg-default ring ring-default py-6" data-code>{{ code }}</p>
      <p class="text-muted">Then sign it at your computer. This phone can approve as soon as an admin has accepted it.</p>
      <UButton size="xl" block variant="subtle" @click="emit('done')">Done</UButton>
    </template>
  </main>
</template>
