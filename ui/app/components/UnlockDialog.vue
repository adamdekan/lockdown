<script setup lang="ts">
const u = useUnlock()
const passphrase = ref(''), error = ref(''), busy = ref(false)
const open = computed({ get: () => !!u.kind.value, set: (v) => { if (!v) u.finish(false) } })
watch(open, () => { passphrase.value = ''; error.value = '' })
async function go() {
  busy.value = true
  error.value = ''
  try { await u.open(passphrase.value) } catch (e) { error.value = (e as Error).message } finally { busy.value = false; passphrase.value = '' }
}
</script>

<template>
  <!-- It can open from within another dialog, so it lies above them. -->
  <UModal v-model:open="open" :ui="{ overlay: 'z-60', content: 'z-60' }" :title="u.kind.value === 'auditor' ? 'Unlock the auditor key' : 'Unlock the admin key'" :description="u.kind.value === 'auditor' ? 'Recordings are encrypted. Only this key opens them, on this device.' : 'Changes to the network are signed with this key, on this device.'">
    <template #body>
      <form id="unlock" class="space-y-4" @submit.prevent="go">
        <UFormField :label="u.kind.value === 'auditor' ? 'Auditor passphrase' : 'Admin passphrase'" name="unlock"><UInput v-model="passphrase" type="password" required autofocus autocomplete="off" @input="error = ''" /></UFormField>
        <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
        <p class="text-sm text-muted">The key stays in this device's memory and locks itself ten minutes after the last use.</p>
      </form>
    </template>
    <template #footer>
      <UButton color="neutral" variant="ghost" @click="open = false">Cancel</UButton>
      <UButton type="submit" form="unlock" icon="i-lucide-lock-open" :loading="busy">Unlock</UButton>
    </template>
  </UModal>
</template>
