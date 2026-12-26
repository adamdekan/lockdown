<script setup lang="ts">
const { ask } = useSign()
const toast = useToast()
const reason = ref(''), passphrase = ref(''), error = ref(''), busy = ref(false)
const open = computed({ get: () => !!ask.value, set: (v) => { if (!v && !busy.value) ask.value = undefined } })
watch(ask, () => { reason.value = ''; passphrase.value = ''; error.value = '' })
async function go() {
  const a = ask.value
  if (!a || busy.value) return
  busy.value = true
  error.value = ''
  try {
    await a.run({ reason: reason.value, passphrase: passphrase.value })
    ask.value = undefined
    if (a.done) toast.add({ title: a.done, icon: 'i-lucide-check', color: 'success' })
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false; passphrase.value = '' }
}
</script>

<template>
  <UModal v-model:open="open" :title="ask?.title" :description="ask?.text" :dismissible="!busy">
    <template #body>
      <form v-if="ask" id="sign" class="space-y-4" @submit.prevent="go">
        <dl v-if="ask.facts?.length" class="rounded-lg bg-muted px-4 py-2 text-sm divide-y divide-default">
          <div v-for="[k, v] in ask.facts" :key="k" class="flex gap-4 py-2"><dt class="w-28 shrink-0 text-muted">{{ k }}</dt><dd class="min-w-0 break-words font-medium">{{ v }}</dd></div>
        </dl>
        <pre v-if="ask.code" class="mono text-xs rounded-lg bg-muted p-3 max-h-52 overflow-auto whitespace-pre-wrap break-words">{{ ask.code }}</pre>
        <UFormField v-if="ask.field" :label="ask.field.label" name="reason" :required="ask.field.required"><UInput v-model="reason" @input="error = ''" :placeholder="ask.field.placeholder" :required="ask.field.required" autocomplete="off" autofocus /></UFormField>
        <UFormField v-if="ask.passphrase" label="Approval passphrase" name="passphrase" description="Opens your signing key on this device for this one signature."><UInput v-model="passphrase" type="password" required autocomplete="off" @input="error = ''" :autofocus="!ask.field" /></UFormField>
        <TouchHint />
        <p v-if="error" role="alert" class="text-sm text-error flex gap-2"><UIcon name="i-lucide-circle-alert" class="size-4 mt-0.5 shrink-0" />{{ error }}</p>
      </form>
    </template>
    <template #footer>
      <UButton color="neutral" variant="ghost" :disabled="busy" @click="open = false">Cancel</UButton>
      <UButton type="submit" form="sign" :color="ask?.danger ? 'error' : 'primary'" :loading="busy">{{ ask?.button }}</UButton>
    </template>
  </UModal>
</template>
