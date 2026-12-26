<script setup lang="ts">
import type { Req } from '~/composables/usePhone'

const r = defineModel<Req | undefined>()
const { load, now } = usePhone()
const toast = useToast()
const busy = ref(''), error = ref('')
type Offer = { challenge: string, key: string }
let yes: Promise<Offer> | undefined, no: Promise<Offer> | undefined, at = 0
function prepare() {
  if (!r.value) return
  at = Date.now()
  const get = (approve: boolean) => { const p = call<Offer>('decide', { id: r.value!.id, approve, plan: !!r.value!.steps }); p.catch(() => {}); return p }
  no = get(false)
  yes = r.value.readable ? get(true) : undefined
}
const open = computed({ get: () => !!r.value, set: (v) => { if (!v && !busy.value) r.value = undefined } })
watch(() => r.value?.id, () => { error.value = ''; if (r.value?.state === 'waiting' && !r.value.mine) prepare() })
async function go(approve: boolean) {
  busy.value = approve ? 'yes' : 'no'
  error.value = ''
  try {
    if (Date.now() - at > 90e3) prepare()
    await signWith(await (approve ? yes : no)!)
    toast.add({ title: approve ? 'Approved' : 'Denied', icon: approve ? 'i-lucide-check' : 'i-lucide-x', color: approve ? 'success' : 'neutral' })
    r.value = undefined
    await load()
  } catch (e) { error.value = explain(e); prepare() } finally { busy.value = '' }
}
const window = computed(() => { const m = Math.round((r.value?.window || 0) / 60); return m >= 60 && m % 60 === 0 ? plural(m / 60, 'hour') : plural(m, 'minute') })
</script>

<template>
  <UDrawer v-model:open="open" :title="r ? r.steps ? r.title : `${actionName(r.action)} on ${r.resource}` : ''" :description="r?.who" :dismissible="!busy" :ui="{ content: 'max-h-[92dvh]', footer: 'bottom' }">
    <template #body>
      <div v-if="r" class="space-y-4">
        <dl class="text-sm rounded-xl bg-muted divide-y divide-default px-4">
          <div v-if="r.reason" class="py-2.5"><dt class="text-muted">Reason</dt><dd class="font-medium break-words">{{ r.reason }}</dd></div>
          <div v-if="r.agent" class="py-2.5 flex gap-4"><dt class="text-muted w-24 shrink-0">Answers to</dt><dd class="font-medium break-all">{{ r.user }}</dd></div>
          <div class="py-2.5 flex gap-4"><dt class="text-muted w-24 shrink-0">Allows</dt><dd class="font-medium">{{ r.steps ? 'exactly these calls, each once and in this order' : r.exact ? 'exactly this call, once' : 'as often as needed for ' + window }}</dd></div>
          <div class="py-2.5 flex gap-4"><dt class="text-muted w-24 shrink-0">Asked</dt><dd class="font-medium">{{ ago(r.created, now) }}</dd></div>
        </dl>
        <ol v-if="r.steps" class="rounded-xl bg-muted divide-y divide-default px-4" aria-label="Steps of the plan"><li v-for="s in r.steps" :key="s.id" class="py-3"><p class="text-sm font-medium">{{ s.step }}. {{ actionName(s.action) }} on {{ s.resource }}</p><pre class="mono text-[13px] whitespace-pre-wrap break-all mt-1">{{ s.summary }}</pre></li></ol>
        <pre v-else-if="r.exact && r.summary" class="mono text-[13px] rounded-xl bg-muted p-4 whitespace-pre-wrap break-all max-h-[38dvh] overflow-auto" tabindex="0" aria-label="The exact call">{{ r.summary }}</pre>
        <p v-if="!r.readable" class="text-sm text-warning">{{ r.steps && r.steps.length < r.of! ? 'Some steps are out of reach of this page' : "This gateway can't read the details" }}, so this one can only be approved at your computer.</p>
        <p v-if="error" role="alert" class="text-error">{{ error }}</p>
      </div>
    </template>
    <template v-if="r?.state === 'waiting' && !r.mine" #footer>
      <div class="grid grid-cols-2 gap-3 w-full">
        <UButton size="xl" block color="neutral" variant="subtle" :loading="busy === 'no'" :disabled="!!busy" @click="go(false)">Deny</UButton>
        <UButton size="xl" block icon="i-lucide-scan-face" :loading="busy === 'yes'" :disabled="!!busy || !r.readable" @click="go(true)">Approve</UButton>
      </div>
    </template>
  </UDrawer>
</template>
