<script setup lang="ts">
import type { Pending } from '~/utils/types'

const { net, now } = useNet()
const api = useApi()
const toast = useToast()
const tab = ref('open')
const all = computed(() => bundle(net.value.requests))
const waiting = computed(() => all.value.filter(x => (x.steps || [x.r]).some(isWaiting) && now.value - Date.parse(x.r.created) < 864e5))
const done = computed(() => all.value.filter(x => !waiting.value.includes(x)))
const shown = computed(() => tab.value === 'open' ? waiting.value : done.value)
const look = ref<Pending>(), busy = ref(false), error = ref('')
async function cosign() {
  busy.value = true
  error.value = ''
  try {
    const r = await api.post<{ have: number, need: number }>('admin/cosign', { kind: look.value!.kind, id: look.value!.id, hash: look.value!.hash })
    toast.add({ title: r.have >= r.need ? 'Signed, the change is in force' : `Signed, ${r.have} of ${r.need}`, color: 'success', icon: 'i-lucide-pen-line' })
    look.value = undefined
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
</script>

<template>
  <div>
    <PageHead title="Approvals" text="You see the exact call or access before you sign. Nobody can approve their own request." />
    <Panel v-if="net.pending.length" title="Changes to the network that need more admin signatures" flush class="mb-4">
      <div class="divide-y divide-default border-t border-default">
        <div v-for="p in net.pending" :key="p.kind + p.id" class="px-4 lg:px-5 py-4 flex flex-wrap items-center gap-3">
          <UIcon name="i-lucide-pen-line" class="size-5 text-warning" />
          <div class="flex-1 min-w-48"><p class="font-medium">{{ p.title }}</p><p class="text-xs text-muted">{{ ago(p.created, now) }}, signed by {{ p.signers.join(', ') }}, {{ p.signers.length }} of {{ p.need }}</p></div>
          <UButton size="sm" variant="subtle" @click="look = p; error = ''">{{ p.mine || !net.admin.present ? 'View' : 'Review and sign' }}</UButton>
        </div>
      </div>
    </Panel>
    <Panel flush>
      <div class="px-4 lg:px-5 pt-3"><UTabs v-model="tab" size="sm" variant="link" :content="false" :items="[{ label: 'Waiting', value: 'open', badge: waiting.length || undefined }, { label: 'Decided', value: 'done' }]" /></div>
      <div v-if="shown.length" class="divide-y divide-default"><RequestCard v-for="x in shown.slice(0, 100)" :key="x.r.id" :r="x.r" :steps="x.steps" /></div>
      <Nothing v-else icon="i-lucide-inbox" :title="tab === 'open' ? 'Nothing is waiting' : 'No decisions yet'" :text="tab === 'open' ? 'New requests from people and AI agents appear here at once.' : ''" />
    </Panel>
    <UModal :open="!!look" :title="look?.title" description="Compare before you sign. Your signature is added on this device." :ui="{ content: 'max-w-3xl' }" @update:open="v => { if (!v) look = undefined }">
      <template #body><UAlert v-if="look?.unseen" color="warning" variant="subtle" icon="i-lucide-triangle-alert" class="mb-3" title="This change has parts that can't be shown here" description="Another version of Lockdown may have made it. Ask who signed it, and don't sign before you know what it does." /><DiffView v-if="look" :before="look.before || ''" :after="look.after || ''" /><p v-if="error" role="alert" class="text-sm text-error mt-3">{{ error }}</p></template>
      <template #footer>
        <p v-if="look?.mine" class="text-sm text-muted mr-auto">You already signed this.</p>
        <UButton color="neutral" variant="ghost" @click="look = undefined">Close</UButton>
        <UButton v-if="net.admin.present && !look?.mine" icon="i-lucide-pen-line" :loading="busy" @click="cosign">Sign</UButton>
      </template>
    </UModal>
  </div>
</template>
