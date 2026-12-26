<script setup lang="ts">
import type { Check } from '~/utils/types'

const { net } = useNet()
const { doc, base, stale, reviewing, discard, rebase } = useDraft()
const api = useApi()
const toast = useToast()
const check = ref<Check>(), error = ref(''), busy = ref(false), tab = ref('impact')
watch(reviewing, async (v) => {
  if (!v) return
  check.value = undefined
  error.value = ''
  try { check.value = await api.post<Check>('policy/check', { doc: doc.value }) } catch (e) { error.value = (e as Error).message }
  tab.value = check.value?.impact.length ? 'impact' : 'text'
})
const more = computed(() => check.value?.impact.filter(i => i.more).length || 0)
const less = computed(() => (check.value?.impact.length || 0) - more.value)
async function publish() {
  busy.value = true
  error.value = ''
  try {
    const r = await api.post<{ epoch: number, need: number }>('admin/publish', { doc: doc.value, epoch: base.value })
    reviewing.value = false
    discard()
    toast.add(r.need ? { title: `Policy ${r.epoch} is waiting for ${plural(r.need, 'more signature')}`, icon: 'i-lucide-pen-line', color: 'warning' } : { title: `Policy ${r.epoch} is in force`, icon: 'i-lucide-check', color: 'success' })
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false }
}
</script>

<template>
  <UModal v-model:open="reviewing" title="Review and publish" description="Nothing changes until you sign. Every device checks the signature itself." :ui="{ content: 'max-w-3xl' }">
    <template #body>
      <div class="space-y-4">
        <UAlert v-if="stale" color="warning" variant="subtle" icon="i-lucide-triangle-alert" title="Someone published a newer policy" description="Your draft would undo their change. The comparison below is with the newest version." :actions="[{ label: 'Publish on top anyway', color: 'warning', onClick: rebase }]" />
        <p v-if="!check && !error" class="text-muted text-sm py-8 text-center">Checking rules, tests and who is affected…</p>
        <template v-if="check">
          <UAlert v-if="check.error" color="error" variant="subtle" icon="i-lucide-circle-x" title="This policy can't be published" :description="check.error" :ui="{ description: 'whitespace-pre-wrap break-words mono text-xs' }" />
          <div v-else class="grid grid-cols-3 gap-2 text-center">
            <div class="rounded-lg bg-muted p-3"><p class="text-xl font-semibold num">{{ more }}</p><p class="text-xs text-muted">rights gained or eased</p></div>
            <div class="rounded-lg bg-muted p-3"><p class="text-xl font-semibold num">{{ less }}</p><p class="text-xs text-muted">rights lost or tightened</p></div>
            <div class="rounded-lg bg-muted p-3"><p class="text-xl font-semibold num">{{ check.tests }}</p><p class="text-xs text-muted">{{ check.tests === 1 ? 'test passes' : 'tests pass' }}</p></div>
          </div>
          <UTabs v-model="tab" :items="[{ label: 'Who is affected', value: 'impact' }, { label: 'What changes', value: 'text' }]" :content="false" size="sm" />
          <div v-if="tab === 'impact'" class="rounded-lg ring ring-default max-h-80 overflow-y-auto">
            <table v-if="check.impact.length" class="grid-table">
              <thead><tr><th>Who</th><th>What</th><th>Before</th><th>After</th></tr></thead>
              <tbody>
                <tr v-for="(i, k) in check.impact" :key="k">
                  <td data-lead class="break-all md:whitespace-nowrap"><UIcon :name="i.more ? 'i-lucide-arrow-up-right' : 'i-lucide-arrow-down-right'" class="size-4 mr-1.5 align-text-bottom" :class="i.more ? 'text-warning' : 'text-muted'" />{{ i.who }}</td>
                  <td data-label="What">{{ i.what }}, {{ actionName(i.action.split(' as ')[0]!) }}{{ i.action.includes(' as ') ? ' as ' + i.action.split(' as ')[1] : '' }}</td>
                  <td data-label="Before"><Outcome :value="i.before" /></td>
                  <td data-label="After"><Outcome :value="i.after" /></td>
                </tr>
              </tbody>
            </table>
            <p v-else class="p-6 text-sm text-muted text-center">Nobody gains or loses access to a resource or secret. A change inside a limit, such as another command or path, shows only under What changes.</p>
          </div>
          <DiffView v-else :before="check.base" :after="check.yaml || ''" />
        </template>
        <p v-if="error" role="alert" class="text-sm text-error whitespace-pre-wrap">{{ error }}</p>
      </div>
    </template>
    <template #footer>
      <p v-if="!net.admin.present" class="text-sm text-muted mr-auto">There is no admin key on this device.</p>
      <p v-else-if="net.authority.threshold > 1" class="text-sm text-muted mr-auto">Needs {{ net.authority.threshold }} admin signatures.</p>
      <UButton color="neutral" variant="ghost" @click="reviewing = false">Keep editing</UButton>
      <UButton icon="i-lucide-pen-line" :loading="busy" :disabled="!check || !!check.error || !net.admin.present || stale" @click="publish">Sign and publish</UButton>
    </template>
  </UModal>
</template>
