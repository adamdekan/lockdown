<script setup lang="ts">
import type { NetNode } from '~/utils/types'

const agent = defineModel<NetNode | undefined>()
const { net } = useNet()
const api = useApi()
const toast = useToast()
const f = reactive({ purpose: '', resources: [] as string[], minutes: 60, passphrase: '' })
const error = ref(''), busy = ref(false)
watch(agent, () => { Object.assign(f, { purpose: '', resources: [], minutes: 60, passphrase: '' }); error.value = '' })
const list = computed(() => (net.value.policy?.resources || []).map(r => ({ r, mine: net.value.access.some(a => a.resource === r.name) })))
async function go() {
  busy.value = true
  error.value = ''
  try {
    await api.post('task', { agent: agent.value!.name, reason: f.purpose, resources: f.resources, minutes: f.minutes, passphrase: f.passphrase })
    toast.add({ title: `${agent.value!.name} may start`, color: 'success', icon: 'i-lucide-play' })
    agent.value = undefined
  } catch (e) { error.value = (e as Error).message } finally { busy.value = false; f.passphrase = '' }
}
</script>

<template>
  <UModal :open="!!agent" :title="'Give ' + agent?.name + ' a task'" description="Without a task the agent can do nothing. It never gets more than you have yourself." @update:open="v => { if (!v) agent = undefined }">
    <template #body>
      <form id="task" class="space-y-4" @submit.prevent="go">
        <UFormField label="Purpose" name="purpose" description="Written into every log entry of this task" required><UInput v-model="f.purpose" required autofocus placeholder="Look into ticket 4711" /></UFormField>
        <fieldset>
          <legend class="text-sm font-medium mb-2">Resources it may use</legend>
          <div class="rounded-lg ring ring-default divide-y divide-default max-h-56 overflow-y-auto">
            <label v-for="x in list" :key="x.r.name" class="flex items-center gap-3 px-3 py-2.5 text-sm" :class="x.mine ? 'cursor-pointer hover:bg-muted' : 'opacity-50'">
              <input v-model="f.resources" type="checkbox" :value="x.r.name" :disabled="!x.mine" class="size-4 accent-primary"><UIcon :name="kindIcon[x.r.type]!" class="size-4 text-muted" /><span class="flex-1">{{ x.r.name }}</span><span class="text-xs text-muted">{{ x.mine ? kindName[x.r.type] : 'not yours to give' }}</span>
            </label>
          </div>
        </fieldset>
        <UFormField label="Ends after" name="for"><USelect v-model="f.minutes" :items="[{ label: '15 minutes', value: 15 }, { label: '1 hour', value: 60 }, { label: '4 hours', value: 240 }, { label: '8 hours', value: 480 }, { label: '24 hours', value: 1440 }]" /></UFormField>
        <UFormField label="Approval passphrase" name="passphrase" description="The task is signed with your key on this device."><UInput v-model="f.passphrase" type="password" required autocomplete="off" /></UFormField>
        <TouchHint />
        <p v-if="error" role="alert" class="text-sm text-error">{{ error }}</p>
      </form>
    </template>
    <template #footer><UButton color="neutral" variant="ghost" @click="agent = undefined">Cancel</UButton><UButton type="submit" form="task" icon="i-lucide-play" :loading="busy">Sign and start</UButton></template>
  </UModal>
</template>
