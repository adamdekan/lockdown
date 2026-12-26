<script setup lang="ts">
import type { Agent } from '~/composables/usePhone'

const { state, now, load } = usePhone()
const toast = useToast()
const pick = ref<Agent>(), busy = ref(false), error = ref('')
const open = computed({ get: () => !!pick.value, set: (v) => { if (!v && !busy.value) pick.value = undefined } })
let offer: Promise<{ challenge: string, key: string }> | undefined
function prepare() { offer = call('stop', { agent: pick.value!.name }); offer.catch(() => {}) }
function ask(a: Agent) { pick.value = a; error.value = ''; prepare() }
async function stop() {
  busy.value = true
  error.value = ''
  try {
    await signWith(await offer!)
    toast.add({ title: pick.value!.name + ' is stopped', icon: 'i-lucide-octagon-x', color: 'success' })
    pick.value = undefined
    await load()
  } catch (e) { error.value = explain(e); prepare() } finally { busy.value = false }
}
</script>

<template>
  <section>
    <h1 class="text-2xl font-semibold px-1">AI agents</h1>
    <p class="text-sm text-muted px-1 mt-1">Agents that answer to you.</p>
    <ul v-if="state!.agents.length" class="mt-4 rounded-2xl bg-default ring ring-default divide-y divide-default">
      <li v-for="a in state!.agents" :key="a.name" class="p-4 flex items-center gap-3">
        <span class="grid place-items-center size-10 rounded-xl shrink-0" :class="a.until ? 'bg-primary/10 text-primary' : 'bg-elevated text-muted'"><UIcon name="i-lucide-bot" class="size-5" /></span>
        <div class="min-w-0 flex-1"><p class="font-semibold truncate">{{ a.name }}</p><p class="text-sm text-muted line-clamp-2">{{ a.until ? `${a.purpose}, ${left(a.until, now)}` : 'No task, so it can do nothing' }}</p></div>
        <UButton color="error" variant="subtle" size="lg" @click="ask(a)">Stop</UButton>
      </li>
    </ul>
    <p v-else class="mt-10 text-center text-muted">You have no agents.</p>
    <UDrawer v-model:open="open" :title="`Stop ${pick?.name}?`" description="It loses all access at once and for good. To use it again, it needs a new invitation." :dismissible="!busy" :ui="{ footer: 'bottom' }">
      <template #body><p v-if="error" role="alert" class="text-error">{{ error }}</p></template>
      <template #footer><UButton size="xl" block color="error" icon="i-lucide-scan-face" :loading="busy" @click="stop">Stop agent</UButton></template>
    </UDrawer>
  </section>
</template>
