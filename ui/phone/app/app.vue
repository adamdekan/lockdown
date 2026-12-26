<script setup lang="ts">
import type { Req } from '~/composables/usePhone'

const { state, out, failure, load } = usePhone()
const ticket = ref(location.hash.match(/^#add=([\w-]{22,64})$/)?.[1] || '')
if (ticket.value) history.replaceState(null, '', '/')
const tab = ref<'requests' | 'agents'>('requests'), look = ref<Req>()
const all = computed<Req[]>(() => bundle(state.value?.requests || []).map(x => x.steps ? { ...x.r, steps: x.steps, state: x.steps.find(s => s.state === 'waiting' || s.state === 'denied')?.state || x.r.state, readable: x.steps.length === x.r.of && x.steps.every(s => s.readable), mine: x.steps.every(s => s.mine) } : x.r))
const waiting = computed(() => all.value.filter(r => r.state === 'waiting' && !r.mine))
const rest = computed(() => all.value.filter(r => !waiting.value.includes(r)).slice(0, 30))
let timer: ReturnType<typeof setTimeout>
async function loop() {
  if (!ticket.value && document.visibilityState === 'visible' && !out.value) await load()
  timer = setTimeout(loop, 3000)
}
const wake = () => { if (document.visibilityState === 'visible') { clearTimeout(timer); loop() } }
onMounted(() => { loop(); document.addEventListener('visibilitychange', wake) })
onUnmounted(() => { clearTimeout(timer); document.removeEventListener('visibilitychange', wake) })
async function leave() { await call('logout', {}).catch(() => {}); await load() }
</script>

<template>
  <UApp :toaster="{ position: 'bottom-center', duration: 2500, max: 1, progress: false, ui: { viewport: 'bottom-[calc(5rem+env(safe-area-inset-bottom))]' } }">
    <AddPhone v-if="ticket" :ticket="ticket" @done="ticket = ''; load()" />
    <SignIn v-else-if="out" />
    <div v-else-if="!state" class="h-full grid place-items-center p-8 text-center"><p v-if="failure" role="alert" class="text-muted">{{ failure }}</p><UIcon v-else name="i-lucide-loader-circle" class="size-6 animate-spin text-muted" /></div>
    <div v-else class="min-h-full flex flex-col max-w-xl mx-auto">
      <header class="top px-4 pb-2 flex items-center gap-3 sticky top-0 z-10 bg-(--page)/90 backdrop-blur"><Mark class="size-7" /><div class="flex-1 min-w-0 text-sm leading-tight"><p class="font-semibold">{{ state.net }}</p><p class="text-muted truncate">{{ state.user }}</p></div><UButton icon="i-lucide-log-out" color="neutral" variant="ghost" size="lg" aria-label="Sign out" @click="leave" /></header>
      <main class="flex-1 px-4 pt-2 pb-28">
        <p v-if="failure" role="alert" class="mb-3 rounded-xl bg-warning/10 text-warning text-sm px-4 py-2.5">{{ failure }}. Trying again.</p>
        <section v-if="tab === 'requests'">
          <h1 class="text-2xl font-semibold px-1">{{ waiting.length ? plural(waiting.length, 'request') + (waiting.length === 1 ? ' waits' : ' wait') : 'Nothing waits' }}</h1>
          <Notify />
          <ul v-if="waiting.length" class="mt-4 space-y-3" aria-label="Waiting"><li v-for="r in waiting" :key="r.id"><button class="w-full rounded-2xl bg-default ring ring-default p-4 active:bg-muted cursor-pointer" @click="look = r"><RequestItem :r="r" /></button></li></ul>
          <template v-if="rest.length"><h2 class="mt-8 mb-2 px-1 text-sm font-medium text-muted">Last 24 hours</h2><ul class="rounded-2xl bg-default ring ring-default divide-y divide-default" aria-label="Decided"><li v-for="r in rest" :key="r.id"><button class="w-full p-4 cursor-pointer" @click="look = r"><RequestItem :r="r" /></button></li></ul></template>
        </section>
        <Agents v-else />
      </main>
      <nav class="bottom fixed bottom-0 inset-x-0 bg-default border-t border-default z-10"><div class="max-w-xl mx-auto grid grid-cols-2 pt-1">
        <button v-for="[id, label, icon] in ([['requests', 'Requests', 'i-lucide-inbox'], ['agents', 'AI agents', 'i-lucide-bot']] as const)" :key="id" class="flex flex-col items-center gap-0.5 py-1.5 text-xs font-medium cursor-pointer" :class="tab === id ? 'text-primary' : 'text-muted'" :aria-current="tab === id ? 'page' : undefined" @click="tab = id">
          <span class="relative"><UIcon :name="icon" class="size-6" /><span v-if="id === 'requests' && waiting.length" class="absolute -top-1 -right-2.5 min-w-4 h-4 px-1 rounded-full bg-(--ui-warning) text-inverted text-[10px] leading-4 text-center num">{{ waiting.length }}</span></span>{{ label }}
        </button>
      </div></nav>
      <Decision v-model="look" />
    </div>
  </UApp>
</template>
