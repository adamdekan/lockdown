<script setup lang="ts">
import type { NetNode } from '~/utils/types'

const { net, now } = useNet()
const revoke = useRevoke()
const inviting = ref(false), tasking = ref<NetNode>(), dead = ref(false)
const agents = computed(() => net.value.nodes.filter(n => n.kind === 'agent' && (dead.value || !n.dead)).sort((a, b) => Number(!!a.dead) - Number(!!b.dead) || a.name.localeCompare(b.name)))
const gone = computed(() => net.value.nodes.filter(n => n.kind === 'agent' && n.dead).length)
const task = (n: NetNode) => n.dead ? undefined : net.value.tasks.find(t => t.agent === n.name && Date.parse(t.not_after) > now.value)
const part = (t: { created: string, not_after: string }) => Math.max(0, Math.min(100, (Date.parse(t.not_after) - now.value) / (Date.parse(t.not_after) - Date.parse(t.created)) * 100))
</script>

<template>
  <div>
    <PageHead title="AI agents" text="Each agent has its own identity and a person who answers for it. It acts only while a signed task runs, and never sees a credential.">
      <UButton v-if="net.admin.present" icon="i-lucide-plus" @click="inviting = true">Add agent</UButton>
    </PageHead>
    <div class="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
      <article v-for="n in agents" :key="n.id" class="rounded-lg bg-default ring ring-default flex flex-col" :class="n.dead && 'opacity-70'" :aria-label="n.name">
        <div class="p-4 flex items-start gap-3">
          <Kind kind="agent" :off="!!n.dead" />
          <div class="min-w-0 flex-1"><h2 class="font-semibold truncate"><NuxtLink :to="'/agents/' + n.name" class="hover:underline">{{ n.name }}</NuxtLink></h2><p class="text-xs text-muted truncate">answers to {{ n.user }}</p></div>
          <UBadge v-if="n.dead" color="error" variant="subtle">{{ n.dead.startsWith('revoked') ? 'Stopped' : 'Expired' }}</UBadge>
          <UBadge v-else-if="task(n)" color="success" variant="subtle">Working</UBadge>
          <UBadge v-else color="neutral" variant="subtle">No task</UBadge>
        </div>
        <div class="px-4 pb-4 flex-1 text-sm">
          <template v-if="task(n)">
            <p class="font-medium">{{ task(n)!.purpose }}</p>
            <div class="flex flex-wrap gap-1.5 mt-2"><UBadge v-for="r in task(n)!.resources" :key="r" color="neutral" variant="soft" size="sm">{{ r }}</UBadge></div>
            <div class="h-1 rounded-full bg-elevated mt-3"><div class="h-1 rounded-full bg-success" :style="{ width: part(task(n)!) + '%' }" /></div>
            <p class="text-xs text-muted mt-1.5 num">{{ left(task(n)!.not_after, now) }}</p>
          </template>
          <p v-else-if="n.dead" class="text-muted">{{ n.dead }}</p>
          <p v-else class="text-muted">It can do nothing until {{ n.mine ? 'you give' : 'its sponsor gives' }} it a task.</p>
        </div>
        <div v-if="!n.dead" class="border-t border-default p-3 flex gap-2">
          <UButton v-if="n.mine && !task(n)" size="sm" variant="subtle" icon="i-lucide-play" class="flex-1 justify-center" @click="tasking = n">Give a task</UButton>
          <UButton v-else-if="task(n) && (n.mine || net.admin.present)" size="sm" color="neutral" variant="subtle" icon="i-lucide-square" class="flex-1 justify-center" @click="revoke.task(task(n)!)">End task</UButton>
          <UButton :to="'/agents/' + n.name" size="sm" color="neutral" variant="subtle" class="flex-1 justify-center">Details</UButton>
          <UButton v-if="n.mine || net.admin.present" size="sm" color="error" variant="subtle" icon="i-lucide-octagon-x" :aria-label="'Stop ' + n.name" @click="revoke.node(n)">Stop</UButton>
        </div>
      </article>
    </div>
    <Panel v-if="!agents.length"><Nothing icon="i-lucide-bot" title="No agents yet" text="An agent joins with a one-time token and then reaches resources over MCP, SSH, SQL or HTTP." /></Panel>
    <UButton v-if="gone" class="mt-4" color="neutral" variant="link" @click="dead = !dead">{{ dead ? 'Hide' : 'Show' }} {{ plural(gone, 'stopped agent') }}</UButton>
    <TaskDialog v-model="tasking" />
    <InviteDialog v-model:open="inviting" kind="agent" />
  </div>
</template>
