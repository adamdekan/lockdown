<script setup lang="ts">
const p = defineProps<{ failure?: { text: string, status: number, locked?: string } }>()
const unlock = useUnlock()
const { retry } = useNet()
async function open() { if (await unlock.ask('admin')) retry() }
</script>

<template>
  <main class="min-h-full grid place-items-center p-6">
    <div class="max-w-md w-full text-center space-y-4">
      <img src="/icon.svg" alt="" class="size-12 mx-auto">
      <template v-if="!p.failure">
        <p class="text-muted">Checking the signed state of your network…</p>
      </template>
      <template v-else-if="p.failure.locked">
        <h1 class="text-xl font-semibold">Unlock your admin key</h1>
        <p class="text-muted">This computer is not a device in the network. With the admin key you can still administer it.</p>
        <UButton size="lg" icon="i-lucide-key-round" @click="open">Unlock</UButton>
      </template>
      <template v-else>
        <h1 class="text-xl font-semibold">{{ p.failure.status === 401 ? 'This tab has no access' : 'No connection to this device' }}</h1>
        <p class="text-muted" role="alert">{{ p.failure.text }}</p>
        <UButton v-if="p.failure.status !== 401" variant="subtle" color="neutral" @click="retry">Try again</UButton>
      </template>
    </div>
  </main>
</template>
