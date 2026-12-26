<script setup lang="ts">
const { net } = useNet()
const name = String(useRoute().params.resource)
const a = computed(() => net.value.access.find(x => x.resource === name))
</script>

<template>
  <div>
    <template v-if="a">
      <PageHead :title="a.resource" :text="a.type === 'ssh' ? 'The gateway signs in to the target. The session is recorded and ends as soon as your access does.' : `Database ${a.database}. Each run is a recorded session with its own one-time account.`" back="/access"><template #lead><Kind :kind="a.type" /></template></PageHead>
      <SshTerminal v-if="a.type === 'ssh'" :a="a" /><SqlBench v-else-if="a.type === 'postgres'" :a="a" />
      <Panel v-else><Nothing icon="i-lucide-cable" title="Use a local port for this resource"><UButton to="/access">My access</UButton></Nothing></Panel>
    </template>
    <Panel v-else><Nothing icon="i-lucide-key-round" title="You have no access to this resource"><UButton to="/access" variant="subtle">My access</UButton></Nothing></Panel>
  </div>
</template>
