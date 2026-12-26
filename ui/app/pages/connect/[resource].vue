<script setup lang="ts">
const { net } = useNet()
const name = String(useRoute().params.resource)
const a = computed(() => net.value.access.find(x => x.resource === name))
</script>

<template>
  <div>
    <template v-if="a">
      <PageHead :title="a.resource" :text="a.type === 'ssh' ? 'The gateway signs in to the target. The session is recorded and ends as soon as your access does.' : isDesk(a.type) ? 'The gateway signs in to the desktop. The screen is recorded, and the session ends as soon as your access does.' : a.type === 'kubernetes' ? 'Your name is in the audit log of the cluster. Shells are recorded, and every call is in the signed log.' : `Database ${a.database}. Each run is a recorded session with its own one-time account.`" back="/access"><template #lead><Kind :kind="a.type" /></template></PageHead>
      <SshTerminal v-if="a.type === 'ssh'" :a="a" /><DesktopView v-else-if="isDesk(a.type)" :a="a" /><KubeBench v-else-if="a.type === 'kubernetes'" :a="a" /><SqlBench v-else-if="isDb(a.type)" :a="a" />
      <Panel v-else><Nothing icon="i-lucide-cable" title="Use a local port for this resource"><UButton to="/access">My access</UButton></Nothing></Panel>
    </template>
    <Panel v-else><Nothing icon="i-lucide-key-round" title="You have no access to this resource"><UButton to="/access" variant="subtle">My access</UButton></Nothing></Panel>
  </div>
</template>
