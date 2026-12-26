<script setup lang="ts">
const { net, now } = useNet()
const color = useColorMode()
const me = computed(() => net.value.nodes.find(n => n.self))
const keys = computed(() => [
  { t: 'Approval key', d: 'Signs approvals and tasks. Asked for each time.', s: net.value.self.no_node ? 'not on this device' : 'on this device, locked with your passphrase' },
  { t: 'Admin key', d: 'Signs policies, invitations and removals.', s: !net.value.admin.present ? 'not on this device' : net.value.admin.until ? 'open, ' + left(net.value.admin.until, now.value) : 'on this device, locked' },
  { t: 'Auditor key', d: 'Opens session recordings.', s: !net.value.auditor.present ? 'not on this device' : net.value.auditor.until ? 'open, ' + left(net.value.auditor.until, now.value) : 'on this device, locked' }
])
</script>

<template>
  <div class="grid lg:grid-cols-2 gap-4 items-start">
    <Panel title="Identity"><dl class="text-sm divide-y divide-default -my-2.5">
      <div v-for="[k, v] in ([['Signed in as', net.self.principal], ['Device', net.self.device], ['Groups', net.self.groups.join(', ') || 'none'], ['Mesh address', me?.ip4], ['Identity ends', me ? day(me.not_after) : ''], ['Network', net.net], ['Network fingerprint', net.net_id], ['Version', net.version]] as [string, string | undefined][]).filter(x => x[1])" :key="k" class="py-2.5 grid grid-cols-[9rem_1fr] gap-3"><dt class="text-muted">{{ k }}</dt><dd class="break-all min-w-0">{{ v }}</dd></div>
      <div v-if="net.policy?.oidc" class="py-2.5 grid grid-cols-[9rem_1fr] gap-3 items-center"><dt class="text-muted">Single sign-on</dt><dd class="flex items-center gap-3"><span v-if="net.self.sso">{{ ago(net.self.sso_at, now) }}</span><SignOn /></dd></div></dl></Panel>
    <div class="space-y-4">
      <Panel title="Keys" text="No key leaves this device, and no web server has one"><ul class="divide-y divide-default -my-3"><li v-for="k in keys" :key="k.t" class="py-3 text-sm flex gap-3"><UIcon name="i-lucide-key-round" class="size-5 text-muted mt-0.5" /><div><p class="font-medium">{{ k.t }}</p><p class="text-muted">{{ k.d }}</p><p class="mt-0.5">{{ k.s }}</p></div></li></ul></Panel>
      <SecurityKeys v-if="!net.self.no_node" />
      <Panel title="Appearance"><div class="flex gap-2"><UButton v-for="m in [['system', 'As the device', 'i-lucide-monitor'], ['light', 'Light', 'i-lucide-sun'], ['dark', 'Dark', 'i-lucide-moon']]" :key="m[0]" :icon="m[2]" :color="color.preference === m[0] ? 'primary' : 'neutral'" variant="subtle" :aria-pressed="color.preference === m[0]" @click="color.preference = m[0]!">{{ m[1] }}</UButton></div></Panel>
    </div>
  </div>
</template>
