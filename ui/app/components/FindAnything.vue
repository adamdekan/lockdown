<script setup lang="ts">
const open = defineModel<boolean>('open', { required: true })
const { net } = useNet()
const { groups } = useNav()
const router = useRouter()
const go = (to: string) => () => { open.value = false; router.push(to) }
const items = computed(() => [
  { id: 'pages', label: 'Pages', items: groups.value.flatMap(g => g.items).map(i => ({ label: i.label, icon: i.icon, onSelect: go(i.to) })) },
  { id: 'res', label: 'Resources', items: (net.value.policy?.resources || []).map(r => ({ label: r.name, suffix: kindName[r.type], icon: kindIcon[r.type], onSelect: go('/resources/' + r.name) })) },
  { id: 'dev', label: 'Devices and agents', items: net.value.nodes.filter(n => !n.dead).map(n => ({ label: n.name, suffix: n.user || kindName[n.kind], icon: kindIcon[n.kind], onSelect: go(n.kind === 'agent' ? '/agents/' + n.name : '/devices?name=' + n.name) })) },
  { id: 'ppl', label: 'People', items: [...new Set(Object.values(net.value.policy?.groups || {}).flat())].map(u => ({ label: u, icon: 'i-lucide-user', onSelect: go('/people?user=' + encodeURIComponent(u)) })) },
  { id: 'sec', label: 'Vault', items: net.value.secrets.map(s => ({ label: s.name, icon: 'i-lucide-lock-keyhole', onSelect: go('/vault') })) }
].filter(g => g.items.length))
</script>

<template>
  <UModal v-model:open="open" title="Search" :ui="{ content: 'max-w-xl' }">
    <template #content>
      <UCommandPalette :groups="items" :fuse="{ fuseOptions: { threshold: 0.15, ignoreLocation: true }, resultLimit: 20 }" placeholder="Search pages, resources, devices, people…" class="h-96" close @update:open="open = $event" />
    </template>
  </UModal>
</template>
