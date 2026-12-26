<script setup lang="ts">
const { net } = useNet()
const { doc } = useDraft()
const q = ref(''), adding = ref(false)
const rows = computed(() => (doc.value.resources || []).filter(r => [r.name, r.type, r.upstream, r.gateway, ...(r.tags || [])].join(' ').toLowerCase().includes(q.value.toLowerCase())))
const fresh = (n: string) => !net.value.policy?.resources?.some(r => r.name === n)
</script>

<template>
  <div>
    <PageHead title="Resources" text="Everything that is reached through a gateway: servers, databases, APIs and tools for agents."><UInput v-model="q" size="sm" icon="i-lucide-search" placeholder="Filter" class="w-44" aria-label="Filter resources" /><UButton icon="i-lucide-plus" @click="adding = true">Add resource</UButton></PageHead>
    <Panel flush>
      <table class="grid-table">
        <thead><tr><th>Name</th><th>Target</th><th>Credential</th><th>Approval</th><th>Gateways</th></tr></thead>
        <tbody>
          <tr v-for="r in rows" :key="r.name" data-click tabindex="0" @click="navigateTo('/resources/' + r.name)" @keydown.enter="navigateTo('/resources/' + r.name)">
            <td data-lead><span class="flex items-center gap-3"><Kind :kind="r.type" size="sm" /><span><b class="font-medium">{{ r.name }}</b><span class="block text-xs text-muted">{{ kindName[r.type] }}</span></span><UBadge v-if="fresh(r.name)" size="sm" variant="subtle">Draft</UBadge></span></td>
            <td data-label="Target"><span class="mono text-xs break-all">{{ r.upstream }}</span></td><td data-label="Credential">{{ r.secret || 'none' }}</td>
            <td data-label="Approval">{{ r.approval.by?.length ? (r.approval.per_request ? 'each call' : 'time window') + ((r.approval.count || 1) > 1 ? `, ${r.approval.count} people` : '') : 'not offered' }}</td>
            <td data-label="Gateways"><UBadge :color="(net.services[r.gateway]?.length || 0) > 1 ? 'success' : net.services[r.gateway]?.length ? 'warning' : 'error'" variant="subtle">{{ net.services[r.gateway]?.length || 0 }} online</UBadge></td>
          </tr>
        </tbody>
      </table>
      <Nothing v-if="!rows.length" icon="i-lucide-boxes" :title="q ? 'Nothing matches' : 'No resources yet'" text="Add a server, a database or an API, then write a rule that lets people or agents reach it." />
    </Panel>
    <ResourceEditor v-model:open="adding" />
  </div>
</template>
