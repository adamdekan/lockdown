<script setup lang="ts">
import type { Cell } from '~/utils/types'

const p = defineProps<{ who: string }>()
const api = useApi()
const { data } = usePoll(() => api.get<{ who: string, cells: Cell[] }[]>('matrix'), 0)
const cells = computed(() => (data.value?.find(r => r.who === p.who)?.cells || []).filter(c => c.outcome !== 'deny'))
</script>

<template>
  <section><h3 class="text-sm font-medium mb-2">Access under the policy in force</h3>
    <ul class="space-y-2 text-sm"><li v-for="c in cells" :key="c.resource + c.action + c.login" class="flex items-center gap-2"><span class="flex-1 min-w-0">{{ c.resource }}<span class="text-muted">, {{ actionName(c.action) }}{{ c.login ? ' as ' + c.login : '' }}</span></span><Outcome :value="c.outcome" :limited="c.limited" /></li></ul>
    <p v-if="data && !cells.length" class="text-sm text-muted">No access to any resource.</p>
  </section>
</template>
