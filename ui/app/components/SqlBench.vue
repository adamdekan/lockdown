<script setup lang="ts">
import type { Access } from '~/utils/types'

const p = defineProps<{ a: Access }>()
const api = useApi()
const profiles = Object.keys(p.a.actions).map(a => a.slice(3))
const profile = ref(profiles.find(x => p.a.actions['db:' + x] === 'allow') || profiles[0]!)
const sql = ref('select table_schema, table_name\nfrom information_schema.tables\nwhere table_schema not in (\'pg_catalog\', \'information_schema\', \'performance_schema\')\norder by 1, 2')
interface Res { columns: string[], rows: unknown[][], truncated: boolean, result: string }
const res = shallowRef<Res>(), ms = ref(0), error = ref(''), busy = ref(false), past = ref<string[]>([])
async function run() {
  if (busy.value || !sql.value.trim()) return
  busy.value = true
  error.value = ''
  past.value = [sql.value, ...past.value.filter(s => s !== sql.value)].slice(0, 20)
  try {
    const r = await api.post<{ result: Res, ms: number }>('query', { resource: p.a.resource, profile: profile.value, sql: sql.value, limit: 500 })
    res.value = r.result
    ms.value = r.ms
  } catch (e) { error.value = (e as Error).message; res.value = undefined } finally { busy.value = false }
}
const cell = (v: unknown) => v === null ? 'NULL' : String(v)
const csv = () => download(p.a.resource + '.csv', [res.value!.columns, ...res.value!.rows].map(r => r.map((v) => { const s = v === null ? '' : String(v); return '"' + (/^[=+\-@]/.test(s) && Number.isNaN(Number(s)) ? '\'' : '') + s.replaceAll('"', '""') + '"' }).join(',')).join('\n'), 'text/csv')
</script>

<template>
  <div class="space-y-4">
    <div class="rounded-lg ring ring-default bg-default overflow-hidden">
      <textarea v-model="sql" class="mono text-sm w-full p-4 bg-transparent outline-none resize-y min-h-36 block" spellcheck="false" aria-label="SQL" @keydown.ctrl.enter.prevent="run" @keydown.meta.enter.prevent="run" />
      <div class="flex flex-wrap items-center gap-2 px-3 py-2 border-t border-default bg-muted/50">
        <UButton size="sm" icon="i-lucide-play" :loading="busy" @click="run">Run</UButton>
        <USelect v-model="profile" size="sm" class="w-32" aria-label="Profile" :items="profiles" />
        <span class="text-xs text-muted">{{ outcomeText(a.actions['db:' + profile]) }}</span>
        <UDropdownMenu v-if="past.length" :items="past.map(s => ({ label: s.replace(/\s+/g, ' ').slice(0, 60), onSelect: () => { sql = s } }))"><UButton size="sm" color="neutral" variant="ghost" icon="i-lucide-history" class="ml-auto">Recent</UButton></UDropdownMenu>
      </div>
    </div>
    <UAlert v-if="error" color="error" variant="subtle" icon="i-lucide-circle-x" title="The gateway or the database refused" :description="error" />
    <Panel v-if="res" flush>
      <div class="flex items-center gap-3 px-4 py-2.5 text-sm text-muted border-b border-default"><span class="num flex-1">{{ plural(res.rows.length, 'row') }}{{ res.truncated ? ', more are not shown' : '' }} in {{ ms }} ms, sign-in included</span><UButton v-if="res.rows.length" size="xs" color="neutral" variant="ghost" icon="i-lucide-download" @click="csv">CSV</UButton></div>
      <div v-if="res.columns.length" class="overflow-auto max-h-[28rem]"><table class="w-full text-sm">
        <thead class="sticky top-0 bg-muted"><tr><th v-for="c in res.columns" :key="c" class="text-left font-medium px-4 py-2 whitespace-nowrap">{{ c }}</th></tr></thead>
        <tbody class="mono text-xs"><tr v-for="(r, i) in res.rows" :key="i" class="border-t border-default"><td v-for="(v, k) in r" :key="k" class="px-4 py-1.5 max-w-96 truncate" :class="v === null && 'text-dimmed'" :title="cell(v)">{{ cell(v) }}</td></tr></tbody>
      </table></div>
      <p v-else class="px-4 py-4 text-sm">{{ res.result }}</p>
    </Panel>
  </div>
</template>
