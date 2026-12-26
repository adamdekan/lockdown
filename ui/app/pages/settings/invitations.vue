<script setup lang="ts">
const { net, now } = useNet()
const revoke = useRevoke()
const inviting = ref(false)
const state = (t: { dead?: string, not_after: string, uses: number, max_uses: number }) => t.dead ? ['error', 'Withdrawn'] : t.uses >= t.max_uses ? ['neutral', 'Used'] : Date.parse(t.not_after) < now.value ? ['neutral', 'Expired'] : ['success', left(t.not_after, now.value)]
</script>

<template>
  <div>
    <Panel title="Invitations" text="Tokens that let a device join. The token itself is not stored anywhere." flush>
      <template #actions><UButton v-if="net.admin.present" size="sm" icon="i-lucide-plus" @click="inviting = true">New invitation</UButton></template>
      <table class="grid-table border-t border-default"><thead><tr><th>For</th><th>Kind</th><th>Tags</th><th>Used</th><th>State</th><th /></tr></thead>
        <tbody><tr v-for="t in net.tokens" :key="t.id"><td data-lead><b class="font-medium break-all">{{ t.name || t.user || t.id }}</b></td><td data-label="Kind">{{ kindName[t.kind] }}</td><td data-label="Tags">{{ t.tags.join(', ') }}</td><td data-label="Used" class="num">{{ t.uses }} of {{ t.max_uses }}</td><td data-label="State"><UBadge :color="state(t)[0] as any" variant="subtle">{{ state(t)[1] }}</UBadge></td><td data-end><UButton v-if="net.admin.present && !t.dead" size="xs" color="neutral" variant="ghost" :aria-label="'Withdraw ' + (t.name || t.user)" @click="revoke.token(t.id)">Withdraw</UButton></td></tr></tbody></table>
      <Nothing v-if="!net.tokens.length" icon="i-lucide-ticket" title="No recent invitations" />
    </Panel>
    <InviteDialog v-model:open="inviting" />
  </div>
</template>
