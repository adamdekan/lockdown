<script setup lang="ts">
const route = useRoute()
const items = [{ to: '/settings', label: 'This device' }, { to: '/settings/network', label: 'Network' }, { to: '/settings/admins', label: 'Admins' }, { to: '/settings/invitations', label: 'Invitations' }]
</script>

<template>
  <div>
    <PageHead title="Settings" />
    <nav class="flex gap-5 border-b border-default mb-5 overflow-x-auto" aria-label="Settings"><NuxtLink v-for="i in items" :key="i.to" :to="i.to" class="pb-2.5 text-sm font-medium whitespace-nowrap border-b-2 -mb-px" :class="route.path === i.to ? 'border-primary text-primary' : 'border-transparent text-muted hover:text-default'">{{ i.label }}</NuxtLink></nav>
    <NuxtPage />
  </div>
</template>
