<script setup lang="ts">
defineProps<{ value?: string, text?: string, limited?: boolean }>()
</script>

<template>
  <UBadge :color="outcomeColor(value)" variant="subtle" size="md" class="whitespace-nowrap">{{ text || outcomeText(value) }}{{ limited ? ', with limits' : '' }}</UBadge>
</template>
