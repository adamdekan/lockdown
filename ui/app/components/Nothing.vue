<script setup lang="ts">
defineProps<{ icon: string, title: string, text?: string }>()
</script>

<template>
  <div class="px-6 py-12 text-center">
    <UIcon :name="icon" class="size-7 text-dimmed" />
    <p class="font-medium mt-2">{{ title }}</p>
    <p v-if="text" class="text-sm text-muted mt-1 max-w-md mx-auto">{{ text }}</p>
    <div v-if="$slots.default" class="mt-4 flex justify-center gap-2"><slot /></div>
  </div>
</template>
