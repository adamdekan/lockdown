<script setup lang="ts">
const p = defineProps<{ title: string, text?: string, back?: string }>()
useHead({ title: () => p.title })
</script>

<template>
  <div class="mb-5 lg:mb-6 flex flex-wrap items-start gap-x-4 gap-y-3">
    <div class="flex-1 min-w-56">
      <NuxtLink v-if="back" :to="back" class="inline-flex items-center gap-1 text-sm text-muted hover:text-default mb-1"><UIcon name="i-lucide-arrow-left" class="size-4" />Back</NuxtLink>
      <h1 class="text-xl lg:text-2xl font-semibold tracking-tight flex items-center gap-2.5"><slot name="lead" />{{ title }}</h1>
      <p v-if="text" class="text-muted text-sm mt-1 max-w-2xl">{{ text }}</p>
    </div>
    <div v-if="$slots.default" class="flex flex-wrap items-center gap-2"><slot /></div>
  </div>
</template>
