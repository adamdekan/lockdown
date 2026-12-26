<script setup lang="ts">
defineProps<{ title?: string, text?: string, flush?: boolean }>()
</script>

<template>
  <section class="rounded-lg bg-default ring ring-default overflow-hidden">
    <header v-if="title || $slots.actions" class="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 lg:px-5 pt-4" :class="flush ? 'pb-3' : 'pb-1'">
      <div class="flex-1 min-w-40"><h2 class="font-semibold text-[15px]">{{ title }}</h2><p v-if="text" class="text-sm text-muted mt-0.5">{{ text }}</p></div>
      <slot name="actions" />
    </header>
    <div :class="flush ? '' : 'px-4 lg:px-5 py-4'"><slot /></div>
  </section>
</template>
