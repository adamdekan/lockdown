<script setup lang="ts">
const p = defineProps<{ text: string, label?: string, wrap?: boolean }>()
const done = ref(false)
async function go() { await copy(p.text); done.value = true; setTimeout(() => { done.value = false }, 1600) }
</script>

<template>
  <div class="min-w-0">
    <p v-if="label" class="text-sm font-medium mb-1.5">{{ label }}</p>
    <div class="flex items-start gap-1 rounded-lg bg-muted ring ring-default pl-3 pr-1 py-1">
      <pre class="mono text-xs flex-1 min-w-0 overflow-x-auto py-1.5" :class="wrap && 'whitespace-pre-wrap break-all'">{{ text }}</pre>
      <UButton size="sm" color="neutral" variant="ghost" :icon="done ? 'i-lucide-check' : 'i-lucide-copy'" aria-label="Copy" @click="go" />
    </div>
  </div>
</template>
