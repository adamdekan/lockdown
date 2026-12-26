<script setup lang="ts">
const { touching } = useKeys()
</script>

<template>
  <div v-if="touching" role="status" class="flex items-center gap-3 rounded-lg bg-primary/10 ring ring-primary/30 px-4 py-3 text-sm">
    <UIcon name="i-lucide-usb" class="size-5 text-primary shrink-0 animate-pulse" />
    <div><p class="font-medium">Touch your security key</p><p class="text-muted">It signs exactly what is shown here and nothing else.</p></div>
  </div>
</template>
