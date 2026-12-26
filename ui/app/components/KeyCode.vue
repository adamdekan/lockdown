<script setup lang="ts">
const p = defineProps<{ of: { key: string } }>()
const text = ref('')
watchEffect(async () => { text.value = await keyCode(p.of.key) })
</script>

<template><code class="mono text-xs text-muted whitespace-nowrap">{{ text }}</code></template>
