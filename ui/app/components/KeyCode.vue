<script setup lang="ts">
const p = defineProps<{ of: { key: string } }>()
const { code } = useKeys()
const text = ref('')
watchEffect(async () => { text.value = await code(p.of) })
</script>

<template><code class="mono text-xs text-muted whitespace-nowrap">{{ text }}</code></template>
