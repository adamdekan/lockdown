<script setup lang="ts">
withDefaults(defineProps<{ kind: string, size?: 'sm' | 'md', off?: boolean }>(), { size: 'md' })
</script>

<template>
  <span class="grid place-items-center rounded-lg shrink-0 bg-elevated text-toned" :class="[size === 'md' ? 'size-9' : 'size-7 rounded-md', off && 'opacity-50']" :title="kindName[kind]"><UIcon :name="kindIcon[kind] || 'i-lucide-box'" :class="size === 'md' ? 'size-5' : 'size-4'" /></span>
</template>
