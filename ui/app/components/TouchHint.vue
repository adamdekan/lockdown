<script setup lang="ts">
// Dialogs that sign show this in place. Everywhere else the floating one of the
// app appears, but never both.
const p = defineProps<{ float?: boolean }>()
const { touching, what } = useKeys()
const placed = useState('touch-hints', () => 0)
onMounted(() => { if (!p.float) placed.value++ })
onUnmounted(() => { if (!p.float) placed.value-- })
</script>

<template>
  <div v-if="touching && (!float || !placed)" role="status" class="flex items-center gap-3 rounded-lg px-4 py-3 text-sm ring ring-primary/30" :class="float ? 'fixed z-[200] top-4 inset-x-4 mx-auto max-w-md bg-default shadow-lg' : 'bg-primary/10'">
    <UIcon name="i-lucide-usb" class="size-5 text-primary shrink-0 animate-pulse" />
    <div class="min-w-0"><p class="font-medium">Touch your security key</p><p class="text-muted break-words">{{ what ? `It signs ${what}.` : 'It signs exactly what is shown here and nothing else.' }}</p></div>
  </div>
</template>
