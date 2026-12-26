<script setup lang="ts">
const { net, failure } = useNet()
useHead({ titleTemplate: t => t ? `${t} · ${net.value?.net || 'Lockdown'}` : 'Lockdown' })
</script>

<template>
  <UApp :toaster="{ position: 'top-right', duration: 4000 }">
    <Boot v-if="!net" :failure="failure" />
    <NuxtLayout v-else>
      <NuxtPage />
    </NuxtLayout>
    <SignDialog />
    <UnlockDialog />
    <PublishReview v-if="net" />
    <TouchHint float />
  </UApp>
</template>
