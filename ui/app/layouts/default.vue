<script setup lang="ts">
const { net, now, failure } = useNet()
const { groups, waiting } = useNav()
const { dirty, stale, sections, discard, reviewing } = useDraft()
const api = useApi()
const unlock = useUnlock()
const toast = useToast()
const route = useRoute()
const color = useColorMode()
const more = ref(false)
const find = ref(false)
watch(() => route.fullPath, () => { more.value = false })
defineShortcuts({ meta_k: { usingInput: true, handler: () => { find.value = !find.value } } })
const on = (to: string) => to === '/' ? route.path === '/' : route.path === to || route.path.startsWith(to + '/')
const keys = computed(() => (['admin', 'auditor'] as const).filter(k => net.value[k].until).map(k => ({ k, left: left(net.value[k].until, now.value) })))
async function lock() { await api.post('lock'); toast.add({ title: 'Keys locked', icon: 'i-lucide-lock' }) }
const dark = computed({ get: () => color.value === 'dark', set: (v) => { color.preference = v ? 'dark' : 'light' } })
const phone = [{ to: '/', label: 'Overview', icon: 'i-lucide-layout-dashboard' }, { to: '/access', label: 'Access', icon: 'i-lucide-key-round' },
  { to: '/requests', label: 'Approvals', icon: 'i-lucide-inbox' }, { to: '/agents', label: 'Agents', icon: 'i-lucide-bot' }]
</script>

<template>
  <div class="h-full flex">
    <a href="#main" class="sr-only focus:not-sr-only focus:fixed focus:z-50 focus:top-2 focus:left-2 focus:px-3 focus:py-2 focus:bg-default focus:rounded-md focus:ring">Skip to content</a>
    <aside class="hidden lg:flex w-60 shrink-0 flex-col border-r border-default bg-default">
      <div class="h-14 flex items-center gap-2.5 px-4">
        <img src="/icon.svg" alt="" class="size-7">
        <div class="min-w-0 leading-tight">
          <p class="font-semibold truncate">{{ net.net }}</p>
          <p class="text-xs text-muted truncate">Lockdown</p>
        </div>
      </div>
      <nav class="flex-1 overflow-y-auto px-2.5 pb-4" aria-label="Main">
        <div v-for="g in groups" :key="g.label || ''" class="mt-3 first:mt-1">
          <p v-if="g.label" class="px-2.5 pb-1 text-xs font-medium text-dimmed">{{ g.label }}</p>
          <NuxtLink
            v-for="i in g.items" :key="i.to" :to="i.to" :aria-current="on(i.to) ? 'page' : undefined"
            class="flex items-center gap-2.5 h-8.5 px-2.5 rounded-md text-sm font-medium text-toned hover:bg-elevated/70 focus-visible:outline-2 outline-primary"
            :class="on(i.to) && 'bg-primary/10 text-primary! hover:bg-primary/10'"
          >
            <UIcon :name="i.icon" class="size-4.5 shrink-0" />
            <span class="flex-1 truncate">{{ i.label }}</span>
            <UBadge v-if="'badge' in i && i.badge" size="sm" color="warning" variant="solid" class="num rounded-full min-w-5 justify-center">{{ i.badge }}</UBadge>
            <span v-else-if="'count' in i && i.count" class="text-xs text-dimmed num">{{ i.count }}</span>
          </NuxtLink>
        </div>
      </nav>
      <div class="border-t border-default p-3">
        <div class="flex items-center gap-2.5">
          <UAvatar :alt="net.self.principal" size="sm" />
          <div class="min-w-0 flex-1 leading-tight">
            <p class="text-sm font-medium truncate">{{ net.self.principal }}</p>
            <p class="text-xs text-muted truncate">{{ net.self.no_node ? 'Admin key only' : net.self.device }}</p>
          </div>
        </div>
      </div>
    </aside>

    <div class="flex-1 min-w-0 flex flex-col">
      <header class="h-14 shrink-0 flex items-center gap-2 px-4 lg:px-6 border-b border-default bg-default">
        <div class="flex items-center gap-2 lg:hidden min-w-0">
          <img src="/icon.svg" alt="" class="size-7">
          <p class="font-semibold truncate">{{ net.net }}</p>
        </div>
        <button type="button" class="hidden lg:flex items-center gap-2 h-8.5 w-80 px-3 rounded-md ring ring-default text-sm text-muted hover:bg-elevated/50 cursor-text" @click="find = true">
          <UIcon name="i-lucide-search" class="size-4" />Search or jump to…<span class="flex-1" /><UKbd value="meta" /><UKbd value="K" />
        </button>
        <div class="flex-1" />
        <UButton class="lg:hidden" icon="i-lucide-search" color="neutral" variant="ghost" aria-label="Search" @click="find = true" />
        <UTooltip v-if="!net.online || failure" :text="failure?.text || net.link_error || 'Working from the last verified state'">
          <UBadge color="warning" variant="subtle" icon="i-lucide-cloud-off">Offline</UBadge>
        </UTooltip>
        <UPopover v-if="keys.length">
          <UButton size="sm" color="warning" variant="subtle" icon="i-lucide-lock-open" :aria-label="keys.map(k => k.k === 'admin' ? 'Admin key' : 'Auditor key').join(' and ') + ' open'">
            <span class="hidden sm:inline">{{ keys.map(k => k.k === 'admin' ? 'Admin key' : 'Auditor key').join(' and ') }} open</span>
          </UButton>
          <template #content>
            <div class="p-4 w-72 space-y-3 text-sm">
              <p v-for="k in keys" :key="k.k" class="flex justify-between"><span>{{ k.k === 'admin' ? 'Admin key' : 'Auditor key' }}</span><span class="text-muted num">{{ k.left }}</span></p>
              <p class="text-muted">Kept in the memory of the Lockdown program on this device. It locks itself ten minutes after the last use.</p>
              <UButton block color="neutral" variant="subtle" icon="i-lucide-lock" @click="lock">Lock now</UButton>
            </div>
          </template>
        </UPopover>
        <UButton v-else-if="net.admin.present" size="sm" color="neutral" variant="ghost" icon="i-lucide-lock" aria-label="Unlock admin" @click="unlock.ask('admin')"><span class="hidden sm:inline">Unlock admin</span></UButton>
        <UButton :icon="dark ? 'i-lucide-sun' : 'i-lucide-moon'" color="neutral" variant="ghost" :aria-label="dark ? 'Light colours' : 'Dark colours'" @click="dark = !dark" />
      </header>

      <main id="main" class="flex-1 overflow-y-auto overflow-x-hidden" tabindex="-1">
        <div class="mx-auto max-w-7xl px-4 lg:px-8 py-5 lg:py-7" :class="dirty ? 'pb-44 lg:pb-28' : 'pb-24 lg:pb-10'">
          <slot />
        </div>
      </main>

      <Transition enter-from-class="translate-y-8 opacity-0" enter-active-class="transition duration-200" leave-active-class="transition duration-150" leave-to-class="translate-y-8 opacity-0">
        <div v-if="dirty" class="fixed z-30 left-3 right-3 bottom-20 lg:bottom-5 lg:left-auto lg:right-8 lg:w-auto rounded-lg bg-inverted text-inverted shadow-xl px-4 py-3 flex items-center gap-3" role="status">
          <UIcon :name="stale ? 'i-lucide-triangle-alert' : 'i-lucide-pencil-line'" class="size-5 shrink-0 hidden sm:block" />
          <div class="min-w-0 flex-1 lg:pr-6">
            <p class="font-medium text-sm">Unpublished changes</p>
            <p class="text-xs opacity-70 truncate">{{ stale ? 'A newer policy was published meanwhile' : sections.join(', ') }}</p>
          </div>
          <UButton size="sm" color="neutral" variant="link" class="text-inverted/80 hover:text-inverted" @click="discard">Discard</UButton>
          <UButton size="sm" @click="reviewing = true">Review</UButton>
        </div>
      </Transition>

      <nav class="lg:hidden fixed z-20 inset-x-0 bottom-0 border-t border-default bg-default pb-[env(safe-area-inset-bottom)] grid grid-cols-5" aria-label="Main">
        <NuxtLink v-for="i in phone" :key="i.to" :to="i.to" class="relative h-14 flex flex-col items-center justify-center gap-0.5 text-[11px] font-medium text-muted" :class="on(i.to) && 'text-primary!'" :aria-current="on(i.to) ? 'page' : undefined">
          <UIcon :name="i.icon" class="size-5.5" />{{ i.label }}
          <span v-if="i.to === '/requests' && waiting" class="absolute top-1 left-1/2 ml-1.5 min-w-4.5 h-4.5 px-1 rounded-full bg-warning text-inverted text-[11px] grid place-items-center num">{{ waiting }}</span>
        </NuxtLink>
        <button type="button" class="h-14 flex flex-col items-center justify-center gap-0.5 text-[11px] font-medium text-muted" @click="more = true"><UIcon name="i-lucide-menu" class="size-5.5" />More</button>
      </nav>
    </div>

    <USlideover v-model:open="more" side="bottom" title="All pages" :ui="{ content: 'max-h-[85dvh] rounded-t-xl' }">
      <template #body>
        <div v-for="g in groups" :key="g.label || ''" class="mb-4">
          <p v-if="g.label" class="text-xs font-medium text-dimmed mb-1.5">{{ g.label }}</p>
          <div class="grid grid-cols-2 gap-2">
            <NuxtLink v-for="i in g.items" :key="i.to" :to="i.to" class="flex items-center gap-2.5 h-12 px-3 rounded-lg ring ring-default text-sm font-medium" :class="on(i.to) && 'bg-primary/10 text-primary ring-primary/30'">
              <UIcon :name="i.icon" class="size-5" />{{ i.label }}
            </NuxtLink>
          </div>
        </div>
        <p class="text-sm text-muted pb-6">{{ net.self.principal }}<template v-if="!net.self.no_node"> on {{ net.self.device }}</template></p>
      </template>
    </USlideover>
    <FindAnything v-model:open="find" />
  </div>
</template>
