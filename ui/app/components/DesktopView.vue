<script setup lang="ts">
import type { Access } from '~/utils/types'
import type { DesktopLink } from '~/utils/desktop'

const p = defineProps<{ a: Access }>()
const api = useApi()
const out = (x: string) => p.a.actions[x] || 'deny'
const can = (x: string) => out(x) !== 'deny'
const mode = ref<'control' | 'view'>(can('desktop:control') ? 'control' : 'view')
const box = ref<HTMLElement>(), frame = ref<HTMLElement>(), typing = ref<HTMLInputElement>()
const state = ref<'connecting' | 'open' | 'closed'>('connecting'), note = ref(''), theirs = ref(''), mine = ref('')
let link: DesktopLink | undefined, turn = 0
async function connect() {
  link?.close()
  link = undefined
  const now = ++turn, id = crypto.randomUUID()
  note.value = theirs.value = ''
  state.value = 'connecting'
  const path = 'desktop?' + new URLSearchParams({ resource: p.a.resource, mode: mode.value, id })
  const hooks = {
    onOpen: () => { if (now === turn) state.value = 'open' },
    onClose: async (why: string) => {
      if (now !== turn) return
      const said = await api.get<{ why: string }>('desktop/why?id=' + id).catch(() => ({ why: '' }))
      note.value = said.why || why
      state.value = 'closed'
    },
    onText: (t: string) => { theirs.value = t }
  }
  try {
    const l = await (p.a.type === 'rdp' ? openRdp : openVnc)(box.value!, api.socketUrl(path), api.protocols(), hooks)
    if (now !== turn) { l.close(); return }
    link = l
    l.input(mode.value === 'control')
  } catch { await hooks.onClose('The connection could not be opened') }
}
onMounted(connect)
onBeforeUnmount(() => { turn++; link?.close() })
function keys(e: Event) {
  const t = e.target as HTMLInputElement
  link?.type(t.value)
  t.value = ''
}
function special(e: KeyboardEvent) { if (['Backspace', 'Enter', 'Tab', 'Escape'].includes(e.key)) { e.preventDefault(); link?.press([e.key]) } }
const combos = [[['ControlLeft', 'AltLeft', 'Delete'], 'Ctrl + Alt + Del'], [['MetaLeft'], 'Windows key'], [['AltLeft', 'Tab'], 'Alt + Tab'], [['Escape'], 'Esc']] as [string[], string][]
const modes = computed(() => [...(can('desktop:control') ? [{ label: 'Control', value: 'control', icon: 'i-lucide-mouse-pointer-2' }] : []), { label: 'Watch', value: 'view', icon: 'i-lucide-eye' }])
</script>

<template>
  <div ref="frame" class="rounded-lg ring ring-default bg-default overflow-hidden flex flex-col min-h-80 h-[55dvh] sm:h-[calc(100dvh-15rem)]">
    <div class="flex flex-wrap items-center gap-2 px-3 py-2 border-b border-default">
      <UTabs v-if="modes.length > 1" v-model="mode" :items="modes" size="xs" :content="false" aria-label="Mode" @update:model-value="nextTick(connect)" />
      <span class="text-sm text-muted flex items-center gap-2 flex-1 min-w-32"><i class="size-2 rounded-full shrink-0" :class="{ 'bg-success': state === 'open', 'bg-warning animate-pulse': state === 'connecting', 'bg-accented': state === 'closed' }" /><span role="status">{{ state === 'open' ? 'Connected, recorded' : state === 'connecting' ? 'Connecting…' : 'Not connected' }}</span></span>
      <template v-if="state === 'open'">
        <template v-if="mode === 'control'">
          <UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-keyboard" class="sm:hidden" aria-label="Keyboard" @click="typing?.focus()" />
          <UDropdownMenu :items="combos.map(([k, label]) => ({ label, onSelect: () => link?.press(k) }))"><UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-command" trailing-icon="i-lucide-chevron-down">Keys</UButton></UDropdownMenu>
        </template>
        <UPopover v-if="mode === 'control' && can('desktop:clipboard')">
          <UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-clipboard">Clipboard</UButton>
          <template #content>
            <div class="p-4 w-80 max-w-[90vw] space-y-4">
              <div class="space-y-2"><label class="text-sm font-medium" for="clip-in">Send text to the desktop</label><UTextarea id="clip-in" v-model="mine" :rows="3" class="w-full" /><UButton size="sm" :disabled="!mine" @click="link?.paste(mine)">Send</UButton></div>
              <div class="space-y-2"><p class="text-sm font-medium">Copied on the desktop</p><pre v-if="theirs" class="mono text-xs whitespace-pre-wrap break-words bg-muted rounded-md p-2 max-h-40 overflow-y-auto">{{ theirs }}</pre><p v-else class="text-sm text-muted">Nothing yet. Text you copy there shows up here.</p><UButton v-if="theirs" size="sm" color="neutral" variant="subtle" icon="i-lucide-copy" @click="copy(theirs)">Copy here</UButton></div>
            </div>
          </template>
        </UPopover>
        <UButton size="sm" color="neutral" variant="subtle" icon="i-lucide-maximize" aria-label="Full screen" @click="frame?.requestFullscreen?.()" />
        <UButton size="sm" color="neutral" variant="subtle" @click="link?.close()">Disconnect</UButton>
      </template>
    </div>
    <div class="relative flex-1 min-h-0 bg-[#0d0f14]">
      <div ref="box" class="absolute inset-0 flex items-center justify-center" :class="state !== 'open' && 'invisible'" />
      <div v-if="state === 'closed'" class="absolute inset-0 grid place-items-center p-6 text-center overflow-y-auto">
        <div class="max-w-md space-y-4"><UIcon name="i-lucide-monitor-off" class="size-8 text-white/60" /><p role="alert" class="text-white text-sm break-words">{{ note }}</p>
          <div class="flex flex-wrap justify-center gap-2"><UButton icon="i-lucide-rotate-cw" @click="connect">Connect again</UButton><UButton v-if="mode === 'control' && can('desktop:view')" color="neutral" variant="solid" icon="i-lucide-eye" @click="mode = 'view'; connect()">Only watch</UButton></div>
        </div>
      </div>
      <input ref="typing" class="absolute bottom-0 left-0 size-px opacity-0" aria-label="Type on the desktop" tabindex="-1" autocapitalize="off" autocomplete="off" autocorrect="off" @input="keys" @keydown="special">
    </div>
  </div>
</template>
