// Loads something now and again every few seconds while the page is visible.
export function usePoll<T>(load: () => Promise<T>, every = 4000) {
  const data = shallowRef<T>(), error = ref(''), pending = ref(true)
  let timer: ReturnType<typeof setTimeout> | undefined, gone = false, run = 0
  async function refresh() {
    clearTimeout(timer)
    const me = ++run
    try {
      const v = await load()
      if (me === run) { data.value = v; error.value = '' }
    } catch (e) { if (me === run) error.value = (e as Error).message }
    pending.value = false
    if (!gone && me === run && every) timer = setTimeout(() => document.hidden ? (timer = setTimeout(refresh, every)) : refresh(), every)
  }
  onMounted(refresh)
  onBeforeUnmount(() => { gone = true; clearTimeout(timer) })
  return { data, error, pending, refresh }
}
