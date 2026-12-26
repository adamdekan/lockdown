import type { Live, NetNode, NetState } from '~/utils/types'

const net = shallowRef<NetState>()
const live = shallowRef<Live>({ rtt: {}, tx: {}, rx: {}, direct: 0, relayed: 0, link_at: '', seen: {} })
const failure = ref<{ text: string, status: number, locked?: string }>()
const now = ref(Date.now())
let running = false
let rev = ''
let wake: (() => void) | undefined
let skew = 0

// The state of the network as this device has verified it. The server answers
// as soon as something changes, so the page follows without a reload.
async function follow() {
  const api = useApi()
  for (;;) {
    try {
      const r = await api.get<{ rev: string, now: string, state: NetState, live: Live }>('state?rev=' + rev)
      skew = Date.parse(r.now) - Date.now()
      if (r.rev !== rev || !net.value) net.value = r.state
      rev = r.rev
      live.value = r.live
      failure.value = undefined
    } catch (e) {
      const x = e as ApiError
      failure.value = { text: x.message, status: x.status, locked: x.locked }
      rev = ''
      await new Promise<void>((done) => { wake = done; setTimeout(done, x.status === 401 ? 1e9 : 2500) })
    }
  }
}

// Who is online, as the control servers see it. A node asks for news every 25
// seconds at the latest.
export function presence(n: NetNode): { on: boolean, text: string } {
  if (n.self) return { on: true, text: 'Online' }
  const s = live.value.seen[n.id]
  if (n.alive || (s !== undefined && s < 60)) return { on: true, text: 'Online' }
  return { on: false, text: s === undefined ? 'Offline' : 'Seen ' + ago(new Date(now.value - s * 1000).toISOString(), now.value) }
}

export function useNet() {
  if (!running) {
    running = true
    follow()
    setInterval(() => { now.value = Date.now() + skew }, 1000)
  }
  return { net: net as Ref<NetState>, live, failure, now, retry: () => wake?.() }
}
