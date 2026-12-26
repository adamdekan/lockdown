import type { Touch } from './useKeys'

// Every call goes to the lockdown program on this device. The token comes in
// the address fragment, stays in this tab and is removed from the address bar.
const token = (() => {
  const t = location.hash.slice(1)
  if (/^[\w-]{20,}$/.test(t)) {
    sessionStorage.setItem('token', t)
    history.replaceState(history.state, '', location.pathname + location.search)
  }
  return sessionStorage.getItem('token') || ''
})()

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly locked?: 'admin' | 'auditor', readonly touch?: Touch) { super(message) }
}

async function send(path: string, body?: unknown, signal?: AbortSignal) {
  let r: Response
  try {
    r = await fetch('/api/' + path, { method: body === undefined ? 'GET' : 'POST', headers: { Authorization: 'Bearer ' + token }, body: body === undefined ? undefined : JSON.stringify(body), signal })
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
    throw new ApiError('The console program is not running any more. Start it again with: lockdown console', 0)
  }
  if (!r.ok) {
    const j = await r.json().catch(() => ({ error: r.statusText }))
    throw new ApiError(j.error, r.status, j.locked, j.touch)
  }
  return r
}

export function useApi() {
  const unlock = useUnlock()
  const { touch } = useKeys()
  // A call that needs an unlocked key or a security key asks for it and tries again.
  async function raw(path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
    try { return await send(path, body, signal) } catch (e) {
      if (e instanceof ApiError && e.locked && await unlock.ask(e.locked)) return send(path, body, signal)
      // The program keeps what is to be signed and waits for the security key.
      if (e instanceof ApiError && e.touch) return send(path, { ...body as object, touch: await touch(e.touch) }, signal)
      throw e
    }
  }
  return {
    raw,
    async get<T>(path: string, signal?: AbortSignal): Promise<T> { return (await raw(path, undefined, signal)).json() },
    async post<T = { ok: boolean }>(path: string, body: unknown = {}): Promise<T> { return (await raw(path, body)).json() },
    socketUrl: (path: string) => `ws://${location.host}/api/${path}`,
    protocols: () => ['lockdown', 'token.' + token],
    socket(path: string) { return new WebSocket(`ws://${location.host}/api/${path}`, ['lockdown', 'token.' + token]) }
  }
}

export function useUnlock() {
  const kind = useState<'admin' | 'auditor' | ''>('unlock', () => '')
  return {
    kind,
    ask(k: 'admin' | 'auditor') {
      waiting?.(false)
      kind.value = k
      return new Promise<boolean>((done) => { waiting = done })
    },
    async open(passphrase: string) {
      await send('unlock', { kind: kind.value, passphrase })
      this.finish(true)
    },
    finish(ok: boolean) {
      kind.value = ''
      waiting?.(ok)
      waiting = undefined
    }
  }
}
let waiting: ((ok: boolean) => void) | undefined
