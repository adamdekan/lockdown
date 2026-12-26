import type { assertion as Assertion } from '../../../app/utils/webauthn'

export interface Req {
  id: string, who: string, user: string, agent: boolean, resource: string, type: string, action: string, created: string, window: number
  state: 'waiting' | 'approved' | 'denied' | 'over', have: number, need: number, mine: boolean, exact: boolean, readable: boolean, summary: string, reason: string
  plan?: string, step?: number, of?: number, title?: string, steps?: Req[]
}
export interface Agent { name: string, purpose?: string, until?: string }
export interface State { user: string, phone: string, net: string, gateway: string, requests: Req[], agents: Agent[], now: string, push: string }

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message) }
}

export async function call<T = { ok: boolean }>(path: string, body?: unknown): Promise<T> {
  let r: Response
  try {
    r = await fetch('/api/' + path, body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  } catch { throw new ApiError('No connection to the gateway', 0) }
  const j = await r.json().catch(() => ({ error: 'The gateway gave no answer' }))
  if (!r.ok) throw new ApiError(j.error, r.status)
  return j
}

export function explain(e: unknown) {
  const n = (e as Error).name
  if (n === 'NotAllowedError') return 'Not confirmed. Nothing was signed.'
  if (n === 'InvalidStateError') return 'This phone already has a passkey for this page.'
  return (e as Error).message
}

// Signs what the gateway has prepared. The passkey asks for the face or finger.
export async function signWith(o: { challenge: string, key: string }) {
  const a: Awaited<ReturnType<typeof Assertion>> = await assertion(o.challenge, location.hostname, [o.key])
  return call('sign', { challenge: o.challenge, touch: a.touch })
}

export function usePhone() {
  const state = useState<State | undefined>('state', () => undefined)
  const out = useState('out', () => false) // signed out
  const failure = useState('failure', () => '')
  const now = useState('now', () => Date.now())
  async function load() {
    try {
      state.value = await call<State>('state')
      now.value = Date.parse(state.value.now)
      out.value = false
      failure.value = ''
    } catch (e) {
      if ((e as ApiError).status === 401) { out.value = true; state.value = undefined } else failure.value = (e as Error).message
    }
  }
  return { state, out, failure, now, load }
}
