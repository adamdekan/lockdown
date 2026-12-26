import type { SecurityKey } from '~/utils/types'

// Security keys sign through the browser. They are bound to the name
// "localhost", which is why this page is opened under that name.
export interface Touch { challenge: string, keys: string[], what?: string }

function explain(e: unknown): Error {
  const n = (e as Error).name
  if (n === 'NotAllowedError') return new Error('The security key did not confirm. Nothing was signed.')
  if (n === 'InvalidStateError') return new Error('This security key is already registered.')
  if (n === 'NotSupportedError' || n === 'ConstraintError') return new Error('This security key can\'t check a PIN or a fingerprint. Set a PIN on it first.')
  if (n === 'SecurityError') return new Error('Open this page with the address that lockdown console printed. It starts with http://localhost.')
  return e as Error
}

export function useKeys() {
  const touching = useState('touching', () => false)
  const what = useState('touch-what', () => '') // what is about to be signed, when it is an admin's
  async function wait<T>(f: () => Promise<T>): Promise<T> {
    if (!window.PublicKeyCredential) throw new Error('This browser can\'t use security keys.')
    touching.value = true
    try { return await f() } catch (e) { throw explain(e) } finally { touching.value = false; what.value = '' }
  }
  return {
    touching,
    what,
    touch: (t: Touch) => wait(async () => {
      what.value = t.what || ''
      const a = await assertion(t.challenge, 'localhost', t.keys)
      return { challenge: t.challenge, key: a.id, ...a.touch }
    }),
    create: (user: string, have: SecurityKey[]) => wait(() => credential('localhost', user, have.map(k => k.id), 'discouraged')),
    // For an admin: a passkey that an account copies to other devices won't do.
    createHard: (user: string, have: { id: string }[]) => wait(() => credential('localhost', user, have.map(k => k.id), 'discouraged', true))
  }
}
