import type { SecurityKey } from '~/utils/types'

// Security keys sign through the browser. They are bound to the name
// "localhost", which is why this page is opened under that name.
const bytes = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
const b64 = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b)))
const b64url = (b: ArrayBuffer) => b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

export interface Touch { challenge: string, keys: string[] }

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
  async function wait<T>(f: () => Promise<T>): Promise<T> {
    if (!window.PublicKeyCredential) throw new Error('This browser can\'t use security keys.')
    touching.value = true
    try { return await f() } catch (e) { throw explain(e) } finally { touching.value = false }
  }
  return {
    touching,
    // A short code for two people to compare, so that nobody accepts a key that
    // someone else has slipped in.
    async code(k: { key: string }) {
      const h = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes(k.key)))
      return [...h.slice(0, 6)].map(x => x.toString(16).padStart(2, '0')).join('').replace(/(.{4})(?=.)/g, '$1 ')
    },
    touch: (t: Touch) => wait(async () => {
      const c = await navigator.credentials.get({ publicKey: { challenge: bytes(t.challenge), rpId: 'localhost', userVerification: 'required', timeout: 100000, allowCredentials: t.keys.map(id => ({ type: 'public-key' as const, id: bytes(id) })) } }) as PublicKeyCredential
      const r = c.response as AuthenticatorAssertionResponse
      return { challenge: t.challenge, key: b64url(c.rawId), auth: b64(r.authenticatorData), client: b64(r.clientDataJSON), sig: b64(r.signature) }
    }),
    create: (user: string, have: SecurityKey[]) => wait(async () => {
      const c = await navigator.credentials.create({ publicKey: {
        rp: { id: 'localhost', name: 'Lockdown' }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: user, displayName: user },
        challenge: crypto.getRandomValues(new Uint8Array(32)), pubKeyCredParams: [-7, -8, -257].map(alg => ({ type: 'public-key' as const, alg })),
        authenticatorSelection: { userVerification: 'required', residentKey: 'discouraged' }, attestation: 'none', timeout: 100000,
        excludeCredentials: have.map(k => ({ type: 'public-key' as const, id: bytes(k.id) }))
      } }) as PublicKeyCredential
      const key = (c.response as AuthenticatorAttestationResponse).getPublicKey()
      if (!key) throw new Error('This security key uses a kind of signature that Lockdown can\'t check.')
      return { id: b64url(c.rawId), key: b64url(key) }
    })
  }
}
