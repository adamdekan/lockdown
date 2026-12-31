// WebAuthn speaks in buffers, the programs in base64.
export const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
export const b64 = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b)))
export const b64url = (b: ArrayBuffer) => b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

// Without ids the device offers every passkey that it has for this page.
export async function assertion(challenge: string, rpId: string, ids: string[] = []) {
  const c = await navigator.credentials.get({ publicKey: { challenge: unb64(challenge), rpId, userVerification: 'required', timeout: 100000, allowCredentials: ids.map(id => ({ type: 'public-key' as const, id: unb64(id) })) } }) as PublicKeyCredential
  const r = c.response as AuthenticatorAssertionResponse
  return { id: b64url(c.rawId), touch: { auth: b64(r.authenticatorData), client: b64(r.clientDataJSON), sig: b64(r.signature) } }
}

export async function credential(rpId: string, user: string, have: string[], residentKey: ResidentKeyRequirement, hard = false) {
  const c = await navigator.credentials.create({ publicKey: {
    rp: { id: rpId, name: 'Lockdown' }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: user, displayName: user },
    challenge: crypto.getRandomValues(new Uint8Array(32)), pubKeyCredParams: [-7, -8, -257].map(alg => ({ type: 'public-key' as const, alg })),
    authenticatorSelection: { userVerification: 'required', residentKey }, attestation: 'none', timeout: 100000,
    excludeCredentials: have.map(id => ({ type: 'public-key' as const, id: unb64(id) }))
  } }) as PublicKeyCredential
  const r = c.response as AuthenticatorAttestationResponse
  if (hard && new Uint8Array(r.getAuthenticatorData())[32]! & 8) throw new Error('This is a passkey that can be copied to other devices. Use a key that stays in its hardware.')
  const key = r.getPublicKey()
  if (!key) throw new Error('This key uses a kind of signature that Lockdown can\'t check.')
  return { id: b64url(c.rawId), key: b64url(key) }
}

// A short code for two people, or two screens, to compare. It shows a key that
// someone else has slipped in.
export async function keyCode(key: string) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', unb64(key)))
  return [...h.slice(0, 10)].map(x => x.toString(16).padStart(2, '0')).join('').replace(/(.{4})(?=.)/g, '$1 ')
}
