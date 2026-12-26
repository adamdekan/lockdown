export interface Ask {
  title: string
  text?: string
  facts?: [string, string][]
  code?: string
  field?: { label: string, placeholder?: string, required?: boolean }
  passphrase?: 'approval' | false
  button: string
  danger?: boolean
  done?: string
  run: (v: { reason: string, passphrase: string }) => Promise<unknown>
}

// One dialog for everything that is signed or can't be taken back. It shows
// what is about to happen, asks for what is needed and stays open on an error.
export function useSign() {
  const ask = useState<Ask | undefined>('ask', () => undefined)
  return { ask, sign: (a: Ask) => { ask.value = a } }
}
