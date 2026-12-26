import type { Request } from '~/utils/types'

export function useDecide() {
  const { sign } = useSign()
  const api = useApi()
  return (r: Request, approve: boolean) => sign({
    title: approve ? 'Approve this access' : 'Deny this access',
    text: approve ? (r.exact ? 'Your approval covers exactly this one call. Any other call needs a new one.' : 'Your approval ends by itself after the time below.') : 'The requester is told that you refused.',
    facts: [['Who', r.who + (r.who === r.user ? '' : ', answers to ' + r.user)], ['Access', actionName(r.action) + ' on ' + r.resource], ...(r.reason ? [['Reason', r.reason] as [string, string]] : []), ['Valid for', r.window.replace(/(\D)0[ms]/g, '$1').replace(/(\D)0[ms]/g, '$1')]],
    code: r.summary, field: { label: 'Comment for the log', placeholder: approve ? 'Optional' : 'Why not' }, passphrase: 'approval',
    button: approve ? 'Approve' : 'Deny', danger: !approve, done: approve ? 'Approved' : 'Denied',
    run: v => api.post('decide', { id: r.id, approve, ...v })
  })
}
