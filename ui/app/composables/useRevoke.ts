import type { NetNode, Task } from '~/utils/types'

// Taking trust away works with the own approval key for the own things, and
// with the admin key for everything.
export function useRevoke() {
  const { net } = useNet()
  const { sign } = useSign()
  const { doc, edit } = useDraft()
  const api = useApi()
  return {
    node(n: NetNode) {
      const agent = n.kind === 'agent'
      sign({
        title: agent ? `Stop ${n.name}` : `Remove ${n.name}`, danger: true, button: agent ? 'Stop agent' : 'Remove device', done: agent ? 'Agent stopped' : 'Device removed',
        text: 'Open sessions end within a second and the identity never works again. This cannot be undone, only a new invitation brings it back.',
        facts: [['Kind', kindName[n.kind]!], ...(n.user ? [[agent ? 'Answers to' : 'Belongs to', n.user] as [string, string]] : [])],
        field: { label: 'Reason', placeholder: 'For the log', required: true }, passphrase: n.mine ? 'approval' : false,
        run: v => n.mine ? api.post('revoke', { kind: agent ? 'agent' : 'node', name: n.name, ...v }) : api.post('admin/revoke', { kind: 'node', name: n.id, reason: v.reason })
      })
    },
    user(u: string) {
      sign({
        title: 'Offboard ' + u, danger: true, button: 'Revoke everything', done: u + ' has no access any more',
        text: 'All devices and AI agents of this person lose access within seconds. This cannot be undone. Their group memberships are taken out in your draft, publish it afterwards.',
        facts: [['Devices', String(net.value.nodes.filter(n => n.user === u && n.kind === 'human' && !n.dead).length)], ['AI agents', String(net.value.nodes.filter(n => n.user === u && n.kind === 'agent' && !n.dead).length)]],
        field: { label: 'Reason', placeholder: 'Left the company', required: true },
        run: async (v) => {
          await api.post('admin/revoke', { kind: 'user', name: u, reason: v.reason })
          // Otherwise a later invitation would bring all the old access back.
          if (Object.values(doc.value.groups || {}).some(l => l.includes(u))) edit((d) => { d.groups = Object.fromEntries(Object.entries(d.groups!).map(([g, l]) => [g, l.filter(x => x !== u)])) })
        }
      })
    },
    task(t: Task) {
      const mine = net.value.nodes.some(n => n.id === t.node && n.mine)
      sign({
        title: 'End this task', danger: true, button: 'End task', done: 'Task ended', text: `${t.agent} loses its access until it gets a new task.`, facts: [['Purpose', t.purpose], ['Resources', t.resources.join(', ')]],
        passphrase: mine ? 'approval' : false, field: { label: 'Reason', placeholder: 'Optional' },
        run: v => mine ? api.post('revoke', { kind: 'task', name: t.id, ...v }) : api.post('admin/revoke', { kind: 'task', name: t.id, reason: v.reason })
      })
    },
    token(id: string) {
      sign({ title: 'Withdraw this invitation', danger: true, button: 'Withdraw', done: 'Invitation withdrawn', text: 'The token stops working. Every device that joined with it loses access too.', field: { label: 'Reason', placeholder: 'Optional' },
        run: v => api.post('admin/revoke', { kind: 'delegation', name: id, reason: v.reason }) })
    }
  }
}
