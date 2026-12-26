export function useNav() {
  const { net } = useNet()
  const waiting = computed(() => (net.value?.requests || []).filter(r => r.state === 'waiting' && r.can_decide).length + (net.value?.pending || []).filter(p => !p.mine && net.value?.admin.present).length)
  const alive = computed(() => (net.value?.nodes || []).filter(n => n.kind === 'agent' && !n.dead).length)
  const groups = computed(() => [
    { items: [{ to: '/', label: 'Overview', icon: 'i-lucide-layout-dashboard' }] },
    { label: 'Work', items: [
      { to: '/access', label: 'My access', icon: 'i-lucide-key-round' },
      { to: '/requests', label: 'Approvals', icon: 'i-lucide-inbox', badge: waiting.value || undefined },
      { to: '/sessions', label: 'Sessions', icon: 'i-lucide-square-terminal' },
      { to: '/agents', label: 'AI agents', icon: 'i-lucide-bot', count: alive.value || undefined }
    ] },
    { label: 'Network', items: [
      { to: '/devices', label: 'Devices', icon: 'i-lucide-laptop' },
      { to: '/people', label: 'People', icon: 'i-lucide-users' },
      { to: '/resources', label: 'Resources', icon: 'i-lucide-boxes' },
      { to: '/vault', label: 'Vault', icon: 'i-lucide-vault' },
      { to: '/network', label: 'Topology', icon: 'i-lucide-waypoints' }
    ] },
    { label: 'Governance', items: [
      { to: '/policy', label: 'Policy', icon: 'i-lucide-scroll-text' },
      { to: '/review', label: 'Access review', icon: 'i-lucide-table-properties' },
      { to: '/audit', label: 'Audit log', icon: 'i-lucide-history' },
      { to: '/settings', label: 'Settings', icon: 'i-lucide-settings' }
    ] }
  ])
  return { groups, waiting }
}
