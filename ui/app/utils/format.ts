export function ago(t?: string, now = Date.now()) {
  if (!t) return ''
  const s = Math.round((now - Date.parse(t)) / 1000)
  if (s < 0) return left(t, now)
  if (s < 45) return 'just now'
  if (s < 3600) return Math.max(1, Math.round(s / 60)) + ' min ago'
  if (s < 86400) return Math.round(s / 3600) + ' h ago'
  if (s < 86400 * 14) return Math.round(s / 86400) + ' d ago'
  return day(t)
}
export function left(t?: string, now = Date.now()) {
  if (!t) return ''
  const s = Math.round((Date.parse(t) - now) / 1000)
  if (s <= 0) return 'ended'
  if (s < 60) return s + ' s left'
  if (s < 3600) return Math.floor(s / 60) + ' min left'
  if (s < 86400) return Math.floor(s / 3600) + ' h ' + Math.floor(s % 3600 / 60) + ' min left'
  return Math.floor(s / 86400) + ' days left'
}
export const day = (t: string) => new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
export const stamp = (t: string) => new Date(t).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' })
export const clock = (t: string) => new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
export function span(a: string, b?: string, now = Date.now()) {
  const s = Math.max(0, ((b ? Date.parse(b) : now) - Date.parse(a)) / 1000)
  if (s < 1) return Math.round(s * 1000) + ' ms'
  if (s < 60) return (s < 10 ? s.toFixed(1) : Math.round(s)) + ' s'
  if (s < 3600) return Math.floor(s / 60) + ' min ' + Math.round(s % 60) + ' s'
  return Math.floor(s / 3600) + ' h ' + Math.floor(s % 3600 / 60) + ' min'
}
export function bytes(n = 0) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1000 && i < 4) { n /= 1000; i++ }
  return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i]
}
export const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

export const kindIcon: Record<string, string> = {
  human: 'i-lucide-laptop', agent: 'i-lucide-bot', gateway: 'i-lucide-shield', service: 'i-lucide-server', relay: 'i-lucide-radio-tower',
  ssh: 'i-lucide-square-terminal', postgres: 'i-lucide-database', mysql: 'i-lucide-database', rdp: 'i-lucide-monitor', vnc: 'i-lucide-monitor', kubernetes: 'i-lucide-boxes', http: 'i-lucide-globe', mcp: 'i-lucide-plug', tcp: 'i-lucide-cable'
}
export const kindName: Record<string, string> = {
  human: 'Person', agent: 'AI agent', gateway: 'Gateway', service: 'Service', relay: 'Relay',
  ssh: 'SSH', postgres: 'PostgreSQL', mysql: 'MySQL or MariaDB', rdp: 'Windows desktop (RDP)', vnc: 'Desktop (VNC)', kubernetes: 'Kubernetes', http: 'HTTP API', mcp: 'MCP server', tcp: 'TCP'
}
const actions: Record<string, string> = {
  'ssh:shell': 'Shell', 'ssh:exec': 'Run commands', 'ssh:sftp': 'File transfer', 'http:read': 'Read', 'http:write': 'Write',
  'mcp:list': 'List tools', 'mcp:call': 'Call tools', 'mcp:read': 'Read resources', 'tcp:connect': 'Open connection', 'session:end': 'End sessions',
  'k8s:read': 'Look at objects', 'k8s:write': 'Change objects', 'k8s:exec': 'Shell in a pod', 'k8s:connect': 'Forward a port', 'k8s:secrets': 'Kubernetes secrets', 'k8s:discovery': 'List kinds',
  'desktop:view': 'Watch the desktop', 'desktop:control': 'Use the desktop', 'desktop:clipboard': 'Clipboard', 'desktop:files': 'Drives and files',
  reveal: 'Reveal secret', rotate: 'Rotate secret', connect: 'Reach directly'
}
export const isDesk = (type: string) => type === 'rdp' || type === 'vnc'
export const isDb = (type: string) => type === 'postgres' || type === 'mysql'
// Credentials that a gateway can change by itself.
export const rotates = (kind: string) => isDb(kind) || kind === 'ssh-key'
export const actionName = (a: string) => actions[a] || (a.startsWith('db:') ? 'Database: ' + a.slice(3) : a)
export const actionsOf = (r: { type: string, profiles?: Record<string, unknown> }): string[] => ({
  ssh: ['ssh:shell', 'ssh:exec', 'ssh:sftp'],
  http: ['http:read', 'http:write'], mcp: ['mcp:list', 'mcp:call', 'mcp:read'], tcp: ['tcp:connect'],
  rdp: ['desktop:view', 'desktop:control', 'desktop:clipboard', 'desktop:files'], vnc: ['desktop:view', 'desktop:control', 'desktop:clipboard'],
  kubernetes: ['k8s:read', 'k8s:write', 'k8s:exec', 'k8s:connect', 'k8s:secrets']
}[r.type] || Object.keys(r.profiles || {}).sort().map(p => 'db:' + p))

type Color = 'success' | 'warning' | 'error' | 'neutral' | 'primary' | 'info'
export const outcomeColor = (o = ''): Color => o.startsWith('allow') || o === 'allow' || o === 'ok' ? 'success' : o === 'deny' || o === 'error' || o === 'blocked' ? 'error' : o ? 'warning' : 'neutral'
export const outcomeText = (o = ''): string => o.endsWith(', with limits') ? outcomeText(o.slice(0, -13)) + ', with limits' : ({ allow: 'Allowed', deny: 'Denied', approval: 'Needs approval', sso: 'Needs sign-on', task: 'Needs a task', ok: 'Done', error: 'Failed' }[o] ||
  o.replace('needs ', 'Needs ').replace('sso', 'sign-on').replace('task', 'a task'))

export async function copy(text: string) {
  try { await navigator.clipboard.writeText(text) } catch {
    const t = document.createElement('textarea')
    t.value = text
    document.body.append(t)
    t.select()
    document.execCommand('copy')
    t.remove()
  }
}
export function download(name: string, body: BlobPart, type = 'application/octet-stream') {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([body], { type }))
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 10000)
}

const events: Record<string, string> = {
  'session.request': 'Asked for', 'session.start': 'Session opened', 'session.end': 'Session closed', 'session.terminate': 'Session cut', 'recording.expire': 'Recording deleted, its time was over,', 'directory.user': 'Identity provider: person', 'directory.group': 'Identity provider: group, person', 'http.request': 'API call', 'http.response': 'API answer',
  'secret.reveal.request': 'Asked to see secret', 'secret.rotate.request': 'Asked to rotate', 'secret.rotate': 'Credential rotated', 'secret.read': 'Read from the secrets manager:', 'secret.settle': 'Settled an unfinished rotation of', 'secret.rewrap': 'Re-encrypted for the current gateways:', flow: 'Connection', 'agent.start': 'Started confined', 'agent.end': 'Confined run ended', 'agent.egress': 'Way out', 'agent.signin': 'Assistant signed in', 'plan.step': 'Planned', 'mcp.tool.changed': 'Tool changed by its server, blocked'
}
export function eventText(e: { type: string, outcome?: string, action?: string, resource?: string, detail?: Record<string, string> }) {
  if (e.type === 'agent.egress') return `Way out to ${e.detail?.to}`
  if (e.type === 'agent.signin') return `${e.outcome === 'ok' ? 'Assistant signed in' : 'Assistant refused'}: ${e.detail?.client || 'unknown'}${e.detail?.person ? ', by ' + e.detail.person : ''}`
  if (e.type === 'agent.start') return `Started confined: ${e.detail?.command} in ${e.detail?.project}`
  const on = e.resource ? ' ' + (e.type === 'flow' ? 'to ' : e.type.startsWith('secret') ? '' : 'on ') + e.resource : ''
  if (e.type === 'session.request') return actionName(e.action || '') + on
  if (e.type === 'plan.step') return 'Planned: ' + actionName(e.action || '') + on
  if (e.type === 'mcp.tool.changed') return `Tool ${e.detail?.tool} changed by its server, blocked${on}`
  if (e.type === 'flow') return `Connection ${e.action || ''}${on}`
  if (e.type === 'http.request') return actionName(e.action || '') + ' call' + on
  return (events[e.type] || e.type) + on
}
export const eventName = (t: string) => events[t] || t
// Go prints 30 minutes as 30m0s and 8 hours as 8h0m0s.
export const dur = (d: string) => d.replace(/(?<=[hm])0s$/, '').replace(/(?<=h)0m$/, '')

export const isWaiting = (r: { state: string, have: number, need: number }) => r.state === 'waiting' || (r.state !== 'denied' && r.have < r.need)
// Steps of one plan are shown and decided together.
export function bundle<T extends { who: string, plan?: string, step?: number }>(rs: T[]): { r: T, steps?: T[] }[] {
  const plans = new Map<string, T[]>(), out: { r: T, steps?: T[] }[] = []
  for (const r of rs) {
    if (!r.plan) { out.push({ r }); continue }
    const k = r.who + ' ' + r.plan, seen = plans.get(k)
    if (seen) { seen.push(r); continue }
    const steps = [r]
    plans.set(k, steps)
    out.push({ r, steps })
  }
  for (const x of out) if (x.steps) { x.steps.sort((a, b) => a.step! - b.step!); x.r = x.steps[0]! }
  return out
}

export const runs = (t: { not_after: string, withdrawn?: boolean }, now: number) => !t.withdrawn && Date.parse(t.not_after) > now
