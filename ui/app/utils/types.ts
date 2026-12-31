export interface Duration extends String {}

export interface Resource {
  name: string
  type: 'ssh' | 'postgres' | 'mysql' | 'rdp' | 'vnc' | 'kubernetes' | 'http' | 'mcp' | 'tcp'
  gateway: string
  upstream: string
  port?: number
  tags?: string[]
  secret?: string
  logins?: string[]
  host_key?: string
  database?: string
  profiles?: Record<string, { grants: string[] }>
  tools?: Record<string, string>
  tls: { mode?: string, ca?: string, server_name?: string }
  inject?: { header: string, format: string }
  approval: { by?: string[], count?: number, no_sponsor?: boolean, max_window?: string, per_request?: boolean, security_key?: boolean }
  limits: { rows?: number, per_minute?: number, max_session?: string }
  vip4?: string
  vip6?: string
}
export interface SecretDecl { name: string, kind: string, gateway: string, rotate_every?: string, resource?: string, tags?: string[], from?: From }
export interface From { store: string, mount: string, path: string, kv: number, user?: string, names?: Record<string, string> }
export interface Store { name: string, type: string, address: string, gateway: string, tls?: { mode?: string, ca?: string, server_name?: string }, auth: string, role: string, namespace?: string, tenant?: string, client?: string, authority?: string }
export interface Route { name: string, cidr: string, via: string, tags?: string[] }
export interface PolicyTest { as: string, tags?: string[], action: string, resource: string, with?: Record<string, unknown>, expect: string }
export interface SecurityKey { user: string, name: string, id: string, key: string, phone?: string }
export interface Phone { host: string, gateway: string, ca?: string }
export interface KeyOffer { id: string, node: string, key: SecurityKey, created: string }
export interface Doc {
  epoch: number
  created: string
  control?: string[]
  relays?: { url: string, stun?: string }[]
  oidc?: { issuer: string, client_id: string, claim?: string, max_age: string, ca?: string, redirect_port?: number, groups?: Record<string, string[]>, groups_age?: string }
  directory?: string[]
  agent_hosts?: Record<string, string[]>
  dns: { upstreams?: string[], split?: Record<string, string> }
  groups?: Record<string, string[]>
  auditors?: { user: string, recipient: string }[]
  resources?: Resource[]
  secrets?: SecretDecl[]
  stores?: Store[]
  routes?: Route[]
  phones?: Phone[]
  security_keys?: SecurityKey[]
  cedar: string
  tests?: PolicyTest[]
  offline_max: string
  recordings?: { keep: string, by_resource?: Record<string, string>, hold?: string[] }
}
export interface Access { resource: string, type: string, address: string, logins?: string[], database?: string, actions: Record<string, string>, cells: Cell[] }
export interface Request {
  id: string, who: string, user: string, resource: string, action: string, created: string, window: string, state: string
  have: number, need: number, by?: string[], until?: string, exact: boolean, summary?: string, reason?: string, can_decide: boolean, unread?: boolean, plan?: string, step?: number, of?: number, title?: string
}
export interface NetNode {
  id: string, name: string, kind: string, user?: string, tags: string[], ip4: string, ip6: string, path: string, endpoint?: string, alive: boolean, pq: boolean
  self: boolean, mine: boolean, os?: string, version?: string, behind?: boolean, relay?: string, endpoints?: string[], sso?: string, token: string, not_before: string, not_after: string, dead?: string
}
export interface Task { id: string, agent: string, node: string, purpose: string, resources: string[], created: string, not_after: string, limits?: { calls?: number, rows?: number, changes?: number }, withdrawn?: boolean }
export interface SecretInfo { name: string, versions: { version: number, state: string, by: string, created: string, readers: number }[], cut_off: boolean, reveal: string, rotate: string }
export interface Pending { kind: string, id: string, title: string, hash: string, unseen?: boolean, signers: string[], need: number, mine: boolean, created: string, before?: string, after?: string }
export interface Token { id: string, kind: string, user?: string, name?: string, tags: string[], max_uses: number, uses: number, not_after: string, dead?: string }
export interface Finding { level: 'high' | 'medium' | 'low', title: string, detail: string, to: string, control: string }
export interface Forward { id: string, resource: string, type: string, listen: string, since: string }
export interface KeyState { present: boolean, until?: string, name?: string }
export interface NetState {
  self: { principal: string, user: string, device: string, kind: string, groups: string[], sso: boolean, sso_at?: string, no_node: boolean }
  net: string, net_id: string, domain: string, version: string, online: boolean, link_error?: string
  is_auditor: boolean, admin: KeyState, auditor: KeyState
  authority: { epoch: number, threshold: number, admins: { name: string, key: string, security_keys: SecurityKey[], me: boolean }[] }
  policy: Doc | null
  access: Access[], requests: Request[], nodes: NetNode[], tasks: Task[], secrets: SecretInfo[], pending: Pending[], key_offers: KeyOffer[], tokens: Token[]
  findings: Finding[], problems: string[], forwards: Forward[], login_error?: string, services: Record<string, string[]>
}
export interface Live { rtt: Record<string, string>, tx: Record<string, number>, rx: Record<string, number>, direct: number, relayed: number, link_at: string, seen: Record<string, number> }
export interface AuditEvent {
  emitter: string, emitter_name: string, seq: number, time: string, type: string, outcome?: string, principal?: string, user?: string, node_name?: string, resource?: string
  action?: string, session?: string, task?: string, purpose?: string, policies?: string[], detail?: Record<string, string>
}
export interface Session {
  id: string, gateway: string, principal: string, user: string, node: string, resource: string, type: string, action: string, login?: string, summary?: string
  started: string, ends?: string, ended?: string, live: boolean, recorded: boolean, can_end: boolean, reason?: string, approvers?: string, task?: string, purpose?: string, expired?: string
  rules?: string[], detail?: Record<string, string>
}
export interface Rule { id: string, effect: 'permit' | 'forbid', start: number, end: number, text: string, ast: any }
export interface Change { who: string, what: string, action: string, before: string, after: string, more: boolean }
export interface Check { base: string, epoch?: number, yaml?: string, doc?: Doc, error?: string, rules: Rule[], impact: Change[], tests?: number }
export interface Cell { resource: string, action: string, login?: string, outcome: string, limited?: boolean, rules?: string[] }
