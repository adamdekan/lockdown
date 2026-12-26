import type { Rule } from './types'

const enc = new TextEncoder(), dec = new TextDecoder()
// Replaces one rule. The positions count bytes, as the server does.
export function splice(cedar: string, r: Rule | undefined, text: string) {
  if (!r) return (cedar.trimEnd() + '\n' + text.trim() + '\n').trimStart()
  const b = enc.encode(cedar)
  const a = dec.decode(b.slice(0, r.start)).trimEnd(), z = dec.decode(b.slice(r.end)).trimStart()
  return [a, text.trim(), z.trimEnd()].filter(Boolean).join('\n') + '\n'
}
const q = (s: string) => JSON.stringify(s)
interface Uid { type: string, id: string }
const uid = (e: any): Uid => e?.__entity || e
function thing(e: any): string {
  const x = uid(e)
  if (!x) return 'anything'
  return ({ Group: 'group ' + x.id, User: x.id, Agent: 'agent ' + x.id, Tag: x.id.replace('tag:', 'tag '), Resource: x.id, Host: 'device ' + x.id, Route: 'network ' + x.id, Secret: 'secret ' + x.id, Service: 'service ' + x.id } as Record<string, string>)[x.type] || x.id
}
const types: Record<string, string> = { User: 'any person', Agent: 'any AI agent', Service: 'any service', Resource: 'any resource', Host: 'any device', Route: 'any routed network', Secret: 'any secret' }
function scope(s: any, all: string): string {
  if (!s || s.op === 'All') return all
  if (s.op === 'is') return (types[s.entity_type] || s.entity_type) + (s.in ? ' in ' + thing(s.in.entity) : '')
  if (s.entities) return s.entities.map(thing).join(', ')
  return thing(s.entity)
}
export interface Told { who: string, what: string, where: string, when: string[] }
export function tell(r: Rule): Told {
  const a = r.ast.action
  const acts = !a || a.op === 'All' ? ['anything'] : (a.entities || [a.entity]).map((e: any) => { const id = uid(e).id; return ({ ssh: 'all SSH access', http: 'all API calls', mcp: 'all MCP use', k8s: 'everything', db: 'all database access', connect: 'connect' } as Record<string, string>)[id] || actionName(id) })
  return { who: scope(r.ast.principal, 'everyone'), what: acts.join(', '), where: scope(r.ast.resource, 'everything'), when: (r.ast.conditions || []).map((c: any) => (c.kind === 'unless' ? 'unless ' : '') + say(c.body)) }
}
const words: Record<string, string> = { approved: 'approved', sso: 'signed in with SSO', task: 'a task is running', simple: 'one plain command' }
function say(n: any): string {
  const [op, v] = Object.entries(n || {})[0] as [string, any] || ['', undefined]
  if (op === '&&') return say(v.left) + ', ' + say(v.right)
  if (op === '||') return say(v.left) + ' or ' + say(v.right)
  if (op === '!') return 'not ' + say(v.arg)
  if (op === '.') return v.left?.Var === 'context' ? words[v.attr] || v.attr : say(v.left) + '.' + v.attr
  if (op === 'Var') return v
  if (op === 'Value') return typeof v === 'object' ? thing(v) : String(v)
  if (op === 'Set') return v.map(say).join(' or ')
  if (op === 'like') return say(v.left) + ' like ' + v.pattern.map((p: any) => p === 'Wildcard' ? '*' : p.Literal).join('')
  if (op === '==') return say(v.left) + ' is ' + say(v.right)
  if (op === 'contains') return say(v.right) + ' is ' + say(v.left)
  if (v?.left && v?.right) return say(v.left) + ' ' + op + ' ' + say(v.right)
  return 'a condition in the text'
}

export interface Build {
  id: string, effect: 'permit' | 'forbid', whoType: string, who: string, actions: string[], whereType: string, where: string
  sso: boolean, approved: boolean, task: boolean, logins: string[], command: string, path: string, namespaces: string[], tools: string[], from: string, to: string
}
export function write(b: Build) {
  const who = b.whoType === 'all' ? 'principal' : b.whoType === 'Group' || b.whoType === 'Tag' ? `principal in ${b.whoType}::${q(b.who)}` : b.whoType === 'anyAgent' ? 'principal is Agent' : `principal == ${b.whoType}::${q(b.who)}`
  const act = b.actions.length === 1 ? `action == Action::${q(b.actions[0]!)}` : `action in [${b.actions.map(a => `Action::${q(a)}`).join(', ')}]`
  const where = b.whereType === 'Tag' ? `resource in Tag::${q(b.where)}` : b.whereType.startsWith('any') ? `resource is ${b.whereType.slice(3)}` : `resource == ${b.whereType}::${q(b.where)}`
  const like = (attr: string, p: string) => p.includes('*') ? `context.${attr} like ${q(p)}` : `context.${attr} == ${q(p)}`
  const c = [b.sso && 'context.sso', b.approved && 'context.approved', b.task && 'context.task',
    b.logins.length && (b.logins.length === 1 ? `context.login == ${q(b.logins[0]!)}` : `[${b.logins.map(q).join(', ')}].contains(context.login)`),
    b.command && `context.simple && ${like('command', b.command)}`, b.path && like('path', b.path),
    b.namespaces.length && (b.namespaces.length === 1 ? `context.namespace == ${q(b.namespaces[0]!)}` : `[${b.namespaces.map(q).join(', ')}].contains(context.namespace)`),
    b.tools.length && `[${b.tools.map(q).join(', ')}].contains(context.tool)`,
    b.from !== '' && b.to !== '' && `context.hour >= ${Number(b.from)} && context.hour < ${Number(b.to)}`].filter(Boolean)
  return `@id(${q(b.id)}) ${b.effect} (${who}, ${act}, ${where})${c.length ? `\nwhen { ${c.join(' && ')} }` : ''};`
}
