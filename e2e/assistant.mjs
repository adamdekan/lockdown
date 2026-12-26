// An assistant that runs somewhere else, on the TypeScript SDK of the Model
// Context Protocol. It names itself with a metadata document. It speaks the
// same lines as assistant.py. Usage: assistant.mjs URL REDIRECT CLIENT_ID
import readline from 'node:readline'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'

const require = createRequire(process.env.NODE_TOOLS + '/')
const { Client, StreamableHTTPClientTransport } = await import(pathToFileURL(require.resolve('@modelcontextprotocol/client')))
const [url, redirect, id] = process.argv.slice(2)
const say = x => console.log(JSON.stringify(x))
const lines = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]()
const hear = async () => (await lines.next()).value?.trim()
const kept = {}
const state = crypto.randomUUID()
const authProvider = {
  redirectUrl: redirect,
  clientMetadataUrl: id,
  clientMetadata: { client_name: 'TypeScript assistant', redirect_uris: [redirect], token_endpoint_auth_method: 'none' },
  state: () => state,
  clientInformation: () => kept.client,
  saveClientInformation: c => { kept.client = c },
  tokens: () => kept.tokens,
  saveTokens: t => { kept.tokens = t },
  saveCodeVerifier: v => { kept.verifier = v },
  codeVerifier: () => kept.verifier,
  redirectToAuthorization: u => { kept.open = String(u) },
}
const connect = async () => {
  const c = new Client({ name: 'e2e', version: '1' })
  const t = new StreamableHTTPClientTransport(new URL(url), { authProvider })
  try {
    await c.connect(t)
  } catch (e) {
    if (!kept.open) throw e
    say({ open: kept.open })
    kept.open = ''
    const q = new URL(await hear()).searchParams
    if (q.get('error')) throw new Error(q.get('error') + ': ' + q.get('error_description'))
    if (q.get('state') !== state) throw new Error('another state')
    await t.finishAuth(q)
    return connect()
  }
  return c
}
try {
  const c = await connect()
  say({ tools: (await c.listTools()).tools.map(t => t.name), id: kept.client?.client_id })
  for (let line; (line = await hear());) {
    try {
      const [name, args] = JSON.parse(line)
      const r = await c.callTool({ name, arguments: args })
      say({ error: !!r.isError, text: r.content.map(x => x.text).join(' '), data: r.structuredContent })
    } catch (e) {
      say({ error: true, text: String(e) })
    }
  }
} catch (e) {
  say({ failed: String(e) })
}
process.exit(0)
