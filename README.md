# Lockdown

A private network and privileged access system for people and AI agents, in one
self-hosted binary. It covers the core of what Tailscale and KeeperPAM do
together: an encrypted mesh, and brokered access to servers, databases, APIs and
MCP tools where the user never holds the credential.

**Status: working prototype.** The behaviour below is tested end to end with real
servers. It has had no independent security review and no production use. Read
[docs/security.md](docs/security.md) and the list of
[what is missing](docs/comparison.md) before you rely on it.

## What is different

- **The server is a courier, not an authority.** Policy, identities, approvals,
  revocations and secrets are signed or encrypted before they reach it, and every
  node checks them. Someone who takes over the control server and its database
  can't grant access, read a secret or change the log unnoticed. They can withhold
  updates and see metadata.
- **Agents are identities of their own.** An agent answers to one person, acts
  only while a signed task from that person runs, and never gets more than both
  may do. It can't approve anything and never receives a secret.
- **Approvals cover an exact call.** A person sees the method, path and body. The
  approval works once and only for those bytes.
- **Post-quantum key exchange everywhere.** WireGuard with an ML-KEM-768 secret
  per pair of nodes. Secrets and recordings use hybrid X25519 and ML-KEM-768.

## Try it

One host with Docker:

```sh
deploy/quickstart.sh mynet you@example.com HOST_NAME_OR_IP
```

Then on your device: `sudo lockdown up --token-file you@example.com.token --accept-routes`

Build the binary with `go build ./cmd/lockdown` (Go 1.27) or all platforms with
`scripts/release.sh`. Other ways to run it: [deploy/](deploy).

## Use it

| Goal | Command |
|---|---|
| See what you may reach | `lockdown ls` |
| SSH, with recording | `lockdown ssh deploy@web1` |
| Database, with a role made for this session | `lockdown psql orders-db --profile read` |
| API or MCP server, credential added on the way | `curl http://tickets.mynet.internal/...` |
| Ask for access | `lockdown request orders-db db:write --reason "..."` |
| Approve, in the terminal or a local page | `lockdown approve ID`, `lockdown console` |
| Give an agent a mandate | `lockdown task triage-bot --purpose "..." --resources orders-db --for 30m` |
| Cut an agent off | `lockdown kill agent triage-bot` |
| Connect an AI agent | MCP server over stdio: `lockdown mcp` |
| Check the log, replay a session | `lockdown audit verify`, `lockdown replay SESSION` |
| Rotate a credential | `lockdown secret rotate orders-admin` |
| Emergency, without any server | `lockdown admin breakglass NAME --backup FILE` |

Policy is one YAML file with [Cedar](https://docs.cedarpolicy.com) rules and
built-in tests, see [deploy/policy.example.yaml](deploy/policy.example.yaml).

## Prove it

```sh
go test ./...                      # unit tests
sudo python3 e2e/run.py            # the full proof, about two minutes
e2e/quickstart_test.sh             # the quick start in Docker
```

`e2e/run.py` builds a small internet out of Linux network namespaces: three sites
behind NAT (one of them symmetric), two control servers on PostgreSQL, two
gateways, OpenSSH, PostgreSQL, an API and a Dex identity provider. It then checks
what must work, what must be refused, what an attacker with the control database
can do, and what happens when servers are killed. It needs root on Linux,
PostgreSQL, OpenSSH, nftables, iperf3 and tcpdump, plus Dex in `/opt/dex-bin`
(or `DEX_BIN`). The browser part needs Node with Playwright.

## Layout

`cmd/lockdown` commands and console, `internal/trust` signed statements and their
verification, `internal/policy` Cedar, `internal/mesh` WireGuard, NAT traversal
and packet filter, `internal/relay`, `internal/control`, `internal/store`,
`internal/gateway` SSH, PostgreSQL, HTTP, MCP and TCP brokers, `internal/audit`.
