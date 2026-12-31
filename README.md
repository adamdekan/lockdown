# Lockdown

A private network and privileged access system for people and AI agents, in one
self-hosted binary. It covers the core of what Tailscale and KeeperPAM do
together: an encrypted mesh, and brokered access to servers, databases,
Kubernetes, remote desktops, APIs and MCP tools where the user never holds the credential.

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

Build the binary with `(cd ui && npm ci && npm run build) && go build ./cmd/lockdown`
(Node 22, Go 1.27) or all platforms with `scripts/release.sh`. Other ways to run it: [deploy/](deploy).

Installers for Linux, Windows and macOS, and an icon that needs no terminal: [packaging/](packaging/README.md).

## Use it

| Goal | Command |
|---|---|
| See what you may reach | `lockdown ls` |
| SSH, with recording | `lockdown ssh deploy@web1` |
| Database, with a role made for this session | `lockdown psql orders-db --profile read` |
| The same for MySQL and MariaDB | `lockdown mysql shop-db --profile read` |
| Kubernetes, without a kubeconfig that holds a secret | `lockdown kubectl cluster -- get pods` |
| Kubeconfig for other tools | `lockdown kubeconfig cluster` |
| Remote desktop, in a native client | `lockdown rdp office-pc`, `lockdown vnc ops-desk`, `--view` only watches |
| API or MCP server, credential added on the way | `curl http://tickets.mynet.internal/...` |
| Ask for access | `lockdown request orders-db db:write --reason "..."` |
| Do all of this in the browser | `lockdown console` |
| Node and console in one, without a terminal | `lockdown app` |
| Approve in the terminal | `lockdown approve ID` |
| One approval for several exact calls | `lockdown plan FILE`, see [below](#exact-approvals-plans-and-limits) |
| Give an agent a mandate | `lockdown task triage-bot --purpose "..." --resources orders-db --for 30m` |
| Cut an agent off | `lockdown kill agent triage-bot` |
| Start an AI agent so that it can't use your own access | `lockdown agent run -- COMMAND`, see [below](#run-an-agent-confined) |
| Connect an AI agent | MCP server over stdio: `lockdown mcp` |
| Connect an assistant that runs elsewhere | `lockdown agent serve`, see [below](#assistants-that-run-elsewhere) |
| Prove what an agent did for a task | `lockdown evidence TASK --out FILE`, see [below](#evidence-for-an-auditor) |
| Check the log, replay a session | `lockdown audit verify`, `lockdown replay SESSION` |
| Hand the log to Splunk, Sentinel or another SIEM | `lockdown audit forward`, see [deploy/siem](deploy/siem/README.md) |
| Rotate a credential | `lockdown secret rotate orders-admin` |
| Back up all servers while they run | `lockdown backup --out FILE` |
| Emergency, without any server | `lockdown admin breakglass NAME --backup FILE` |

Policy is one YAML file with [Cedar](https://docs.cedarpolicy.com) rules and
built-in tests, see [deploy/policy.example.yaml](deploy/policy.example.yaml).

### Backup and restore

Run this every night on one control server. It is one encrypted file with the signed statements, the
log, the recordings in the database and the identity of the servers. Only the auditors in the policy can open it.

```sh
lockdown backup --dir server --out /backup/          # add --db-file FILE for PostgreSQL
lockdown restore --check --from FILE --identity auditor.key
```

If every server and the database are lost, restore into an empty directory and an empty database:

```sh
lockdown restore --from FILE --identity auditor.key --dir server
lockdown control --dir server
```

Copy the directory to further servers on the same database, or use `--files-only` there. Nobody has to join
again. Gateways and devices notice the restore and send back what is newer than the backup:
revocations, policies, rotated passwords, log events and recordings. Then run `lockdown audit verify`.
Practice this once before you rely on it.

### Recordings: where and how long

Recordings are kept forever until the policy says otherwise:

```yaml
recordings:
  keep: 180d
  by_resource: {orders-db: 365d}
  hold: []        # session ids that must not be deleted, for example during an incident
```

When the time is over, the gateway signs a record into the log and has the recording deleted.
Until then nobody can have it deleted, not even that gateway. `lockdown audit verify` names each recording
that is missing without such a record.

Recordings live in the database unless you give the control servers S3 storage. With object lock the
storage itself refuses to delete them early, even for the owner of the bucket:

```sh
lockdown control --dir server --recordings-key FILE \
  --recordings 's3://BUCKET/PREFIX?endpoint=https://HOST&region=REGION&lock=compliance'
```

Tested with the Versity S3 gateway, not yet with AWS itself.

### Run an agent confined

An agent that you start on your laptop runs as you. It can read your SSH keys, use your open sessions and look at
your other projects. This starts it without any of that:

```sh
lockdown admin invite --kind agent --name desk-bot --user you@example.com > bot.token
cd ~/work/app
lockdown agent run --token-file bot.token -- COMMAND        # the token only the first time
```

Inside it has:

- **Files:** the project folder, a home of its own that stays between runs, and the installed programs to read only.
  Name more folders with `--ro` or `--rw`. Files such as `.env` and `*.pem` look empty, more with `--hide`.
- **Network:** resources of Lockdown under the agent's own identity, with tasks and approvals as always, and the
  internet hosts that the signed policy names. There is no other way out.
- **Nothing of yours:** no keys, no environment variables except those named with `--env`, no other processes.

```yaml
agent_hosts:
  desk-bot: [api.example.com, "*.npmjs.org", "git.example.com:443"]   # "*" as the name means every agent
```

Start, end and each address it asked for are in the signed log. When it changed files that other programs run by
themselves later, such as git hooks or `package.json`, you are told at the end. **Linux only so far.** It needs no root
and doesn't start if a wall can't be built. On Ubuntu 24.04 the package brings the needed permission. What stays
possible: it can damage the project folder, and send what it reads there to every host you allow.

### Assistants that run elsewhere

An assistant in a browser or at a provider can't join the network. This gives it an address where it signs in and then
works as one of your agents, with the same rules, tasks, approvals and log:

```sh
lockdown admin invite --kind agent --name helpdesk --user you@example.com > helpdesk.token
lockdown up --dir /var/lib/lockdown-agents/helpdesk --userspace --token-file helpdesk.token &
lockdown agent serve --config agents.yaml        # see deploy/agents.example.yaml
```

Enter one of these in the assistant, where it asks for a custom connector or a remote MCP server:

| Address | What the assistant gets |
|---|---|
| `https://agents.example.com/helpdesk` | The agent's tools: databases, SSH, HTTP and asking for access |
| `https://agents.example.com/helpdesk/tickets-mcp` | One internal MCP server, and nothing else |

- **Who gets in:** you log in at your identity provider, and only the person who answers for the agent is let through.
  The hosts that assistants may come from are on a list. Before the login you see which assistant asks, and from where.
- **What it may do** is decided by the gateways as for every agent. When it needs a task or an approval, the assistant
  reads that as the answer of the tool and can tell you.
- **Ending it:** `lockdown kill agent helpdesk` ends the agent and every sign-in to it.

Rules usually ask for a task even to list the tools of an MCP server. To connect ahead of the first task, allow only the list:
`permit (principal == Agent::"helpdesk", action == Action::"mcp:list", resource == Resource::"tickets-mcp");`

It speaks the authorization of the Model Context Protocol (2026-07-28): client metadata documents, registration for
older clients, and enterprise-managed authorization, where your identity provider vouches for the assistant.
It is proven with the Python and TypeScript SDKs of the protocol. **It wasn't tried with a real hosted product**, because
that needs a public address.

### Beside Tailscale or another VPN

Lockdown can run on the same computers. A new network takes its IPv4 addresses from 198.18.0.0/15, which
other VPNs don't use. Name another range when you create the network, it can't be changed later:

```sh
lockdown init --range 10.200.0.0/16 ...
```

Networks made with 0.1.1 or older use 100.64.0.0/10, the range of Tailscale. On Linux, Tailscale then drops the
answers of Lockdown. Create a new network to run both.
Names are answered at the address in the range that ends in .53, by default 198.18.0.53. Send the
zone `NAME.internal` there and leave the rest to the resolver you have.

### Groups and leavers from your identity provider

People sign in with OIDC. Map the provider's groups to yours, and name the service that may report leavers:

```yaml
directory: ["tag:directory"]
oidc:
  issuer: https://login.example.com/TENANT/v2.0
  client_id: CLIENT
  max_age: 8h
  groups: {sre: [ID-OF-A-GROUP], leads: [ID-OF-ANOTHER]}   # what the login's "groups" claim says
```

Gateways check the signed login themselves, so a captured control server can't put anybody into a group.
A login proves groups for `groups_age`, or `max_age` if that is missing.

So that nobody waits that long after leaving, let the provider push changes over SCIM to a small service:

```sh
lockdown admin invite --kind service --name scim --tags tag:directory
lockdown up --userspace --token-file FILE --scim-listen :8443 --scim-cert CERT --scim-key KEY --scim-token SECRET-FILE
```

Enter `https://HOST:8443/scim/v2` and the token at the provider. What it does with the messages:

| Message | Effect |
|---|---|
| Account disabled or deleted | All devices, agents and sessions of that person end at once. Coming back needs a new invitation |
| Taken out of a mapped group | All logins of that person stop counting. A new one brings back the groups that are left |
| Account or member added, account enabled again | Nothing. Access always needs an admin's signature or a fresh login |
| More than 10 leavers within an hour | The rest is held back and reported in the log, `--scim-max-leavers` changes the limit |

The provider decides how fast it reports. Entra ID sends changes about every 40 minutes, so in an
emergency press Offboard in the interface or run `lockdown admin revoke user NAME`.
Tested with Dex and with messages in the form Entra ID and Okta send, not yet with these products themselves.

### Exact approvals, plans and limits

- **Exact calls.** With `approval: {per_request: true}` an approval covers one call and works once. For HTTP, MCP, SSH and
  Kubernetes that is the request or command. For PostgreSQL and MySQL it is one statement: each approved
  statement runs on a connection and role of its own, and a changed one needs a new approval.
- **Plans.** A change with 20 steps needs one signature, not 20. The agent announces its calls with `lockdown plan FILE`
  ([example](deploy/plan.example.yaml)) or the MCP tool `propose_plan`. The approver sees every step. The calls then work
  once each and only in that order. If one differs, it is refused, and so is everything after it.
- **Limits for a task.** `--max-calls`, `--max-rows` and `--max-changes` count over all gateways and sessions of the task.
  When a limit is reached, the task can do nothing more:
  `lockdown task triage-bot --purpose "..." --resources orders-db --for 30m --max-rows 500 --max-changes 20`
- **Rubber stamps.** `lockdown audit approvals` and the page Access review show how long people take before they approve.

### Evidence for an auditor

One file holds everything about a task: who gave it, each call with its outcome, who approved it, and what was recorded.
Every part keeps the signature it was made with.

```sh
lockdown evidence TASK --out task.jsonl --identity auditor.key     # or the button Evidence at the agent
lockdown-verify --network NETWORK_ID task.jsonl                    # anywhere, offline
```

- **The checker is a program of its own:** one Go file, standard library only, no code shared with Lockdown.
  An auditor can read it and build it alone: `go build cmd/lockdown-verify/main.go`
- **What it checks:** the chain from the network's first admins to each device, the task, every event, every approval against
  the exact call that ran, the order of plans, the limits and the recordings. One changed byte makes the file invalid.
- **Get the network ID from the owner of the network**, not from the file. `lockdown status` shows it.
- **Ask the owner for the version of the admin list, too,** and add `--admins VERSION`. Without it, somebody who was removed as an
  admin could have made a file that ends before that. The report says so.
- **`--whole-log`** adds every event since the task began. The file then proves itself that none is missing, but it also
  holds the events of other people. Without it, the person who makes the file vouches for that by signature.

The file is readable for everybody who gets it. It contains names, statements and results, so hand it on accordingly.

### Agents in Kubernetes and CI

A pod or a CI job lives for minutes and shouldn't hold a join token. It already has an identity that its platform signs.
The join service checks it and gives the job a short-lived identity of this network.

```sh
# once, by an admin: any number of agents, one hour each, with this person answering for them
lockdown admin invite --kind agent --name 'ci-*' --user alice@example.com --tags tag:ci --uses 0 --ttl 1h --valid 2160h > ci.token
lockdown workload serve --config workloads.yaml       # see deploy/workloads.example.yaml

# in the job: the command runs in the network, then the identity ends
lockdown up --userspace --workload https://join.example.com -- ./agent                                  # GitHub Actions, with permissions: id-token: write
lockdown up --userspace --workload https://join.example.com --workload-token /identity/token -- ./agent # Kubernetes, a projected service account token
```

Rules name the tag: `permit (principal in Tag::"tag:ci", action == Action::"http:read", resource == Resource::"tickets");`

- **Nothing on disk.** Keys exist only in memory. The job leaves when its command ends, otherwise the identity expires. A job that
  runs longer gets a new identity, and its open connections are cut at that moment.
- **The join service can't give more than its token allows.** Every node checks name, tags, person and lifetime again. Whoever takes
  over the service can still let their own jobs in with exactly these rights, so run it apart from the jobs.
- **A copied platform token:** on GitHub it works with one key only. In Kubernetes the second one who uses it cuts the first off, and the log shows it.
- Mandates (`lockdown task`) name an agent that exists already, so they don't fit jobs like these. Give the tag few rights.

### MCP tools that can't change unnoticed

A model follows what a tool says about itself. A server that changes this text later can steer every agent that uses it.
So accept the tools you have read. Agents then see only these, and a changed one is blocked until you accept it again.

```sh
lockdown tools tickets-mcp           # what the server offers, and what changed since you accepted it
lockdown tools tickets-mcp --yaml    # the lines for the policy
```

```yaml
  - name: tickets-mcp
    type: mcp
    upstream: https://tools.example.internal/mcp   # the whole address
    tools:
      "search": sha256:...                         # covers name, description, parameters and everything else in the definition
```

Or open the resource in the console and press Accept. It goes into your draft, and an admin signs it.

- **The gateway asks the server itself**, at most 30 seconds before a call. If it gets no answer, no tool is called.
- **Changes are logged** as `mcp.tool.changed`, with a ready rule for your SIEM.
- **It covers definitions, not behavior.** A server can do something else behind an unchanged description. Its prompts, resources,
  results and general instructions are not covered. Rules, approvals and limits still apply to each call.

### Secrets that stay in your own manager

A company with OpenBao, HashiCorp Vault or Azure Key Vault doesn't need a second place for its credentials. The policy then holds only where a
secret is. A gateway reads it when somebody uses the resource, and agents never see it, as with secrets kept here.

```yaml
stores:
  - name: bao
    type: vault                                      # OpenBao and HashiCorp Vault
    address: https://bao.example.internal:8200
    gateway: tag:gw                                  # these gateways may read
    tls: {ca: "PEM of your own CA"}                  # leave it out for a public certificate
secrets:
  - name: orders-admin
    kind: postgres
    gateway: tag:gw
    from: {store: bao, mount: secret, path: db/orders, names: {password: pw}}   # kv: 1 for an engine of version 1
```

```sh
lockdown admin store-setup bao       # prints the commands that let these gateways read exactly these secrets
```

An admin of OpenBao runs what it prints. The console does the same under Vault, Secrets managers.

- **No password for the manager anywhere.** Each gateway signs in with its own key. The commands contain public keys only.
- **A value is in memory only.** It is read again after one minute. If the manager doesn't answer, the last value is used for at
  most five minutes, then the resource stays closed. If the manager refuses, it closes at once.
- **Lockdown doesn't change these passwords.** Rotate them in the manager. Up to a minute later the new one is used.
- **Each read is logged** as `secret.read`, with the version, never with the value.
- **Run the commands again** when a gateway joins or is revoked, and when the policy names other secrets.
- Update all gateways first: one before 0.1.4 can't read such a policy and closes.
- Only key/value secrets can be read, no dynamic ones.

**Azure Key Vault** works the same way, with these differences:

```yaml
stores:
  - name: kv
    type: azure
    address: https://NAME.vault.azure.net
    gateway: tag:gw
    tenant: 11111111-2222-3333-4444-555555555555     # of Microsoft Entra
    client: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee     # an app registration that nothing else uses
secrets:
  - {name: tickets-token, kind: token, gateway: "tag:gw", from: {store: kv, path: tickets}}
  - {name: orders-admin, kind: postgres, gateway: "tag:gw", from: {store: kv, path: orders-db, user: app}}
```

- **Sign-in.** Entra doesn't accept the keys that gateways have, so each gateway makes an RSA key and a certificate for this alone.
  The key never leaves it. The setup commands register the certificates. A new one follows once a year, 60 days early, and the
  console reminds you. For gateways in Azure, `auth: managed` uses the identity of the machine instead, and nothing is kept.
- **A secret is one text.** With `user`, it is the password. With `names`, it is a JSON object: `names: {username: user, password: pw}`.
- **The key vault must use roles** (Azure RBAC). The commands give the application a read role on each named secret, nothing wider.
- Not supported: Azure Arc, workload identity in AKS, and Managed HSM. Update all gateways to 0.1.5 first.
- **Not tested with real Azure.** The tests use a stand-in written from Microsoft's documentation. Microsoft's own Python libraries work
  with it too (`e2e/azure_sdk_test.py`). Try it with a harmless secret first.

### Approvals with a hardware key

Add a FIDO2 key under Settings in the console. An admin compares a short code with you and
signs the key into the policy. From then on your approvals and tasks need a touch of that key
with PIN or fingerprint, for exactly the statement shown. Every gateway checks this itself. With
`approval: {security_key: true}` a resource ignores approvals from people without such a key.
Refusing a request, revoking and the stop button work without it, so nobody is locked out in
an emergency. The terminal can't talk to the key, so approve in the console then.

### Admin keys with a hardware key

Under Settings, Admins, an admin registers two or more FIDO2 keys. From then on everything this admin
signs needs a touch: policy, invitations, credentials, other admins. Every node checks that itself, so a stolen
admin key with its passphrase changes nothing, not even with a program of the thief's own. One touch also
signs again what is in force, so nothing stops working. Such an admin works in the console. On
the command line only `lockdown admin revoke` is left, because stopping has to work at any time.

### Approvals from a phone

A gateway can serve a small page on which people decide with Face ID, a fingerprint or the
phone's PIN. No app store and no VPN on the phone. They see waiting requests with the exact call,
approve or deny, and stop their own agents.

1. Pick a name for the page, for example `approve.example.com`. Point it to the gateway, get a
   certificate for it, and allow HTTPS from where your people are.
2. Put the page into the policy. It covers the resources behind this gateway tag and no others:

   ```yaml
   phones:
     - {host: approve.example.com, gateway: "tag:gw"}
   ```

3. Start the gateway with the page. A renewed certificate is picked up without a restart:

   ```sh
   lockdown up --phone-listen :443 --phone-cert fullchain.pem --phone-key privkey.pem
   ```

4. Each person opens Settings in the console, chooses "Add phone" and scans the code. The phone
   makes a passkey. Compare the short code on both screens, then sign it with your passphrase. An
   admin accepts it under People.
5. For notifications on an iPhone, tap Share, then Add to Home Screen, and open the page from
   there. A notification says only that something waits.

A decision is a statement signed by the passkey. Every gateway checks it, so neither the control
server nor the page can approve for anyone. There is also a [native iPhone app](ios/README.md) as a
project to build yourself, with the key in the Secure Enclave. What a captured gateway could still do is in
[docs/security.md](docs/security.md).

### Clients

`lockdown rdp` starts FreeRDP, `lockdown vnc` starts TigerVNC. With `--no-client` they only open a
local port for a client of your choice. The console needs no client at all. kubectl must
be 1.31 or newer. The MariaDB client from 11.4 on wants `--skip-ssl`, because the mesh already
encrypts the way to the gateway.

## The web interface

`lockdown console` opens a full admin and user interface in Nuxt 4: access and requests,
terminal, SQL, Kubernetes and remote desktops in the browser, approvals, live and recorded sessions, agents and tasks,
devices, people, resources, vault, topology, policy with impact preview and simulator, access
review, audit search and export.

It runs on the person's own device and only answers there. The control server hosts no page,
because a page it served could be changed by whoever takes it over, and would then ask for
passphrases. The price: every person who wants the interface needs the program on a computer.
For approvals on the way there is the separate [phone page](#approvals-from-a-phone). An admin starts it with `--admin-dir DIR`, an auditor with `--identity FILE`.
More in [ui/README.md](ui/README.md).

## Prove it

```sh
go test ./...                      # unit tests
sudo python3 e2e/run.py            # the full proof, about 35 minutes
e2e/quickstart_test.sh             # the quick start in Docker
e2e/packages_test.sh               # the Linux packages in real systems
```

`e2e/run.py` builds a small internet out of Linux network namespaces: three sites
behind NAT (one of them symmetric), two control servers on PostgreSQL, two
gateways, OpenSSH, PostgreSQL, MySQL, MariaDB, a Kubernetes cluster, two RDP servers, a VNC server, an API
and a Dex identity provider. It then checks
what must work, what must be refused, what an attacker with the control database
can do, and what happens when servers are killed. It needs root on Linux,
PostgreSQL, OpenSSH, nftables, iperf3 and tcpdump, plus Dex in `/opt/dex-bin`
(or `DEX_BIN`), the root file system of the MySQL 8.4 image in `/opt/mysql84`, Docker with kind and
kubectl, OpenBao (taken from its Docker image), and the packages mariadb-server, freerdp3-x11, freerdp3-shadow-x11, xrdp,
tigervnc-standalone-server, tigervnc-viewer, xvfb, icewm, xterm, xdotool and xclip. The browser part needs Node with Playwright
and `npm ci` in `ui`. The section about Tailscale needs `tailscale`, `tailscaled`, `derper` and `headscale` in `/opt/tailscale`. With `LOCKDOWN_VAULT=1`
the checks with OpenBao also run with HashiCorp Vault, which has a license of its own. `e2e/demo.py` fills a running lab with activity to look at.

## Layout

`cmd/lockdown` commands and the local API of the console, `cmd/lockdown-verify` the checker for evidence files, `ui` the web interface, `internal/trust` signed statements and their
verification, `internal/policy` Cedar, `internal/mesh` WireGuard, NAT traversal
and packet filter, `internal/relay`, `internal/control`, `internal/store`,
`ios` the iPhone app, `internal/phone` the page for approvals from a phone, `internal/gateway` SSH, PostgreSQL, MySQL, Kubernetes, RDP, VNC, HTTP, MCP and TCP brokers, `internal/audit`.

## License

[Apache License 2.0](LICENSE), copyright 2026 Adam Dekan. The program contains software of others under their
own licenses, all listed in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). `lockdown licenses` prints both.
After a change of dependencies run `python3 scripts/notices.py`.
