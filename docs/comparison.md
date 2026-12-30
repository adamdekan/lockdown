# Compared with Tailscale and KeeperPAM

Based on the public documentation of both products as of December 2026
([Tailscale](https://tailscale.com/docs), [Keeper](https://docs.keeper.io/)).
"Proven" means that `e2e/run.py` or a unit test checks it. "Built" means that the
code is there but no test covers it.

## Not a full replacement yet

| Missing | Who has it | How much it matters |
|---|---|---|
| Remote browser isolation | Keeper | Medium |
| RDP extras: Kerberos sign-in, video codecs, printers, USB, resizing while connected | Both, varying | Medium. NTLM must be allowed on the target |
| SQL Server, MongoDB, Oracle, Snowflake | Both, varying lists | High where used. Raw TCP works, without credential handling or recording |
| Kubernetes operator | Tailscale | Medium. Access to the cluster API is there |
| Signed installers with updates, tray icon, and a VPN app for phones | Both | High for a wide rollout. Unsigned installers are there, and approving from a phone works without an app |
| Confining agents on macOS and Windows | Neither | Medium. `lockdown agent run` works on Linux only. Use a Linux container or virtual machine there |
| Kernel mode on macOS and Windows | Tailscale | There it runs in user space with a local proxy, and only the build is checked |
| Creating devices and rights from a directory | Both | Low to medium. Groups and leavers come from the identity provider, an invitation is still signed by an admin |
| Device posture | Tailscale | Medium |
| Discovery of accounts and machines | Keeper | Medium |
| Password manager, sharing, browser extension | Keeper | High if you use Keeper for this |
| Endpoint privilege management | Keeper | Medium |
| Check-in and check-out with exclusive use | Keeper | Low to medium |
| AI analysis of sessions | Keeper | Low, events can go to a SIEM |
| LLM gateway with cost control | Tailscale (Aperture) | Medium for agent platforms |
| Keys sealed in a TPM | Tailscale | Medium for regulated use. Admin signatures, approvals and tasks can require a FIDO2 key, device keys are files |
| Rotation for Active Directory, cloud IAM and more | Keeper | High where used. Here: PostgreSQL, MySQL, MariaDB and SSH keys |
| Funnel, file sharing, sharing between networks, HTTPS certificates | Tailscale | Low to medium |
| Web interface that opens on a phone without a computer | Both | Low to medium. A phone can approve, deny and stop agents. The full interface runs on each person's computer, because no server may show a page that asks for admin keys |
| SDKs and integrations | Both | Medium. There is a CLI with JSON output and an MCP server |

## Covered

| Function | State |
|---|---|
| Encrypted mesh, direct through NAT, relay as fallback | Proven, one symmetric NAT included |
| Names, subnet routers, exit nodes | Proven on IPv4. IPv6 inside the mesh proven between user space nodes only |
| Default deny between machines, by user, group, tag and port | Proven |
| Runs without privileges, for containers and agents | Proven |
| Signed membership | Proven. Tailnet Lock signs node keys, here policy, approvals, revocations and secrets are signed too |
| SSH: certificates, keys, recording, SFTP, exec, terminal | Proven |
| SSH with password | Built |
| PostgreSQL: a role per session, read-only, row limit, statement log | Proven |
| MySQL and MariaDB: an account per session, read-only, row limit, statement log | Proven with MySQL 8.4 and MariaDB |
| Kubernetes: kubectl, shell and logs in the browser, rules per namespace and verb, approval of the exact change | Proven with a real cluster |
| RDP: password never leaves the gateway, watch only, clipboard and folders by rule, recording | Proven with FreeRDP (NLA) and xrdp. **Never tested against Windows itself** |
| VNC: the same, over checked TLS | Proven with TigerVNC |
| Hardware keys (FIDO2) for approvals and tasks, required per resource if wanted, and for everything an admin signs | Proven in Chromium with a software key. Not tried with a physical key |
| Approvals from a phone alone with a passkey (Face ID), deny, stop an agent, bound to one gateway tag | Proven in Chromium with an iPhone's screen and a software passkey. **Not tried on a real iPhone** |
| Installers: deb, rpm, MSI, macOS app, with a page to join instead of a terminal | Proven on Debian, Fedora and, for the MSI, under Wine. **Never run on real Windows or macOS** |
| Native iPhone app for approvals | Built as an Xcode project. Its signing code is proven against a real gateway, screens and Secure Enclave are **not tested** |
| Notifications to the phone without content | Unit tested against a stand-in for the push service |
| HTTP APIs: credential added, answers cleaned | Proven |
| MCP servers: rules per tool | Proven |
| MCP servers: a tool that changed is blocked until an admin accepts it again | Proven with a test server, and the list with the Python SDK's server |
| Address where hosted assistants sign in (OAuth as in the Model Context Protocol), with the same rules and approvals | Proven with its Python and TypeScript SDKs and Dex. **Not tried with a real hosted product** |
| The identity provider vouches for an assistant (ID-JAG) | Unit tested. Not tried with a real provider |
| Raw TCP | Proven |
| Jobs in Kubernetes join with their pod's identity, without a join token | Proven: 100 jobs in a real cluster (kind) |
| The same for GitHub Actions | Unit tested. **Not tried on GitHub** |
| Vault that the server can't read, rotation without the server learning it | Proven for PostgreSQL, MySQL and SSH keys |
| Scheduled rotation | Built |
| Outage in the middle of a rotation: both values are kept and marked until the right one is known | Proven with both control servers killed, PostgreSQL |
| Credentials stay in OpenBao or HashiCorp Vault, gateways read them with their own keys | Proven with OpenBao 2.7.4 and HashiCorp Vault 2.2.3, key/value engines 1 and 2. Vault namespaces are unit tested only |
| The same with Azure Key Vault, with a certificate or a managed identity | Proven with a stand-in only, which also works with Microsoft's own libraries. **Not tried with real Azure** |
| Approvals with time window, for one exact call | Proven |
| Approval of one exact SQL statement, PostgreSQL, MySQL and MariaDB | Proven |
| One approval for a plan of exact calls over several resources, in order | Proven with 20 steps |
| Evidence file for a task, checked by a separate program without Lockdown | Proven with a 20-step task. Not reviewed by an outside auditor |
| Limits for a task: calls, rows read, rows changed, over all gateways | Proven |
| Several approvers for one request | Unit tested |
| Single sign-on with OIDC and groups from the provider, checked by the gateway | Proven with Dex |
| Leavers over SCIM: devices, agents and open sessions end | Proven with messages in the form of Entra ID and Okta, not with the products themselves |
| Tamper-evident log, encrypted recordings with a storage period, S3 storage with object lock | Proven |
| Log to Splunk, Sentinel or a webhook without gaps, ready-made rules | Proven with stand-ins, not with the products themselves |
| Full backup and restore | Proven |
| Web interface for admins and users: access, approvals, live sessions, terminal, SQL, Kubernetes, desktops, agents, vault, policy with impact preview, access review, audit | Proven in a real browser by two people's steps, on the live lab. WCAG 2.1 AA rules of axe pass on all pages |
| Watching and ending a live session | Proven |
| Two control servers, two gateways, several relays | Proven, killed with SIGKILL |
| Work goes on without any control server | Proven |
| Several admins must sign | Proven |
| SQLite for small setups, PostgreSQL for several servers | Proven |

## Where it goes further, as far as the public documents show

1. An approval is bound to the exact bytes of an agent's call and works once.
2. A captured control server can't grant itself access. This holds for approvals
   and policy as well, not only for node keys or vault contents.
3. An agent needs a signed, expiring mandate from a person for every piece of work.
4. The mesh uses a post-quantum key exchange for every connection.
