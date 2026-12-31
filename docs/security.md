# Security model

## Who can do what

| Attacker controls | Can | Can't |
|---|---|---|
| Control server and its database | See names, addresses, policy text, who asked for what kind of access and when. Withhold or delay updates, including revocations. Stop new approvals | Forge policy, identities or approvals. Read secrets, request details, SQL, commands or recordings. Change or cut the log unnoticed, as long as gateways can be asked |
| Relay | See which nodes talk, when and how much. Drop packets | Read or change traffic |
| An AI agent, or its host | Use what its task and policy allow at that moment, once per approval where that is set | Get a credential, extend its task, approve, act for its sponsor |
| An agent that you started confined | Use its own rights and the hosts allowed for it, change the project folder | Use your keys, sessions, other files and local services |
| A person's laptop, without the passphrase | Use that person's standing access until revoked | Approve, start tasks, kill |
| A person's laptop and the passphrase, but not the security key | As above, and refuse, revoke and stop | Approve or start tasks, once the key is in the policy |
| A gateway | Everything behind that gateway: it holds the credentials and sees sessions in clear. If it serves the phone page, also mislead people who decide there, see below | Change policy, reach resources of other gateway tags, approve or sign for anyone |
| A person's unlocked phone, without face, finger or PIN | See requests while the page is signed in, at most 15 minutes after its last use | Approve, stop agents |
| An admin key and its passphrase, but none of its security keys | Revoke, read the policy, open stored credentials in a backup or copy of the state | Change policy or admins, create join tokens, store credentials |
| One admin key, with a quorum of two or more | Create ordinary join tokens, revoke | Change policy or admins, add gateways |

The gateway is the most valuable target. Give each trust zone its own gateway tag.

## Limits you must know

- **Confined agents** (`lockdown agent run`, Linux) share the kernel with you. A flaw in the kernel can be a way out. For
  code that you must assume to be hostile, use a virtual machine of its own and run the agent's node there.
  - An allowed host is a way for data to leave. Allow few, and none that accept uploads from anybody.
  - The agent can change the project. What you run there runs as you: read the changes first, and don't use git, an editor or
    a shell that shows the git state in this folder while the agent works. It can make a new repository in a subfolder whose
    settings run a program as soon as git looks at it.
  - Git hooks, the git configuration with the files it includes, and editor settings that exist at the start can't be changed, also those
    of submodules, worktrees and repositories below. Others are named at the end. An agent that makes a `commondir` or `config.worktree`
    in a repository that was there is stopped within a tenth of a second, and the file is renamed.
    If you change a locked file outside while the agent runs, it loses this protection until the next start.
  - It gets a terminal of its own. What you type reaches it only while it is in the foreground.
  - Hidden files are found by their name, at the start. A password in another file of the project is readable, also in the git
    history, and so is a hidden kind of file that somebody adds while the agent runs. A project's `.npmrc` stays visible because
    npm needs it. If it holds a token, add `--hide .npmrc`.
  - When a hidden file is replaced outside, as many editors do on saving, the agent is stopped within a tenth of a second. In that time it could read the new one.
  - A folder of yours that can't be listed stops the start, because nobody knows what would have to be hidden in it.
  - Sockets inside the project folder can be used by the agent.
  - An agent started in any other way than this one is not confined.
- **Assistants that run elsewhere** (`lockdown agent serve`). What a tool answers goes to the provider of the assistant.
  Give such an agent only what may leave the company, with short tasks.
  - The machine with the address holds the keys of its agents. Whoever takes it over can work as these agents, within
    their tasks and approvals, and can't sign a task or an approval. Give it nothing else to do.
  - It faces the internet. It accepts only listed hosts, limits attempts per network, and shows no page with a password.
  - An access token is valid for 10 minutes for one address. A refresh token changes with every use, and any older one ends the sign-in.
  - A program on your computer can claim any name before the login. Go on only if you have just started it.
  - The login is checked by this machine, not by the gateways. The gateways check the agent, its task and its approvals.
- **Credentials in use.** A gateway keeps a stored credential that it has used readable in its memory for about a minute.
- **Secrets in your own manager** (`stores`). The gateways can read what the manager lets them read, and hold it in memory for up to five minutes.
  - **A stolen gateway:** `lockdown admin revoke` ends its access to the network, not to the manager. Its key works there until
    you run the commands of `lockdown admin store-setup` again. Do that at once, and change the secrets it could read.
  - **Azure:** a token that a stolen gateway holds stays good for up to 90 minutes after its certificate is gone. To end it sooner,
    take the roles away from the application until the other gateways have new ones. Azure can take minutes to apply a change of roles.
  - **Azure, managed identity:** every program on the gateway's machine can use it. Run nothing else there.
  - A right that you take away in the manager counts after a minute at most. Sessions that are open go on.
  - The gateways reach the manager on their own network path. If it is down for longer than five minutes, these resources are closed.
  - Break glass can't open such a secret. Have a way into the manager that doesn't need Lockdown.
- **A rotation that is cut off** by an outage leaves two values, and nobody knows at first which one the target accepted.
  Both are kept, shown and marked, also by break glass. The gateway tries them as soon as it reaches the target, and keeps the right one.
- **Order of statements.** Each node goes by the order in which it got things itself, not by what the server says. A server that
  delays a revocation delays its effect on nodes that haven't seen it.
  - An older policy or admin list never replaces a newer one that a node knows. A new node takes the policy that was in force when
    the admins last changed as the oldest possible one.
  - A hostile control server can send valid but useless statements and fill the memory of nodes. That stops them, and opens nothing.
  - A hostile server together with a stolen gateway that was revoked can bring in new versions of the secrets this gateway looked after. Change those secrets yourself after a theft.
- **Error messages between members.** A member can send a false network error (ICMP) about another member's connection. That can slow or disturb this connection for a moment. It opens nothing and shows nothing.
- **Withheld revocations.** `offline_max` in the policy (24 hours by default, set it
  lower for critical systems) ends access when a gateway reaches **no** control server.
  It doesn't help against a **hostile** one that answers but leaves out a revocation. If you
  suspect that, stop the gateway or remove the account at the target.
- **Metadata isn't hidden** from the control server or from members. Every member
  can read the policy.
- **Signatures are Ed25519**, which isn't post-quantum. Recorded traffic stays
  protected, but a future quantum computer could forge new statements.
- **Redaction is best effort.** A target that returns a credential in a changed
  form, for example reversed, gets past it. Don't expose such endpoints.
- **SSH recordings contain what people type**, including passwords for sudo. They
  are encrypted to the auditors only. The same goes for what is sent into `kubectl exec` and for the data of COPY. Of large
  transfers the first 64 KB are kept, with the size and a SHA-256 of all of it.
- **HTTP bodies aren't recorded**, only method, path and status. A call that somebody approved exactly is
  kept with its body, encrypted to the auditors like a recording and for the same time.
- **`ssh:shell` can't be limited by command.** Use `ssh:exec` with `context.simple`
  for agents, and least privilege on the target.
- **Raw TCP resources** are neither recorded nor inspected.
- **PostgreSQL.** Each session gets a temporary role that is removed afterwards. What it created stays
  and then belongs to `lockdown_objects`, a role that can't sign in and has no rights. Views become
  `security_invoker`, so they show each reader only what that reader may see.
  - Don't grant `pg_read_all_data` to a profile. It includes `pg_authid`, with the password
    verifiers of every database user. Grant SELECT on the tables that are needed.
  - Before PostgreSQL 15 everyone may create objects in `public`. Take that right away.
- **Browsers.** A resource and the gateway's API answer only under their own names and refuse calls
  that come from a page of another origin. Two web apps behind Lockdown therefore can't call each other from the browser.
- **Approving an exact call** isn't possible when the call is longer than the approver can be shown (16 KB).
  Blanks are shortened and named, and so are headers that change the meaning. Headers in which a proxy names the person
  (`X-Forwarded-*`, `Forwarded`, `X-Real-Ip`) never reach the target when a caller sends them.
  - An approved SSH command gets no input. What the caller sends to it is left out, because the approver hasn't seen it.
  - Databases that are approved statement by statement take no prepared statements, and no COPY from the client. Each approved statement
    commits on its own. A transaction works only when it is sent, and approved, as one text.
  - For MySQL the connection must use a character set in which a byte always means the same, such as utf8mb4. `gbk`, `big5`, `sjis`,
    `cp932` and `gb18030` are refused there, because the approver could be shown another text than the one that runs.
  - A URL with parts that can't be read is refused. For MCP the approver also sees the query, special headers and the other parameters
    of the call. Extra data in `_meta` isn't passed on.
  - An approval works once. Two gateways that a hostile control server keeps apart could each accept it once.
- **Plans.** The gateway that takes a step asks the control server if the step before it was taken at another gateway.
  A captured control server can wrongly confirm that, so steps could run out of order. It can't change, add or repeat one.
  - A step counts as taken when its approval is used, also when the target then answers with an error. Later steps can still
    run. The agent must stop itself there.
- **Limits of a task** depend on the control server, which adds up what the gateways used.
  - The statement that crosses `max-changes` has already happened. Then everything stops. To prevent a single large change,
    require an approval for it.
  - Rows count as changed when the database reports them. With `max-changes` only kinds of statements run that can be counted.
    Refused are a change inside `WITH` or `EXPLAIN ANALYZE`, `DO`, `CALL`, blocks, new functions and triggers, comments
    that MySQL runs, `PREPARE` in MySQL, and settings that change how the database reads text. Changes that existing functions and
    triggers make aren't seen, so don't give such a profile the right to run functions that change data.
  - Gateways take parts of a limit in advance. A gateway that restarts loses its part, so a task can end early, never late.
- **Evidence files** prove what gateways and people have signed.
  - A captured gateway can leave out or invent what the agent did there. It can't invent a task or an approval of a person.
  - The checker compares approvals with the policy, but it doesn't evaluate the Cedar rules again. It shows which rule the gateway named.
  - The report names the newest admin list in the file. Somebody who was removed as an admin could have made a file that ends
    before that. Ask the owner for the current version and pass it with `--admins VERSION`.
  - Membership in a group that comes from the identity provider isn't provable from the file. The report says so.
  - What an approval was for can be proven from this version on. Older gateways didn't keep the request.
  - Times come from the clocks of gateways and people's devices, not from a time-stamping service.
- **The report on approval speed** shows how named people work. In Austria and Germany that can need the consent of the
  works council. Only auditors can read it.
- **Jobs that join with the identity of their platform** are as trustworthy as that platform: a cluster admin can create a pod
  with any service account, and whoever can change a workflow on the named branch acts as it. Name the branch, not only the repository.
  - The join service holds a join token. It must not run where the jobs run.
  - A Kubernetes token that was copied stays valid until it expires, 10 minutes at the shortest, also when its pod is gone.
  - The service remembers in memory who has joined. After a restart it doesn't end the earlier identity of a pod, that one expires.
  - Gateways and control servers before this version don't take a job's own goodbye. There its identity lives until it expires.
  - Records of ended jobs are deleted 30 days after they expired. Export evidence before that.
- **MCP servers** are reachable only at the address in the policy. Name the full path in `upstream`.
  - Accepted tools (`tools`) cover definitions. A server can still act differently behind an unchanged one, or steer a model through
    results, prompts, resources and its general instructions. A change is noticed at the next call, at most 30 seconds late, and without any call within about five minutes.
    In that time agents still get the accepted text, because the gateway answers for the server.
  - The older transport with a separate event stream (`/sse`) can't be used with accepted tools. Its calls are refused.
- **Storage.** Recordings end a session at 4 GiB and are kept until the policy's `recordings` says they may go. Watch the disk of
  the database and set `max_session`. People's devices and agents may store 64 KiB/s each.
- **Removed admins** can still revoke, but nothing else. That is on purpose: revoking must always work.
- **One admin can create a join token for any person**, also with a quorum. Whoever uses it is that person for the policy, with their
  standing access. The log shows it. Where this matters, set `security_key: true` on the resource: the key of the person is in the policy, which needs the quorum.
- **Single sign-on** trusts the identity provider for the address. If it lets people enter an address that
  it doesn't check, and doesn't send `email_verified`, name another claim in the policy.
- **Groups from the identity provider** are as good as its admins: whoever can change a mapped group there can
  give access. Keep the groups that approve or administer in the policy, if that is not what you want.
  - They count at gateways and for approvals. Rules for direct connections between two devices see only the groups
    written in the policy, because devices don't check each other's logins.
  - Without SCIM a removed group lasts until the login is older than `groups_age`.
  - Entra ID leaves the groups out of the login when a person has too many. Let it send only the groups assigned to
    the application. Until then that person gets none of them.
- **The SCIM service** can only take away. Whoever steals its token, or the whole machine, can lock people
  out, at most 10 an hour with the token alone, and can give nobody access. Revocations can't be undone,
  the people need a new invitation. Give this machine no other tag.
  - When somebody leaves, names from before count as well, unless another person has the name now. If no device is found, the log says so.
- **Keys are files**, locked with a passphrase. There is no TPM or HSM support. Protect the disk.
- **Admin keys with security keys** (Settings, Admins). Then nothing an admin signs counts without the touch, on every
  node. Only revoking stays possible with the admin key alone.
  - The admin key file also opens the stored credentials, for emergencies without any server. A security key
    doesn't change that. Keep the file offline, and after a theft rotate the credentials.
  - Each admin registers at least two keys. Keep one in another place. If an admin loses all of them, enough other admins
    to reach the quorum can take the protection off. Without them nobody can change the network any more.
  - An admin without security keys stays the weakest way in. The console lists them.
  - Versions up to 0.1.2 don't know the rule and would accept the admin key alone. The change is refused while a gateway or service
    has one of them. Don't install an old version later. The console warns about it.
  - Lockdown refuses passkeys that say they are synced to other devices. It doesn't check the maker of a key.
- **Security keys** confirm approvals, tasks and what admins sign. Auditor keys don't use them.
  - A security key has no screen. Malware on the laptop can show you one request and have you
    touch for another. Use a second approver for the critical targets.
  - Accept a new key only after comparing its whole code by phone or in person. It has 20 characters since 0.1.5, 12 before. Both sides need the same version. An attacker with
    laptop and passphrase can offer a key too.
  - Approvals made without the key stop counting when the key comes into force.
- **Approvals from a phone** use a page that a gateway serves. This is the one exception to the
  rule that no server may show a page which asks for signatures, and it is kept small:
  - The passkey stays in the phone or its key chain. It works only on the host name of that page, and every node counts its approvals
    only for resources with the gateway tag of the page. Policy, tasks, admin keys, secrets and
    recordings can't be reached with it.
  - **What a captured gateway can do:** show a false text, or ask you to "sign in" and use that touch for an
    approval or for stopping one of your own agents. The approval counts only behind that same
    gateway tag, where the attacker already holds the credentials. It can't sign without a touch.
  - **How to limit it further:** give critical targets a gateway tag of their own without a phone
    page. Then nothing signed on a phone counts for them.
  - Whoever gets a certificate for the host name and controls its DNS can show a false page with
    the same effect. Set a CAA record and watch certificate transparency for the name.
  - The page is reachable from the internet if you open it. Before sign-in it answers only with
    the static page, takes public keys of new phones and is rate limited. Restrict the source addresses if you can.
  - iPhones sync passkeys through iCloud Keychain. Who takes over the Apple account with its
    device passcode may get the passkey too. Ask for strong protection of that account.
  - Notifications go through Apple, Google, Mozilla or Microsoft. They carry no content, but the service
    learns that and when something happened.
  - A person who has only a phone in the policy can still approve at the computer with the
    passphrase alone, unless the resource sets `security_key: true`.
  - Someone without a live device of their own can't decide on the phone either, so removing a
    person's devices also ends the phone. Stops that were signed before stay valid.
  - Requests made before the page was in the policy can't be read there, so they need a computer.
  - The [iPhone app](../ios/README.md) removes two of these points: its key can't leave the phone, and it
    signs only a statement that says exactly what you tapped on. The text still comes from the gateway.
  - Tested in Chromium with the screen of an iPhone and a software passkey. **Not** tested on a
    real iPhone, and no notification has been sent through Apple's service yet.
- **Kubernetes.** Everyone is `lockdown:caller` in the cluster. The person or agent is in the extra field
  `lockdown-caller` of the cluster's audit log, and rights come from the `lockdown:` groups. After an
  update from an older version, apply `lockdown admin kube-setup` again. Whoever may create pods can mount secrets of that namespace. Grant
  `k8s:write` per namespace and with approval. What goes through a forwarded port isn't recorded.
  - When the policy has rules on object names, new objects must be sent as JSON, as kubectl does, with one plain name. Other forms, a field that is
    there twice and `generateName` are refused, because the name can't be checked.
- **Remote desktops.** The gateway ends the connection on both sides and sees the screen.
  - Pin the certificate of the target. Windows renews its own about every six months, then the
    pin must be renewed as well. A certificate from your own CA avoids that.
  - Sign-in is NTLM or a password over TLS, not Kerberos.
  - The screen is recorded. Keystrokes, sound and clipboard are not. What someone types and
    the screen shows is in the recording.
  - RDP was tested with FreeRDP and xrdp servers, never with Windows.
- **The web interface runs on your device.** `lockdown console` listens on the loopback
  address, asks for a random token and checks the host name. Its page may only run its own
  scripts and talk to itself. Inline styles are allowed, because the component library
  and the terminal need them, and so is WebAssembly, which draws remote desktops.
  - The approval passphrase is asked for every signature and not kept. An unlocked admin
    or auditor key stays in the memory of the local program until ten minutes after its
    last use, or until you lock it. Malware that runs as you can use it in that time.
  - A local port that you open can be used by every program and user on that computer
    while it is open.
  - A terminal, a query result or a revealed secret is on your screen, like in any client.
- **Updates.** A policy can use something that only a newer version knows. A node that can't read the
  newest policy with a quorum refuses all access, ends open sessions and says why in its status and log.
  It doesn't fall back to the policy before. Clients move to a gateway that can read it, if one is up.
  - This puts confidentiality above availability on purpose. Only a policy signed by enough admins has
    this effect, so nobody else can use it to stop a gateway.
  - Update in this order: control servers, gateways one by one, other devices, then publish the policy.
    An admin program that can't read the newest policy refuses to replace it, unless it gets `--force`.
  - A policy that uses something new can't be published while a gateway or router is too old for it. The
    message names them. This matters most for version 0.1.1 and older: they would keep enforcing the
    policy before. The check runs in the admin's program, so publish with an up-to-date one.
  - A network made with 0.1.2 or newer uses another address range, and older versions can't join it. A
    network that exists keeps its range and is updated in place.
- **Load and floods.** The control server checks who sends a request before it reads the content, so requests
  without a valid signature take no memory and can't keep members out.
  - Versions up to 0.1.1 don't send what that needs. Their uploads share 32 MB until the signature is
    checked, 8 MB for one source network. During a flood such uploads may have to wait, but everything else
    works. This ends when all devices are updated.
  - One member can hold 32 MB on a control server and 32 MB on a gateway with requests in progress.
  - One member can have 100 SSH sessions at once at a gateway, each with up to 2 MB on its way.
  - Statements that a device or agent makes itself can be 512 KB large, and any statement comes with 128 signatures at most.
  - Every listener closes connections that nobody uses, the local ones after a minute. Open sessions stay.
  - Many plain TCP or TLS connections from many addresses still cost memory and file handles, like on any
    server. Limit new connections for each address in the firewall in front of public control servers and
    relays, and run at least two control servers.
- **Backup and restore.** A backup is encrypted to the auditors in the policy, or to keys you name. It holds
  the private TLS key of the servers, so guard the auditor key like it. When you restore, every statement
  and the whole log are verified first, and a database in use is never overwritten.
  - Each node returns the statements it knows that the backup lacks. The server takes them only for 30 days
    after a restore and only with valid signatures. What no running node has seen is lost.
  - Gateways keep sent recordings for four days, at most 1 GB, still encrypted, and about 32 MB of sent log.
    So back up daily. If more than that is lost, `audit verify` names the missing events.
  - One-time approvals from before the restore count as used, because nobody knows which ones were.
- **Deleting recordings.** The gateway that made a recording deletes it when the time in the policy is over,
  or another gateway with the same tag once that one is gone. It goes by the signed end of the session. The server checks
  that again, and also when it received the recording, so a captured gateway can't remove its traces early.
  - Whoever controls the database can still destroy recordings there. `audit verify` shows that. To prevent it,
    use S3 storage with object lock in compliance mode.
  - The lock lasts for the shortest time in the policy when a part is stored. A shorter time later doesn't
    lift it, and a longer time or a hold is enforced by the servers alone.
  - Backups keep recordings until you delete the backup. Log events are never deleted.
- **Online and last seen** come from the control servers and are not signed. Screens show
  them, no decision depends on them.
- **First contact** is pinned through the join token. Send tokens over a channel
  you trust, they are valid once and for 24 hours by default.
- **Break glass** with the admin's recovery key leaves no trace, by design: it works
  without any server. Keep the key in a safe, with a sign-out sheet.

## Status of assurance

Tested by its own unit and end-to-end tests, and scanned with govulncheck. In December 2026
Claude, which also wrote the code, audited it three times and fixed what it found. That isn't independent. A
security test of a running 0.1.1 found two weaknesses in availability, fixed in 0.1.2. **Not**
done: independent review, penetration test, formal analysis of the protocol,
long-term operation, load tests with many real nodes. Don't call it certified,
and don't put it in front of critical systems before an outside review.
