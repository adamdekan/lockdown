# Security model

## Who can do what

| Attacker controls | Can | Can't |
|---|---|---|
| Control server and its database | See names, addresses, policy text, who asked for what kind of access and when. Withhold or delay updates, including revocations. Stop new approvals | Forge policy, identities or approvals. Read secrets, request details, SQL, commands or recordings. Change or cut the log unnoticed, as long as gateways can be asked |
| Relay | See which nodes talk, when and how much. Drop packets | Read or change traffic |
| An AI agent, or its host | Use what its task and policy allow at that moment, once per approval where that is set | Get a credential, extend its task, approve, act for its sponsor |
| A person's laptop, without the passphrase | Use that person's standing access until revoked | Approve, start tasks, kill |
| A person's laptop and the passphrase, but not the security key | As above, and refuse, revoke and stop | Approve or start tasks, once the key is in the policy |
| A gateway | Everything behind that gateway: it holds the credentials and sees sessions in clear | Change policy, reach resources of other gateway tags |
| One admin key, with a quorum of two or more | Create ordinary join tokens, revoke | Change policy or admins, add gateways |

The gateway is the most valuable target. Give each trust zone its own gateway tag.

## Limits you must know

- **Withheld revocations.** A hostile or unreachable control server can keep a
  revocation from a gateway. `offline_max` in the policy bounds this (24 hours by
  default, set it lower for critical systems). After that the gateway refuses.
- **Metadata isn't hidden** from the control server or from members. Every member
  can read the policy.
- **Signatures are Ed25519**, which isn't post-quantum. Recorded traffic stays
  protected, but a future quantum computer could forge new statements.
- **Redaction is best effort.** A target that returns a credential in a changed
  form, for example reversed, gets past it. Don't expose such endpoints.
- **SSH recordings contain what people type**, including passwords for sudo. They
  are encrypted to the auditors only.
- **HTTP bodies aren't recorded**, only method, path, status and, for approvals,
  the approved call.
- **`ssh:shell` can't be limited by command.** Use `ssh:exec` with `context.simple`
  for agents, and least privilege on the target.
- **Raw TCP resources** are neither recorded nor inspected.
- **Keys are files**, locked with a passphrase. There is no TPM or HSM support. Protect the disk.
- **Security keys** confirm approvals and tasks only. Admin and auditor keys don't use them yet.
  - A security key has no screen. Malware on the laptop can show you one request and have you
    touch for another. Use a second approver for the critical targets.
  - Accept a new key only after comparing its code by phone or in person. An attacker with
    laptop and passphrase can offer a key too.
  - Approvals made without the key stop counting when the key comes into force.
- **Kubernetes.** Whoever may create pods can mount secrets of that namespace. Grant
  `k8s:write` per namespace and with approval. What goes through a forwarded port isn't recorded.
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
- **Online and last seen** come from the control servers and are not signed. Screens show
  them, no decision depends on them.
- **First contact** is pinned through the join token. Send tokens over a channel
  you trust, they are valid once and for 24 hours by default.
- **Break glass** with the admin's recovery key leaves no trace, by design: it works
  without any server. Keep the key in a safe, with a sign-out sheet.

## Status of assurance

Tested by its own unit and end-to-end tests, and scanned with govulncheck. **Not**
done: independent review, penetration test, formal analysis of the protocol,
long-term operation, load tests with many real nodes. Don't call it certified,
and don't put it in front of critical systems before an outside review.
