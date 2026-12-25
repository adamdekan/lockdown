# Security model

## Who can do what

| Attacker controls | Can | Can't |
|---|---|---|
| Control server and its database | See names, addresses, policy text, who asked for what kind of access and when. Withhold or delay updates, including revocations. Stop new approvals | Forge policy, identities or approvals. Read secrets, request details, SQL, commands or recordings. Change or cut the log unnoticed, as long as gateways can be asked |
| Relay | See which nodes talk, when and how much. Drop packets | Read or change traffic |
| An AI agent, or its host | Use what its task and policy allow at that moment, once per approval where that is set | Get a credential, extend its task, approve, act for its sponsor |
| A person's laptop, without the passphrase | Use that person's standing access until revoked | Approve, start tasks, kill |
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
- **Keys are files.** There is no TPM, HSM or FIDO2 support yet. Protect the disk.
- **First contact** is pinned through the join token. Send tokens over a channel
  you trust, they are valid once and for 24 hours by default.
- **Break glass** with the admin's recovery key leaves no trace, by design: it works
  without any server. Keep the key in a safe, with a sign-out sheet.

## Status of assurance

Tested by its own unit and end-to-end tests, and scanned with govulncheck. **Not**
done: independent review, penetration test, formal analysis of the protocol,
long-term operation, load tests with many real nodes. Don't call it certified,
and don't put it in front of critical systems before an outside review.
