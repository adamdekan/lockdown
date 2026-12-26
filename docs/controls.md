# Controls

What the product can contribute. It doesn't make an organisation compliant.
Processes, risk decisions and evidence remain yours.

| Requirement | Contribution | Gap you must close |
|---|---|---|
| ISO/IEC 27001:2022 A.5.15, A.5.18, A.8.3 access | Default deny, one signed policy with tests, history of versions | Do the review on schedule. The access review page computes who can do what and exports it with a column for the decision |
| A.5.16 identities | One identity per device and agent, with an expiry | Connect your identity provider over SCIM, so that leavers are removed. Joiners need an invitation |
| A.5.17 authentication information | Users don't receive credentials, rotation | Rotation covers PostgreSQL, MySQL, MariaDB and SSH keys only |
| A.8.2 privileged access | Time limits, approvals, two-person rule for policy | Who approves whom |
| A.8.5 secure authentication | Fresh sign-on, separate approval passphrase, FIDO2 key or phone passkey per approval | MFA for the sign-on comes from your identity provider. Hand out and collect the keys |
| A.8.15, A.8.16 logging, monitoring | Signed log, evidence file per task with an offline checker, recordings with a storage period, signed deletion and legal hold, forwarding to a SIEM with rules, metrics | Alerts and retention in your SIEM |
| A.8.20, A.8.22 networks | Segmentation by identity | |
| A.8.24 cryptography | WireGuard with ML-KEM-768, TLS 1.3, age | Key ceremony for admin keys |
| A.5.29, A.8.14 continuity | Redundant servers, offline operation, break glass, verified backup and restore | Daily backup, kept elsewhere, and a restore drill |
| NIS2 Art. 21(2)(b), (c), (h), (i), (j) | Kill switch and evidence, continuity, cryptography, access control, secured communication | (a), (d), (e), (f), (g) are organisational |
| EU AI Act Art. 12 records | Every agent action with agent, person, task, purpose and rule, as one file per task | Applies to high-risk systems, logs of the model itself aren't covered |
| EU AI Act Art. 14 oversight | Exact-call approval, mandates, stop button, both also from the phone | Approver training, and avoiding routine clicking |
| EU AI Act Art. 26(5), (6) deployers | Logs you hold yourself | Set `recordings.keep`, at least six months where Art. 26(6) applies |

Recordings and logs contain personal data. Before you record staff, settle the
legal basis, works council and retention (GDPR).
