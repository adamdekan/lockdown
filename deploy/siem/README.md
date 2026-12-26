# The log in your SIEM

`lockdown audit forward` checks the signed log and hands it over. It remembers its place, waits while the
SIEM is down, and starts again where it stopped. Run one per SIEM.

1. Let a service read the log. It can't open recordings. In the policy:

   ```yaml
   log_readers: ["tag:siem"]
   ```

2. Join a small machine with that tag:

   ```sh
   lockdown admin invite --kind service --name siem --tags tag:siem
   lockdown up --userspace --token-file FILE
   ```

3. Start the forwarder there, as a service that restarts:

   ```sh
   # Splunk: HTTP Event Collector, the token is in FILE
   lockdown audit forward --format splunk --to https://SPLUNK:8088/services/collector/event --key FILE

   # Microsoft Sentinel, on an Azure machine with a managed identity
   lockdown audit forward --format sentinel --to 'ADDRESS'
   # elsewhere, with a client secret in FILE
   lockdown audit forward --format sentinel --to 'ADDRESS' --tenant TENANT --client-id APP --key FILE

   # anything that takes a JSON array by POST
   lockdown audit forward --to https://HOST/PATH --key FILE
   ```

| Product | Set up |
|---|---|
| Sentinel | `az deployment group create -g GROUP --template-file sentinel.json --parameters workspace=NAME` makes the table, the data collection rule and twelve analytics rules. Its output `to` is ADDRESS. Give the identity the role Monitoring Metrics Publisher on that rule. |
| Splunk | Copy `splunk/*.conf` into the `local` directory of an app. Set your index in `macros.conf`. |

**Twice:** if the forwarder is killed in the moment between delivery and saving its place, one batch
comes again. Each event has a fixed `id` (`EventId` in Sentinel), and the rules count each id once.

**Tested:** the Splunk format against a receiver of our own. The Sentinel queries with Microsoft's parser, and
the token and upload calls against a stand-in. Not yet: a real Splunk or a real Sentinel workspace.

The rules live in `rules.yaml`. After a change run `python3 scripts/siem.py`.
Prometheus rules for servers, gateways and forwarder: [../monitoring](../monitoring/prometheus-rules.yaml).
Metrics need `--metrics ADDRESS`. They hold numbers only, but keep the address private.
