#!/bin/sh
# Checks the Sentinel queries with Microsoft's own KQL parser against the table
# in the template, and the Prometheus rules with promtool. Needs Docker.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
cp "$root"/e2e/siem/* "$w"
[ -z "${SSL_CERT_FILE:-}" ] || cp "$SSL_CERT_FILE" "$w/ca.crt"
[ ! -e "$w/ca.crt" ] || ca="-e SSL_CERT_FILE=/w/ca.crt"
kql() { docker run --rm --network host -e HTTPS_PROXY ${ca:-} -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -v "$w:/w" -v "$1:/s:ro" -w /w mcr.microsoft.com/dotnet/sdk:8.0-alpine dotnet run -- /s/sentinel.json; }
kql "$root/deploy/siem"
mkdir "$w/wrong"
sed 's/startswith \\"agent:/startwith \\"agent:/' "$root/deploy/siem/sentinel.json" > "$w/wrong/sentinel.json"
! kql "$w/wrong" || { echo "the parser accepts anything" >&2; exit 1; }
docker run --rm --entrypoint promtool -v "$root/deploy/monitoring:/m:ro" prom/prometheus:v3.9.1 check rules /m/prometheus-rules.yaml
