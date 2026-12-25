#!/bin/sh
# Runs deploy/quickstart.sh for real in Docker, joins a device and calls the
# demo service through the containerised gateway. Cleans up after itself.
set -eu
cd "$(dirname "$0")/.."
w=$(mktemp -d)
ip=$(ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
curl() { command curl -s --noproxy '' "$@"; }
finish() {
  kill $up $web 2>/dev/null || true
  LOCKDOWN_DIR=$w/net docker compose -f deploy/compose.yaml down -t 2 >/dev/null 2>&1 || true
  rm -rf "$w"
}
up= web=
trap finish EXIT
ld=$PWD/bin/lockdown
printf 'synthetic quickstart passphrase' > "$w/pass"
printf 'synthetic-demo-token' > "$w/token"
LOCKDOWN_PASSPHRASE_FILE=$w/pass deploy/quickstart.sh demo admin@example.test "$ip" "$w/net"
python3 -I e2e/target_api.py 0.0.0.0 "$w/token" >"$w/web.log" 2>&1 & web=$!
"$ld" admin secret put demo-token --value-file "$w/token" --admin-dir "$w/net/admin" --passphrase-file "$w/pass"
"$ld" up --userspace --proxy 127.0.0.1:11080 --dir "$w/dev" --token-file "$w/net/admin@example.test.token" --passphrase-file "$w/pass" >"$w/up.log" 2>&1 & up=$!
i=0
until "$ld" status --dir "$w/dev" 2>/dev/null | grep -q "gw1.*true"; do i=$((i+1)); [ $i -lt 40 ] || { cat "$w/up.log"; exit 1; }; sleep 0.5; done
"$ld" status --dir "$w/dev"
get() { curl -m 10 -x "http://lockdown:$(cat "$w/dev/proxy.cred")@127.0.0.1:11080" "$@"; }
r=$(get http://demo/tickets); echo "read:  $r"
echo "$r" | grep -q "disk almost full"
r=$(get -d '{"title":"x"}' http://demo/tickets); echo "write: $r"
echo "$r" | grep -q approval_required
r=$(command curl -s --noproxy '*' http://127.0.0.1:8080/tickets); echo "without the gateway: $r"
echo "$r" | grep -q "bad token"
docker compose -f deploy/compose.yaml ps --format '{{.Service}} {{.Status}}' 2>/dev/null || LOCKDOWN_DIR=$w/net docker compose -f deploy/compose.yaml ps --format '{{.Service}} {{.Status}}'
echo "quick start works"
