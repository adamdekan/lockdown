#!/bin/sh
# From nothing to a running private network with a gateway on one host.
#
#   deploy/quickstart.sh NAME ADMIN_EMAIL PUBLIC_HOST [DIRECTORY]
#
# PUBLIC_HOST is the name or address under which other devices reach this host.
# You are asked for one passphrase, it protects the admin key and is the only way
# to use it. For unattended use set LOCKDOWN_PASSPHRASE_FILE.
set -eu
[ $# -ge 3 ] || { sed -n '2,9p' "$0" | cut -c3-; exit 2; }
name=$1 admin=$2 host=$3 dir=${4:-$PWD/quickstart}
here=$(cd "$(dirname "$0")" && pwd)
port=${LOCKDOWN_PORT:-8443}
export LOCKDOWN_IMAGE=${LOCKDOWN_IMAGE:-lockdown:local}
LOCKDOWN_UID=$(id -u) LOCKDOWN_GID=$(id -g)
export LOCKDOWN_UID LOCKDOWN_GID LOCKDOWN_DIR="$dir"
[ ! -e "$dir/admin" ] || { echo "$dir already holds a network" >&2; exit 1; }
umask 077
mkdir -p "$dir/gateway"

docker image inspect "$LOCKDOWN_IMAGE" >/dev/null 2>&1 || docker build -t "$LOCKDOWN_IMAGE" "$here/.."
pass=${LOCKDOWN_PASSPHRASE_FILE:-}
if [ -z "$pass" ]; then
  pass=$(mktemp)
  trap 'rm -f "$pass"' EXIT INT TERM
  printf 'New admin passphrase (12 characters or more): ' >&2
  stty -echo; read -r p; stty echo; echo >&2
  printf %s "$p" > "$pass"
fi
ld() {
  docker run --rm --network host --user "$LOCKDOWN_UID:$LOCKDOWN_GID" -v "$dir:/w" -v "$pass:/pass:ro" -w /w "$LOCKDOWN_IMAGE" "$@"
}
ld init --dir /w --name "$name" --admin "$admin" --url "https://$host:$port" --passphrase-file /pass --stun-port "${LOCKDOWN_STUN_PORT:-3478}"
docker compose -f "$here/compose.yaml" up -d control
adm() { ld admin "$@" --admin-dir /w/admin --passphrase-file /pass; }
i=0
until adm nodes >/dev/null 2>&1; do
  i=$((i + 1))
  [ $i -lt 30 ] || { echo "the control server does not answer at https://$host:$port" >&2; docker compose -f "$here/compose.yaml" logs --tail 20 control >&2; exit 1; }
  sleep 1
done
auditor=$(ld keygen --out /w/admin/auditor.key --passphrase-file /pass | tail -n 1)
# Keep the addresses that init wrote, take the rules from the example.
{ sed -n '/^control:/,/^groups:/{/^groups:/!p;}' "$dir/policy.yaml"
  sed -e "s|@ADMIN@|$admin|g" -e "s|@AUDITOR@|$auditor|g" "$here/policy.example.yaml"; } > "$dir/policy.new"
mv "$dir/policy.new" "$dir/policy.yaml"
adm policy apply /w/policy.yaml
adm invite --kind gateway --name gw1 --tags tag:gw > "$dir/gateway/join.token"
docker compose -f "$here/compose.yaml" up -d gateway
adm invite --user "$admin" > "$dir/$admin.token"
cat <<END

Lockdown is running. Files are in $dir

Next, on your own device:
  1. copy $dir/$admin.token there (it admits one device, once)
  2. sudo lockdown up --token-file $admin.token --accept-routes
  3. lockdown status

Then edit policy.yaml, apply it with: lockdown admin policy apply policy.yaml
Keep $dir/admin offline. Without it nobody can change this network.
END
