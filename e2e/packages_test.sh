#!/bin/sh
# Installs, updates and removes the packages from dist/ in real systems. Needs Docker.
set -eu
cd "$(dirname "$0")/../dist"
D=$PWD
docker run --rm -v "$D:/d:ro" debian:13-slim sh -ec 'dpkg -i /d/lockdown_*_amd64.deb >/dev/null; lockdown version; mkdir -p /var/lib/lockdown; echo x > /var/lib/lockdown/keep
  dpkg -r lockdown >/dev/null; test ! -e /usr/bin/lockdown; test -e /var/lib/lockdown/keep; echo "Debian: installed and removed, keys kept"'
docker run --rm -v "$D:/d:ro" ubuntu:24.04 sh -ec 'mkdir -p /etc/apparmor.d/abi; touch /etc/apparmor.d/abi/4.0; dpkg -i /d/lockdown_*_amd64.deb >/dev/null; test -e /etc/apparmor.d/lockdown; dpkg -r lockdown >/dev/null; test ! -e /etc/apparmor.d/lockdown; echo "Ubuntu: profile for confined agents installed and removed"'
docker run --rm -v "$D:/d:ro" fedora:latest sh -ec 'rpm -i --nosignature /d/lockdown-*.x86_64.rpm; lockdown version; rpm -V lockdown; rpm -U --force --nosignature /d/lockdown-*.x86_64.rpm
  rpm -e lockdown; test ! -e /usr/bin/lockdown; echo "Fedora: installed, updated and removed"'
# This image of kind runs systemd, so the services are real.
docker run -d --rm --privileged --name lockdown-pkg -v "$D:/d:ro" kindest/node:v1.36.1 >/dev/null
trap 'docker rm -f lockdown-pkg >/dev/null' EXIT
sleep 6
docker exec -i lockdown-pkg sh -s <<'IN'
set -e
dpkg -i /d/lockdown_*_amd64.deb >/dev/null
cd /root; umask 077; echo a-synthetic-test-passphrase > pw
ip=$(hostname -I | awk '{print $1}')
lockdown init --name lab --url "https://$ip:8443" --admin root@lab.test --passphrase-file pw --dir net >/dev/null
mkdir -p /var/lib/lockdown-control; cp net/server/* /var/lib/lockdown-control/
systemctl enable -q --now lockdown-control; sleep 2
lockdown admin invite --kind gateway --name gw --tags tag:gw --admin-dir net/admin --passphrase-file pw > t
timeout 6 lockdown up --dir /var/lib/lockdown --token-file t >/dev/null 2>&1 || true
systemctl enable -q --now lockdown; sleep 4
lockdown status | grep -q "control: connected"
a=$(systemctl show -p MainPID --value lockdown); dpkg -i /d/lockdown_*_amd64.deb >/dev/null; sleep 3
test "$a" != "$(systemctl show -p MainPID --value lockdown)"; systemctl is-active -q lockdown lockdown-control
dpkg -r lockdown >/dev/null 2>&1
! systemctl is-active -q lockdown; ! systemctl is-active -q lockdown-control; test -s /var/lib/lockdown/ledger.json
echo "systemd: control server and gateway ran as services, restarted by the update, stopped by the removal"
IN
echo "packages work"
