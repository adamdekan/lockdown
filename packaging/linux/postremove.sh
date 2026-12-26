#!/bin/sh
# Keys and logs in /var/lib/lockdown stay. Delete them yourself after you have
# revoked the device.
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
