#!/bin/sh
# "remove" comes from dpkg, 0 from rpm. An update leaves the services alone.
case "${1:-}" in remove | 0) ;; *) exit 0 ;; esac
if [ -e /etc/apparmor.d/lockdown ]; then
  if [ -d /sys/kernel/security/apparmor ]; then apparmor_parser -R /etc/apparmor.d/lockdown || true; fi
  rm -f /etc/apparmor.d/lockdown
fi
[ -d /run/systemd/system ] || exit 0
systemctl disable --now lockdown.service lockdown-control.service || true
