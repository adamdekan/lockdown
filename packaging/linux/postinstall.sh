#!/bin/sh
# Ubuntu 23.10 and newer let a program confine others only with a profile. The
# folder abi/4.0 is there exactly on systems that know this kind of profile.
if [ -d /etc/apparmor.d ] && [ -e /etc/apparmor.d/abi/4.0 ]; then
  cp /usr/share/lockdown/apparmor /etc/apparmor.d/lockdown
  if [ -d /sys/kernel/security/apparmor ]; then apparmor_parser -r /etc/apparmor.d/lockdown || true; fi
fi
# Nothing starts by itself: a node needs a join token first.
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
# After an update, whatever ran before runs the new version.
systemctl try-restart lockdown.service lockdown-control.service || true
