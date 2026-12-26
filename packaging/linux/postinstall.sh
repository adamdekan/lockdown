#!/bin/sh
# Nothing starts by itself: a node needs a join token first.
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
# After an update, whatever ran before runs the new version.
systemctl try-restart lockdown.service lockdown-control.service || true
