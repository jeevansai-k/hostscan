#!/bin/sh
# Creates the account for updates. Nothing starts by itself: the first download
# can be large, so that is up to the administrator.
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers hostscan.conf || true
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
