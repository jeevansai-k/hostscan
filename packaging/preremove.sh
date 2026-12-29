#!/bin/sh
# An upgrade also runs this. RPM passes the number of versions that remain, and
# Debian says "upgrade".
case "${1:-0}" in
    1 | upgrade) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
    systemctl disable --now hostscan.timer >/dev/null 2>&1 || true
fi
