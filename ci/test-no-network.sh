#!/bin/sh
# Proves that the scanner, which may run as root, contains no HTTP or TLS code.
set -eu
cd "$(dirname "$0")/.."

crates=$(cargo tree --locked -p hostscan -e normal,build --prefix none | cut -d' ' -f1 | sort -u)
network='^(ureq|reqwest|hyper|curl|attohttpc|minreq|h2|http|httparse|rustls|native-tls|openssl|aws-lc-rs|ring|tokio|hs-feeds)(-|$)'
if found=$(echo "$crates" | grep -E "$network"); then
    printf 'FAIL: hostscan contains network code:\n%s\n' "$found" >&2
    exit 1
fi
# The desktop app starts hostscan-db for downloads and has no such code either.
# It talks to the desktop over a local socket (zbus).
app=$(cargo tree --locked -p hostscan-gui -e normal,build --prefix none --target x86_64-unknown-linux-gnu | cut -d' ' -f1 | sort -u)
if found=$(echo "$app" | grep -E "$network"); then
    printf 'FAIL: hostscan-gui contains network code:\n%s\n' "$found" >&2
    exit 1
fi
# The pattern must be able to match, or this test means nothing.
cargo tree --locked -p hostscan-db -e normal,build --prefix none | cut -d' ' -f1 | grep -qE "$network"
echo "ok: no network code among the $(echo "$crates" | wc -l) crates in hostscan and the $(echo "$app" | wc -l) in hostscan-gui"
