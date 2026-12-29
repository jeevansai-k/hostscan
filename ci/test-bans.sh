#!/bin/sh
# Proves that deny.toml really blocks a banned crate, using a local stand-in
# with a banned name. No network access is needed.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/src" "$work/banned/src"
touch "$work/src/lib.rs" "$work/banned/src/lib.rs"
cat > "$work/banned/Cargo.toml" <<'TOML'
[package]
name = "openssl-sys"
version = "0.0.0"
edition = "2024"
publish = false
TOML
cat > "$work/Cargo.toml" <<'TOML'
[package]
name = "uses-banned-crate"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
openssl-sys = { path = "banned" }
TOML

if output=$(cargo deny --manifest-path "$work/Cargo.toml" --config "$root/deny.toml" check bans 2>&1); then
    echo "FAIL: cargo deny accepted a banned crate" >&2
    exit 1
fi
# It must fail because of the ban, not for some other reason.
case $output in
    *"error[banned]"*) echo "ok: banned crate was rejected" ;;
    *) printf 'FAIL: unexpected error\n%s\n' "$output" >&2; exit 1 ;;
esac
