#!/bin/sh
# Builds static binaries into target/static. Needs Docker and nothing else.
set -eu
cd "$(dirname "$0")/.."
mkdir -p target/static target/static-cache
docker build -q -t hostscan-build packaging >/dev/null
# The source is read-only and the build runs as the current user.
docker run --rm --user "$(id -u):$(id -g)" \
    -v "$PWD:/src:ro" -v "$PWD/target/static-cache:/cache" -w /src \
    -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target \
    -e RUSTFLAGS="--remap-path-prefix=/src=. --remap-path-prefix=/cache/cargo=cargo -C strip=symbols" \
    hostscan-build cargo auditable build --release --locked -p hostscan -p hostscan-db
install -m 755 target/static-cache/target/release/hostscan \
    target/static-cache/target/release/hostscan-db target/static/
file target/static/hostscan target/static/hostscan-db 2>/dev/null || true
