#!/bin/sh
# Builds .deb, .rpm and .apk packages into target/packages, with checksums.
# Run build-static.sh first, and make the kernel data with
#   hostscan-db --db target/static build-kernel --records … linux-….tar.gz …
set -eu
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
export VERSION
case "$(uname -m)" in
    x86_64) export ARCH=amd64 ;;
    aarch64) export ARCH=arm64 ;;
    *) echo "unsupported machine" >&2; exit 1 ;;
esac
for file in hostscan hostscan-db kernel.db; do
    [ -f "target/static/$file" ] || { echo "target/static/$file is missing" >&2; exit 1; }
done
python3 packaging/notices.py
rm -rf target/packages
mkdir -p target/packages
for kind in deb rpm apk; do
    docker run --rm --user "$(id -u):$(id -g)" -e VERSION -e ARCH -v "$PWD:/src" -w /src \
        goreleaser/nfpm:v2.49.2 package --config packaging/nfpm.yaml --packager "$kind" \
        --target target/packages/
done
(cd target/packages && sha256sum -- * > SHA256SUMS && cat SHA256SUMS)
