#!/bin/sh
# Builds the desktop app as a .deb and an AppImage into target/packages.
# Run build-static.sh and build-packages.sh first. Needs Docker.
set -eu
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
[ "$(uname -m)" = x86_64 ] || { echo "only x86-64 is supported" >&2; exit 1; }
for file in static/hostscan static/hostscan-db static/kernel.db notices.txt; do
    [ -f "target/$file" ] || { echo "target/$file is missing" >&2; exit 1; }
done
mkdir -p target/desktop target/desktop-cache target/packages
docker build -q -t hostscan-desktop-build packaging/desktop >/dev/null
run() {
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -v "$PWD/target/desktop-cache:/cache" \
        -w /src -e HOME=/cache -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target \
        -e RUSTFLAGS="--remap-path-prefix=/src=. --remap-path-prefix=/cache/cargo=cargo -C strip=symbols" \
        hostscan-desktop-build "$@"
}
run cargo auditable build --release --locked -p hostscan-gui
install -m 755 target/desktop-cache/target/release/hostscan-gui target/desktop/
# Up to 32 pixels, the mark has a simpler drawing without paws.
for size in 16 24 32 48 64 128 256; do
    drawing=hostscan
    [ "$size" -gt 32 ] || drawing=hostscan-small
    run rsvg-convert -w "$size" -h "$size" "packaging/desktop/$drawing.svg" -o "target/desktop/hostscan-$size.png"
done
run sh packaging/desktop/make-appimage.sh "$VERSION"
docker run --rm --user "$(id -u):$(id -g)" -e VERSION="$VERSION" -e ARCH=amd64 -v "$PWD:/src" -w /src \
    goreleaser/nfpm:v2.49.2 package --config packaging/desktop/nfpm.yaml --packager deb \
    --target target/packages/
(cd target/packages && rm -f SHA256SUMS && sha256sum -- hostscan* > SHA256SUMS && cat SHA256SUMS)
