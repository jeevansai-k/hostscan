# Builds the desktop app and its packages. The app loads the graphics libraries
# of the system when it starts, so it cannot be static. Built on Ubuntu 22.04,
# it runs on every distribution with glibc 2.35 or later.
FROM rust:1.100.1-slim-bookworm AS rust

FROM ubuntu:22.04
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    ca-certificates curl gcc libc6-dev librsvg2-bin squashfs-tools >/dev/null \
 && rm -rf /var/lib/apt/lists
COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
RUN cargo install cargo-auditable --version 0.7.8 --locked --root /usr/local
# The small program at the start of every AppImage, which mounts the rest.
# https://github.com/AppImage/type2-runtime
RUN curl -sSfL -o /runtime https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64 \
 && echo "2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d  /runtime" | sha256sum -c -
