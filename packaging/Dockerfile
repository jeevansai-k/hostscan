# Builds static binaries that run on every distribution.
FROM rust:1.100.1-alpine3.23
RUN apk add --no-cache cmake g++ make musl-dev perl \
 && cargo install cargo-auditable --version 0.7.8 --locked --root /usr/local
