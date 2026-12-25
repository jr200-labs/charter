# syntax=docker/dockerfile:1
# Shared Rust builder published with GAT shared-v0.1.164 for linux/amd64.
ARG GAT_RUST_BUILDER=ghcr.io/jr200-labs/gat-rust-builder@sha256:6b0ef040ea774810436afc75910a50a8401d26d0b3f2cd06720b1c25362c107c
FROM ${GAT_RUST_BUILDER} AS rust-amd64
# The shared image currently has no linux/arm64 manifest.
FROM rust:1.100.1-bookworm AS rust-arm64

# Select the local build stage for the target architecture.
# hadolint ignore=DL3006
FROM rust-${TARGETARCH} AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml .release-please-manifest.json ./
COPY crates crates
RUN cargo build --release --locked -p charter
# Reqwest uses the platform trust store for HTTPS on Linux.
RUN set -eu; \
    install -D target/release/charter /rootfs/usr/local/bin/charter; \
    install -d -m 1777 /rootfs/tmp; \
    ldd /rootfs/usr/local/bin/charter > /tmp/charter.libs; \
    if grep -q 'not found' /tmp/charter.libs; then cat /tmp/charter.libs >&2; exit 1; fi; \
    awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }' /tmp/charter.libs \
        | sort -u | xargs -r cp -L --parents -t /rootfs; \
    cp --parents /etc/nsswitch.conf /etc/ssl/certs/ca-certificates.crt /rootfs
FROM scratch
COPY --from=builder /rootfs/ /
USER 65532:65532
RUN --network=none ["/usr/local/bin/charter", "--help"]
ENTRYPOINT ["/usr/local/bin/charter"]
