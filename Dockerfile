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
RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml .release-please-manifest.json ./
COPY crates crates
RUN set -eu; \
    target="$(rustc -vV | sed -n 's/^host: \(.*\)-gnu$/\1-musl/p')"; \
    test -n "$target"; \
    rustup target add "$target"; \
    CC=musl-gcc cargo build --release --locked --target "$target" -p charter; \
    install -D "target/$target/release/charter" /rootfs/usr/local/bin/charter; \
    install -d -m 1777 /rootfs/tmp
FROM scratch
COPY --from=builder /rootfs/ /
USER 65532:65532
RUN --network=none ["/usr/local/bin/charter", "--help"]
ENTRYPOINT ["/usr/local/bin/charter"]
