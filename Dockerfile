FROM rust:1.100.1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml .release-please-manifest.json ./
COPY crates crates
RUN cargo build --release --locked -p charter
FROM debian:bookworm-slim
COPY --from=builder /src/target/release/charter /usr/local/bin/charter
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/charter"]
