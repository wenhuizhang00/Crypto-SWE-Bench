# Crypto-SWE-Bench round 2026.12 image for Rust (Rust 1.83.0 (vendored crates, offline build)).
FROM rust:1.83.0-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/csb/warm
# Cargo.lock is resolved for rust-version 1.83: newer releases of transitive crates need a newer toolchain.
COPY warm/Cargo.toml warm/Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo fetch --locked && cargo build --release --locked
ENV CARGO_NET_OFFLINE=true
RUN useradd -m -u 1000 csb || true
WORKDIR /work
