# Crypto-SWE-Bench round 2026.12 image for Rust (Rust 1.83.0 (vendored crates, offline build)).
FROM rust:1.83.0-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/csb/warm
RUN cargo init --name warm >/dev/null && cargo add aes-gcm@=0.10.3 >/dev/null && cargo add chacha20poly1305@=0.10.1 >/dev/null && cargo add aes-kw@=0.2.1 >/dev/null && cargo add argon2@=0.5.3 >/dev/null && cargo add bcrypt@=0.16.0 >/dev/null && cargo add scrypt@=0.11.0 >/dev/null && cargo add pbkdf2@=0.12.2 >/dev/null && cargo add hkdf@=0.12.4 >/dev/null && cargo add hmac@=0.12.1 >/dev/null && cargo add sha2@=0.10.8 >/dev/null && cargo add sha1@=0.10.6 >/dev/null && cargo add ed25519-dalek@=2.1.1 >/dev/null && cargo add x25519-dalek@=2.0.1 >/dev/null && cargo add p256@=0.13.2 >/dev/null && cargo add rsa@=0.9.7 >/dev/null && cargo add rand@=0.8.5 >/dev/null && cargo add subtle@=2.6.1 >/dev/null && cargo add base64@=0.22.1 >/dev/null && cargo add hex@=0.4.3 >/dev/null && cargo add rustls@=0.23.19 >/dev/null && cargo add rustls-pemfile@=2.2.0 >/dev/null && cargo add rustls-webpki@=0.102.8 >/dev/null && cargo add ureq@=2.12.1 >/dev/null && cargo add jsonwebtoken@=9.3.0 >/dev/null && cargo add serde_json@=1.0.133 >/dev/null && cargo fetch && cargo build --release
ENV CARGO_NET_OFFLINE=true
RUN useradd -m -u 1000 csb || true
WORKDIR /work
