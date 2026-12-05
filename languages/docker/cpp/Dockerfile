# Crypto-SWE-Bench round 2026.12 image for C++ (G++ 12.2 (C++20)).
FROM debian:bookworm-20241202-slim
RUN apt-get update && apt-get install -y --no-install-recommends g++ gcc make python3 libssl-dev=3.0.15-1~deb12u1 libsodium-dev=1.0.18-1 libargon2-dev=0~20171227-0.3+deb12u1 libcurl4-openssl-dev=7.88.1-10+deb12u8 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 csb || true
WORKDIR /work
