# Crypto-SWE-Bench round 2026.12 image for C (GCC 12.2 (C17)).
FROM debian:bookworm-20241202-slim
# Pinned package versions are installed from the Debian archive as of the base image date.
RUN rm -f /etc/apt/sources.list.d/debian.sources && printf '%s\n' \
    'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20241202T000000Z bookworm main' \
    'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20241202T000000Z bookworm-updates main' \
    'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20241202T000000Z bookworm-security main' \
    > /etc/apt/sources.list
RUN apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends gcc libc6-dev make python3 libssl-dev=3.0.15-1~deb12u1 libsodium-dev=1.0.18-1 libargon2-dev=0~20171227-0.3+deb12u1 libcurl4-openssl-dev=7.88.1-10+deb12u8 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 csb || true
WORKDIR /work
