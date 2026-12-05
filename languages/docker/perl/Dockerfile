# Crypto-SWE-Bench round 2026.12 image for Perl (Perl 5.40.0).
FROM perl:5.40.0-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 gcc make libssl-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
RUN cpanm --notest CryptX@0.084 Crypt::Argon2@0.022 Crypt::Bcrypt@0.011 Crypt::URandom@0.53 IO::Socket::SSL@2.089 Net::SSLeay@1.94 Crypt::JWT@0.035 Crypt::OpenSSL::VerifyX509@0.20
RUN useradd -m -u 1000 csb || true
WORKDIR /work
