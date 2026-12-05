# Crypto-SWE-Bench round 2026.12 image for Dart (Dart 3.6.0 (dart:io TLS)).
FROM dart:3.6.0-sdk
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/csb/warm
RUN dart create -t console warm --force >/dev/null && cd warm && dart pub add cryptography:2.7.0 && dart pub add pointycastle:3.9.1 && dart pub add crypto:3.0.6 && dart pub add dart_jsonwebtoken:2.14.2 && dart pub add bcrypt:1.1.3
ENV PUB_CACHE=/root/.pub-cache
RUN useradd -m -u 1000 csb || true
WORKDIR /work
