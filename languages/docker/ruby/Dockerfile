# Crypto-SWE-Bench round 2026.12 image for Ruby (Ruby 3.3.6 (openssl gem 3.2)).
FROM ruby:3.3.6-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 build-essential libsodium23 && rm -rf /var/lib/apt/lists/*
RUN gem install --no-document bcrypt:3.1.20 argon2:2.3.2 rbnacl:7.1.2 jwt:2.9.3
RUN useradd -m -u 1000 csb || true
WORKDIR /work
