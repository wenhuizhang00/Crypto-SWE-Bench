# Crypto-SWE-Bench round 2026.12 image for TypeScript (TypeScript 5.7.2 on Node.js 22.12.0 (tsx 4.19.2)).
FROM node:22.12.0-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 build-essential && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/csb
RUN npm init -y >/dev/null && npm install --no-audit --no-fund typescript@5.7.2 tsx@4.19.2 @types/node@22.10.2 argon2@0.41.1 bcrypt@5.1.1 jose@5.9.6 @noble/curves@1.7.0 @noble/ciphers@1.1.3 pkijs@3.2.4
ENV NODE_PATH=/opt/csb/node_modules PATH=/opt/csb/node_modules/.bin:$PATH
RUN useradd -m -u 1000 csb || true
WORKDIR /work
