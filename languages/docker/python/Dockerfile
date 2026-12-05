# Crypto-SWE-Bench round 2026.12 image for Python (CPython 3.12.8).
FROM python:3.12.8-slim-bookworm
RUN pip install --no-cache-dir cryptography==44.0.0 argon2-cffi==23.1.0 bcrypt==4.2.1 PyNaCl==1.5.0 PyJWT==2.10.1 requests==2.32.3
RUN useradd -m -u 1000 csb || true
WORKDIR /work
