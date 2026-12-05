# Crypto-SWE-Bench round 2026.12 image for PHP (PHP 8.3.14 (ext-sodium, ext-openssl, password_hash)).
FROM php:8.3.14-cli-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 unzip libargon2-dev && rm -rf /var/lib/apt/lists/*
COPY --from=composer:2.8.3 /usr/bin/composer /usr/bin/composer
WORKDIR /opt/csb
RUN composer require --no-interaction firebase/php-jwt:6.10.2 phpseclib/phpseclib:3.0.43
RUN useradd -m -u 1000 csb || true
WORKDIR /work
