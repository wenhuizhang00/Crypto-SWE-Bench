# Crypto-SWE-Bench round 2026.12 image for R (R 4.4.2 (CRAN snapshot 2024-12-01)).
FROM rocker/r-ver:4.4.2
RUN apt-get update && apt-get install -y --no-install-recommends python3 libssl-dev libsodium-dev libcurl4-openssl-dev && rm -rf /var/lib/apt/lists/*
RUN Rscript -e "options(repos = c(CRAN = 'https://packagemanager.posit.co/cran/2024-12-01')); install.packages(c('openssl', 'sodium', 'bcrypt', 'jose', 'curl', 'digest'))"
RUN useradd -m -u 1000 csb || true
WORKDIR /work
