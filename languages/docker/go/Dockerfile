# Crypto-SWE-Bench round 2026.12 image for Go (Go 1.23.4 (crypto/*, crypto/tls, crypto/x509)).
FROM golang:1.23.4-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/csb/warm
RUN go mod init warm && go get golang.org/x/crypto@v0.31.0 && go get github.com/golang-jwt/jwt/v5@v5.2.1 && go mod download all
ENV GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off
RUN useradd -m -u 1000 csb || true
WORKDIR /work
