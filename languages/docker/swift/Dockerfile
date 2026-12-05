# Crypto-SWE-Bench round 2026.12 image for Swift (Swift 6.0.3 (Linux)).
FROM swift:6.0.3-noble
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/csb/warm
COPY Package.swift /opt/csb/warm/Package.swift
RUN mkdir -p Sources/Solution && echo 'print("warm")' > Sources/Solution/main.swift && swift build -c release
RUN useradd -m -u 1000 csb || true
WORKDIR /work
