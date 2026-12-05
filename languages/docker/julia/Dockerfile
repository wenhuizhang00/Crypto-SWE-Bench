# Crypto-SWE-Bench round 2026.12 image for Julia (Julia 1.11.2 (SHA, Random stdlibs; ccall into OpenSSL_jll / libsodium_jll permitted)).
FROM julia:1.11.2-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
RUN julia -e 'using Pkg; Pkg.add(name="MbedTLS", version="1.1.9"); Pkg.add(name="HTTP", version="1.10.13"); Pkg.add(name="OpenSSL_jll", version="3.0.15"); Pkg.add(name="libsodium_jll", version="1.0.20"); Pkg.add(name="JSONWebTokens", version="1.1.1"); Pkg.precompile()'
RUN useradd -m -u 1000 csb || true
WORKDIR /work
