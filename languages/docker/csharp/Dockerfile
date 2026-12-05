# Crypto-SWE-Bench round 2026.12 image for C# (.NET 8 (System.Security.Cryptography, SslStream)).
FROM mcr.microsoft.com/dotnet/sdk:8.0.404-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/csb/warm
RUN dotnet new console -o . --force >/dev/null && dotnet add package Konscious.Security.Cryptography.Argon2 --version 1.3.1 && dotnet add package BCrypt.Net-Next --version 4.0.3 && dotnet add package NSec.Cryptography --version 24.4.0 && dotnet add package BouncyCastle.Cryptography --version 2.4.0 && dotnet add package Microsoft.IdentityModel.JsonWebTokens --version 8.2.0 && dotnet restore
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
RUN useradd -m -u 1000 csb || true
WORKDIR /work
