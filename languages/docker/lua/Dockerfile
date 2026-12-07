# Crypto-SWE-Bench round 2026.12 image for Lua (Lua 5.4.6 + LuaRocks 3.11.1).
FROM debian:bookworm-20241202-slim
RUN apt-get update && apt-get install -y --no-install-recommends lua5.4 liblua5.4-dev luarocks gcc make libssl-dev libargon2-dev python3 m4 git ca-certificates unzip && rm -rf /var/lib/apt/lists/*
RUN luarocks --lua-version 5.4 install luaossl 20220711-0 && luarocks --lua-version 5.4 install luasocket 3.1.0-1 && luarocks --lua-version 5.4 install luasec 1.3.2-1 && luarocks --lua-version 5.4 install argon2 3.0.1-1 && luarocks --lua-version 5.4 install bcrypt 2.3-1 && luarocks --lua-version 5.4 install basexx 0.4.1-1
RUN ln -sf /usr/bin/lua5.4 /usr/local/bin/lua
RUN useradd -m -u 1000 csb || true
WORKDIR /work
