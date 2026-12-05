# Crypto-SWE-Bench round 2026.12 image for Elixir (Elixir 1.17.3 / Erlang OTP 27 (:crypto, :public_key, :ssl)).
FROM elixir:1.17.3-otp-27
RUN apt-get update && apt-get install -y --no-install-recommends python3 build-essential && rm -rf /var/lib/apt/lists/*
RUN mix local.hex --force && mix local.rebar --force
ENV MIX_ENV=prod
RUN useradd -m -u 1000 csb || true
WORKDIR /work
WORKDIR /opt/csb/warm
COPY mix.exs /opt/csb/warm/mix.exs
RUN mkdir -p lib && mix deps.get && mix deps.compile
ENV CSB_DEPS_PATH=/opt/csb/warm/deps
WORKDIR /work
