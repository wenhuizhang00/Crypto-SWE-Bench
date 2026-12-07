#!/bin/sh
# Build Crypto-SWE-Bench language images (tag csb/<lang>:2026.12)
cd "$(dirname "$0")/.."
for lang in "$@"; do
  echo "=== building $lang $(date +%T)"
  if docker build --progress=plain -t "csb/$lang:2026.12" "languages/docker/$lang" > "/tmp/csb-build-$lang.log" 2>&1; then
    echo "=== OK $lang $(date +%T)"
  else
    echo "=== FAIL $lang $(date +%T)"; tail -20 "/tmp/csb-build-$lang.log"
  fi
done
