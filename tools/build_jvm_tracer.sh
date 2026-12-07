#!/bin/sh
# Rebuild csb/tracers/jvm/csb-tracer.jar, the -javaagent runtime tracer for Java/Kotlin/Scala solutions, from
# csb/tracers/jvm/src inside the pinned csb/java image (the jar is committed; the solution images only mount it).
# Entry timestamps are fixed so that rebuilding unchanged sources gives a byte-identical jar.
set -eu
cd "$(dirname "$0")/.."
image="csb/java:2026.12"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/csb/tracers/jvm:/tracer" -w /tracer "$image" sh -euc '
  out=$(mktemp -d)
  javac --release 21 -encoding UTF-8 -Xlint:all,-deprecation -d "$out/classes" $(find src -name "*.java" | sort)
  printf "Premain-Class: csb.trace.Agent\n" > "$out/manifest.txt"
  jar --create --file csb-tracer.jar --manifest "$out/manifest.txt" --date 2026-12-01T00:00:00Z -C "$out/classes" .
  rm -rf "$out"
'
echo "built csb/tracers/jvm/csb-tracer.jar"
