#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
here="$(cd "$(dirname "$0")" && pwd)"
if command -v cygpath >/dev/null 2>&1; then mount="$(cygpath -m "$here")"; else mount="$here"; fi
image="eclipse-temurin:21-jre"
version="1.7.4"
sha="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
url="https://github.com/tlaplus/tlaplus/releases/download/v$version/tla2tools.jar"
volume="tsidp-rust-tla"

usage() {
  echo "usage: formal/check.sh all | <Spec> <Config>" >&2
  echo "  all              run every line of formal/checks.txt and compare with the expected verdict" >&2
  echo "  <Spec> <Config>  run TLC on formal/<Spec>.tla with formal/<Config>.cfg and print its output" >&2
  exit 2
}

tlc() {
  docker volume create "$volume" >/dev/null
  docker run --rm -v "$volume:/tools" -v "$mount:/formal:ro" "$image" sh -c "
    set -e
    jar=/tools/tla2tools-$version.jar
    if ! echo '$sha  '\$jar | sha256sum -c - >/dev/null 2>&1; then
      curl -fsSL -o \$jar '$url'
      echo '$sha  '\$jar | sha256sum -c - >/dev/null
    fi
    mkdir /work && cp /formal/*.tla /formal/*.cfg /work/ && cd /work
    exec java -XX:+UseParallelGC -cp \$jar tlc2.TLC -workers auto -deadlock -config '$2.cfg' '$1.tla'
  "
}

verdict() {
  if grep -q 'Model checking completed. No error has been found.' "$1"; then echo pass
  elif grep -q -E 'Invariant .* is violated|Action property .* is violated|Temporal properties were violated' "$1"; then echo fail
  else echo error; fi
}

[ $# -ge 1 ] || usage
if [ "$1" = all ]; then
  out="$(mktemp -d)"
  bad=0
  while read -r spec cfg expect; do
    [ -n "$spec" ] || continue
    tlc "$spec" "$cfg" > "$out/$spec-$cfg.out" 2>&1 || true
    got="$(verdict "$out/$spec-$cfg.out")"
    states="$(grep -o '[0-9]* distinct states found' "$out/$spec-$cfg.out" | tail -1 || true)"
    if [ "$got" = "$expect" ]; then mark=ok; else mark=MISMATCH; bad=1; fi
    printf '%-9s %-22s %-22s expected %-5s got %-5s %s\n' "$mark" "$spec" "$cfg" "$expect" "$got" "$states"
    if [ "$mark" = MISMATCH ]; then sed 's/^/    /' "$out/$spec-$cfg.out" | tail -60; fi
  done < "$here/checks.txt"
  exit "$bad"
fi
[ $# -eq 2 ] || usage
tlc "$1" "$2"
