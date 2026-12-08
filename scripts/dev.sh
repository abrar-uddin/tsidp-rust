#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
if command -v cygpath >/dev/null; then root="$(cygpath -m "$root")"; export MSYS_NO_PATHCONV=1; fi
image="rust:1-bookworm"
if [ $# -eq 0 ]; then set -- cargo build; fi
docker volume create tsidp-rust-cargo-registry >/dev/null
docker volume create tsidp-rust-target >/dev/null
tty_flag="-i"; if [ -t 0 ] && [ -t 1 ]; then tty_flag="-it"; fi
exec docker run --rm $tty_flag \
  -v "$root:/workspace" \
  -v tsidp-rust-cargo-registry:/usr/local/cargo/registry \
  -v tsidp-rust-target:/workspace/target \
  -w /workspace \
  -e CARGO_TERM_COLOR=always \
  "$image" "$@"
