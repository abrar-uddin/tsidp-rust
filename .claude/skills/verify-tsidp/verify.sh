#!/usr/bin/env bash
# Drive a real tsidp-server for verification. See SKILL.md next to this file.
#
#   verify.sh up                      build this checkout and start the server in its own container
#   verify.sh doctor                  read-only: is this instance worth driving?
#   verify.sh curl <label> <args...>  run curl inside the container, record a transcript, print it
#   verify.sh exec <label> <cmd...>   run a command inside the container, record a transcript, print it
#   verify.sh jwt <label> <transcript> [field]  decode the claims of a JWT in a saved transcript (field: id_token)
#   verify.sh pkce <label>              make a PKCE verifier and its S256 challenge
#   verify.sh logs                    save and print the server log
#   verify.sh down                    remove the container this run started (evidence stays)
#
# RUN_ID (default "default") names the instance: container tsidp-verify-$RUN_ID,
# evidence in .verify/$RUN_ID/. Nothing is published to the host, so instances
# with different RUN_IDs never collide.
set -euo pipefail

export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'   # Git Bash: leave /paths in arguments alone

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
run="${RUN_ID:-default}"
name="tsidp-verify-$run"
evidence="$root/.verify/$run"
image="rust:1-bookworm"
target_volume="${TSIDP_VERIFY_TARGET_VOLUME:-tsidp-rust-target}"
identity="${TSIDP_VERIFY_IDENTITY:-alice@example.com}"
extra_flags="${TSIDP_VERIFY_FLAGS:-}"
bin=/workspace/target/debug/tsidp-server

# Docker Desktop on Windows wants C:/... for bind mounts, not /c/...
host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

die() { echo "verify: $*" >&2; exit 1; }

state() { local s; if s=$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null) && [ -n "$s" ]; then echo "$s"; else echo absent; fi; }

require_running() {
  [ "$(state)" = running ] || die "container $name is $(state); run 'verify.sh up' (and 'verify.sh logs' if it exited)"
}

# Next transcript path: .verify/<run>/NN-<label>.txt
transcript() {
  mkdir -p "$evidence"
  local n
  n=$(find "$evidence" -maxdepth 1 -name '[0-9][0-9]-*.txt' | wc -l)
  printf '%s/%02d-%s.txt' "$evidence" "$((n + 1))" "$1"
}

cmd_up() {
  [ "$(state)" = absent ] || die "container $name already exists ($(state)); use another RUN_ID or run 'verify.sh down' first"
  mkdir -p "$evidence"
  docker volume create tsidp-rust-cargo-registry >/dev/null
  docker volume create "$target_volume" >/dev/null
  # Build inside the container that then serves, so the binary always matches the mounted checkout.
  docker run -d --name "$name" \
    --label tsidp-verify.run="$run" \
    -v "$(host_path "$root"):/workspace" \
    -v tsidp-rust-cargo-registry:/usr/local/cargo/registry \
    -v "$target_volume":/workspace/target \
    -w /workspace \
    "$image" sh -c "touch /tmp/verify-started && cargo build --locked && exec $bin --dev-identity '$identity' --state-dir /tmp/tsidp-state --listen 127.0.0.1:8443 --cluster-listen 127.0.0.1:8080 --admin-listen 127.0.0.1:9464 --enable-sts --log info $extra_flags" >/dev/null
  echo "verify: started $name, waiting for build and readiness (a cold build takes minutes)"
  local deadline=$(( $(date +%s) + ${TSIDP_VERIFY_TIMEOUT:-900} ))
  while :; do
    [ "$(state)" = running ] || { docker logs --tail 40 "$name" >&2 || true; die "container exited before becoming ready (logs above)"; }
    if docker exec "$name" sh -c "[ -x $bin ] && $bin --check-ready --admin-listen 127.0.0.1:9464" >/dev/null 2>&1; then break; fi
    [ "$(date +%s)" -lt "$deadline" ] || die "not ready after ${TSIDP_VERIFY_TIMEOUT:-900}s; see 'verify.sh logs'"
    sleep 2
  done
  echo "verify: ready. evidence dir: $evidence"
}

cmd_doctor() {
  local ok=0
  echo "container:  $name ($(state))"
  [ "$(state)" = running ] || { echo "doctor: FAIL - not running"; exit 1; }
  local src
  src=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/workspace"}}{{.Source}}{{end}}{{end}}' "$name")
  echo "checkout:   $src (this checkout: $(host_path "$root"))"
  echo "started:    $(docker inspect -f '{{.State.StartedAt}}' "$name")"
  echo "command:    $(docker inspect -f '{{join .Config.Cmd " "}}' "$name")"
  if docker exec "$name" "$bin" --check-ready --admin-listen 127.0.0.1:9464 >/dev/null 2>&1; then echo "readyz:     ready"; else echo "readyz:     NOT READY"; ok=1; fi
  echo "version:    $(docker exec "$name" curl -sS --max-time 5 127.0.0.1:9464/version 2>&1 || true)"
  echo "readyz:     $(docker exec "$name" curl -sS --max-time 5 127.0.0.1:9464/readyz 2>&1 || true)"
  # A source file changed after this container started building means the server runs stale code.
  local stale
  stale=$(docker exec "$name" sh -c "find /workspace/src /workspace/Cargo.toml /workspace/Cargo.lock -newer /tmp/verify-started -type f | head -5" 2>/dev/null || true)
  if [ -n "$stale" ]; then echo "build:      STALE - changed since this instance was built:"; echo "$stale" | sed 's/^/              /'; ok=1; else echo "build:      no source change since this instance was built"; fi
  echo "evidence:   $evidence"
  if [ "$ok" = 0 ]; then echo "doctor: OK"; else echo "doctor: FAIL - run 'verify.sh down' then 'verify.sh up'"; exit 1; fi
}

record() { # record <label> <display command> <docker exec args...>
  local label="$1" shown="$2"; shift 2
  require_running
  local out rc=0
  out="$(transcript "$label")"
  { echo "\$ $shown"; echo; } > "$out"
  docker exec "$name" "$@" >> "$out" 2>&1 || rc=$?
  { echo; echo "[exit $rc]"; } >> "$out"
  cat "$out"
  echo "[saved $out]" >&2
  return "$rc"
}

cmd_curl() {
  [ $# -ge 2 ] || die "usage: verify.sh curl <label> <curl args...>"
  local label="$1"; shift
  # -i keeps status line and headers in the proof; -sS keeps progress noise out.
  record "$label" "curl $*" curl -sS -i --max-time 20 "$@"
}

cmd_exec() {
  [ $# -ge 2 ] || die "usage: verify.sh exec <label> <command...>"
  local label="$1"; shift
  record "$label" "$*" "$@"
}

cmd_jwt() {
  [ $# -ge 2 ] || die "usage: verify.sh jwt <label> <transcript file> [id_token|access_token]"
  local label="$1" file="$2" field="${3:-id_token}" tok
  [ -f "$file" ] || die "no such transcript: $file"
  tok=$(grep -o "\"$field\":\"[^\"]*\"" "$file" | head -1 | cut -d'"' -f4)
  [ -n "$tok" ] || die "no $field in $file"
  # Decoding only: the signature is not checked here. Fetch /.well-known/jwks.json for that.
  record "$label" "decode $field claims from $(basename "$file")" sh -c 'p=$(printf %s "$1" | cut -d. -f2 | tr "_-" "/+"); while [ $(( ${#p} % 4 )) -ne 0 ]; do p="$p="; done; printf %s "$p" | base64 -d; echo' sh "$tok"
}

cmd_pkce() {
  [ $# -ge 1 ] || die "usage: verify.sh pkce <label>"
  record "$1" "new PKCE verifier and S256 challenge" sh -c 'v=$(openssl rand -hex 32); echo "verifier=$v"; printf "challenge="; printf %s "$v" | openssl dgst -sha256 -binary | base64 | tr "+/" "-_" | tr -d "=
"; echo'
}

cmd_logs() {
  [ "$(state)" != absent ] || die "container $name does not exist"
  mkdir -p "$evidence"
  docker logs "$name" > "$evidence/server.log" 2>&1
  cat "$evidence/server.log"
  echo "[saved $evidence/server.log]" >&2
}

cmd_down() {
  if [ "$(state)" = absent ]; then echo "verify: $name is already gone"; return 0; fi
  # Only ever remove a container this script created.
  [ "$(docker inspect -f '{{index .Config.Labels "tsidp-verify.run"}}' "$name")" = "$run" ] || die "$name was not started by verify.sh; refusing to remove it"
  mkdir -p "$evidence"
  docker logs "$name" > "$evidence/server.log" 2>&1 || true
  docker rm -f "$name" >/dev/null
  echo "verify: removed $name. evidence kept in $evidence"
}

sub="${1:-}"; [ $# -gt 0 ] && shift
case "$sub" in
  up) cmd_up ;;
  doctor) cmd_doctor ;;
  curl) cmd_curl "$@" ;;
  exec) cmd_exec "$@" ;;
  jwt) cmd_jwt "$@" ;;
  pkce) cmd_pkce "$@" ;;
  logs) cmd_logs ;;
  down) cmd_down ;;
  *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
