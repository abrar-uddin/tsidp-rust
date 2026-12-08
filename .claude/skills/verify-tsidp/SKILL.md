---
name: verify-tsidp
description: Drive a real tsidp-server (the Rust Tailscale OIDC identity provider in this repo) over HTTP the way a relying party, an admin and a probe do, and capture transcripts as proof. Use to prove a change to the OIDC endpoints, the client admin API, the admin UI, the tailnet/cluster listener split or the health and metrics endpoints works in the running server, not only in `cargo test`.
---

# Verify tsidp

tsidp is an HTTP service. Users touch it three ways: a relying party runs an OIDC login against it, an admin manages clients (JSON API or the server-rendered admin UI), and Kubernetes probes it. This skill starts the real binary built from this checkout in a throwaway container and drives it with `curl`, recording every request and response.

Everything goes through one helper, run from the repo root with the Bash tool (Git Bash on Windows, any bash elsewhere). It needs Docker running and nothing else: there is no local Rust toolchain on this project.

```sh
V=.claude/skills/verify-tsidp/verify.sh
export RUN_ID=<short-name-for-this-run>     # default: "default"
```

`RUN_ID` names the instance: container `tsidp-verify-$RUN_ID`, evidence in `.verify/$RUN_ID/`. Shell variables do not survive between Bash tool calls, so set `V` and `RUN_ID` at the top of every call.

## What this instance is, and is not

The server runs with `--dev-identity alice@example.com`. That flag skips tailscaled: every request on the tailnet listener is treated as `alice@example.com` with the admin and DCR grants. So this skill proves the HTTP behaviour of the server, and does not prove anything that depends on a real tailnet:

- WhoIs lookups, capability grants (`allow_admin_ui`, `allow_dcr` denied for some users), tagged nodes.
- `tailscale serve` and Funnel, the serve-config write, TLS.
- The Kubernetes Secret state backend, the Helm chart and the kustomize manifests.

Those paths are covered by `cargo test` against the mock LocalAPI and mock Kubernetes API in `tests/support/mod.rs`, and on a real tailnet by `scripts/e2e-login.sh`. Say so in your report when a change touches them. Do not report them as verified by this skill.

## Launch

```sh
bash $V up
```

It starts `rust:1-bookworm` with the checkout mounted, runs `cargo build --locked`, then starts `target/debug/tsidp-server` with an empty state dir (`/tmp/tsidp-state` inside the container). It returns when `tsidp-server --check-ready` succeeds, which means the signing key exists and the issuer is set. A warm build takes about 10 seconds. A cold one takes several minutes, and the helper waits up to 15 (`TSIDP_VERIFY_TIMEOUT` seconds). No seed data is needed: the server starts with no clients, and each journey creates what it needs.

Three listeners, all on the container's loopback. No port is published to the host, so nothing on the host can collide and you cannot reach them from the host:

| listener | address | serves |
|---|---|---|
| tailnet | `127.0.0.1:8443` | everything: OIDC, `/authorize`, `/register`, client API, admin UI |
| cluster | `127.0.0.1:8080` | discovery, jwks, `/token`, `/introspect`, `/userinfo`, `/healthz` only |
| admin | `127.0.0.1:9464` | `/healthz`, `/readyz`, `/metrics`, `/version` |

Token exchange is on (`--enable-sts`). To start with other server flags, set `TSIDP_VERIFY_FLAGS`, for example `TSIDP_VERIFY_FLAGS="--jwt-access-tokens --allow-cross-origin-dcr" bash $V up`. To change the identity, set `TSIDP_VERIFY_IDENTITY`.

`up` refuses to start when the container for this `RUN_ID` already exists. Use another `RUN_ID` or run `down` first.

## Doctor

```sh
bash $V doctor
```

Read-only. Run it first whenever anything looks off, and always after you edit code. It prints the container state, which checkout is mounted, the server command line, `/version`, `/readyz`, and whether any file under `src/`, `Cargo.toml` or `Cargo.lock` changed after this instance was built. It ends with `doctor: OK` or `doctor: FAIL` and exits non-zero on failure.

`build: STALE` means the server is running code from before your edit. The server does not reload. Run `bash $V down` then `bash $V up`.

## Drive

```sh
bash $V curl <label> <curl args...>     # request from inside the container
bash $V exec <label> <command...>       # any other command inside the container
bash $V pkce <label>                    # a PKCE verifier and its S256 challenge
bash $V jwt <label> <transcript> [field] # decode the claims of the id_token (or access_token) in a saved transcript
```

`curl` runs `curl -sS -i --max-time 20 <args>` inside the container, so the status line and headers are part of the output. `jwt` decodes a token and does not check its signature. All of them print the transcript and save it as `.verify/$RUN_ID/NN-<label>.txt`, numbered in the order you ran them. The exit code is the command's own.

Use the real endpoints only. The recipes for each feature, with the exact requests and the response that proves each step, are in [features/](features/README.md). Read that index before driving, then follow the matching file.

Values you need for the next request (client id, secret, code, tokens) come out of the saved transcript:

```sh
E=.verify/$RUN_ID
ID=$(grep -o '"client_id":"[^"]*"' $E/01-client-create.txt | cut -d'"' -f4)
CODE=$(grep -i '^location:' $E/02-authorize.txt | sed 's/.*code=\([^&]*\).*/\1/' | tr -d '\r')
```

The `tr -d '\r'` matters: HTTP headers end in CRLF.

## Evidence

A proof is the numbered transcripts in `.verify/$RUN_ID/` plus `server.log`. Each transcript holds the exact command, the full response with status and headers, and the exit code. `.verify/` is in `.gitignore`: the transcripts contain client secrets and tokens from the throwaway instance, so do not paste them into a PR. Quote the status line and the relevant fields.

Standards for a proof:

- Drive the path a user takes. A login is `/authorize` then `/token` then `/userinfo`, not a unit test of the token store.
- Capture the action and the resulting state. After creating a client, read it back with `GET /clients/<id>` or the admin UI list. After a login, read `/metrics`.
- Check side effects. State lives in `/tmp/tsidp-state/oidc-key.json` and `/tmp/tsidp-state/oidc-funnel-clients.json`. Record them with `bash $V exec state-files sh -c 'ls -l /tmp/tsidp-state && cat /tmp/tsidp-state/oidc-funnel-clients.json'`.
- Prove the negative too when the change is a rule: the request the rule forbids must fail with the documented error.
- Save the server log with `bash $V logs` when a step fails or when the change affects logging.

## Cleanup

```sh
bash $V down
```

It saves the server log to `.verify/$RUN_ID/server.log` and removes the container, and with it the state dir. It removes only a container that carries this helper's label for this `RUN_ID`, and never touches the cache volumes or the evidence. Run it after every run, including failed ones.

## Running side by side

Any number of instances can run at once with different `RUN_ID`s. They share the `tsidp-rust-target` build volume, which is correct for one checkout. Two different checkouts (git worktrees) building into the same volume rebuild each other's artifacts on every launch, so give each worktree its own volume with `TSIDP_VERIFY_TARGET_VOLUME=tsidp-rust-target-<name>`.

Never drive an instance this run did not start. `make dev`, `scripts/smoke.sh` and the compose stack are other people's instances.

## Related checks

- `./scripts/dev.sh cargo test` (or `.\scripts\dev.ps1 cargo test`) runs the test suite, including the mock-tailscaled and mock-Kubernetes paths this skill cannot reach.
- `./scripts/dev.sh sh scripts/smoke.sh` is a fixed pass/fail smoke of the same dev-identity server. It is a quick regression check and leaves no evidence. It starts its own server, so run it outside this skill's container.
