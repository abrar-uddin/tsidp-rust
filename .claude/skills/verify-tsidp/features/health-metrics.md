# Health and metrics

Kubernetes and Docker probe tsidp on the admin listener, and Prometheus scrapes it there. Liveness says the process serves. Readiness says the issuer is known, the signing key is loaded and tailscaled was seen running. The binary can also probe itself, for images that have no shell or curl.

## Sub-features

- `health-live` answers `/healthz` with `ok`.
- `health-ready` answers `/readyz` with a terse JSON status.
- `health-self-check` exits `0` from `tsidp-server --check-ready` when the server is ready.
- `health-version` reports the name and version.
- `health-metrics` exposes counters that move with real requests.

## How to get to it (user POV)

- The kubelet calls `/healthz` and `/readyz` on port 9464.
- The container `HEALTHCHECK` runs `/tsidp-server --check-ready`.
- Prometheus scrapes `/metrics` on port 9464.

## Driving it with verify.sh

Preconditions:

- `bash $V doctor` ends in `doctor: OK`.
- For exact counter values, the instance is fresh and no other recipe has run on it.

- **Liveness (`health-live`).** Run `bash $V curl healthz $A/healthz`. The status is `200` and the body is `ok`.
- **Readiness (`health-ready`).** Run `bash $V curl readyz $A/readyz`. The status is `200` and the body holds `"ready":true`, `"issuer":"https://tsidp.dev.example.ts.net"` and `"tailscaled":{...,"reachable":true,"running":true,"serve_config":null}`. The body holds no path, Secret name, version or error text.
- **Self check (`health-self-check`).** Run `bash $V exec check-ready /workspace/target/debug/tsidp-server --check-ready --admin-listen 127.0.0.1:9464`. The output is `ready` and the transcript ends in `[exit 0]`. Run `bash $V exec check-ready-wrong-port /workspace/target/debug/tsidp-server --check-ready --admin-listen 127.0.0.1:9`. The output starts with `not ready:` and the transcript ends in `[exit 1]`.
- **Version (`health-version`).** Run `bash $V curl version $A/version`. The body is `{"name":"tsidp","version":"<version from Cargo.toml>"}`.
- **Metrics before (`health-metrics`).** Run `bash $V curl metrics-before $A/metrics`. On a fresh instance `tsidp_auth_codes_issued_total`, `tsidp_tokens_issued_total` and `tsidp_client_registrations_total` are `0`, and `tsidp_ready` is `1`.
- **Metrics after (`health-metrics`).** Run one login from [login.md](./login.md) through the userinfo step, then `bash $V curl metrics-after $A/metrics`. `tsidp_client_registrations_total 1`, `tsidp_auth_codes_issued_total 1`, `tsidp_tokens_issued_total 1`, `tsidp_userinfo_requests_total 1`, `tsidp_active_tokens{kind="access"} 1` and `tsidp_active_tokens{kind="refresh"} 1`. `tsidp_build_info` carries the version and the issuer as labels.
- **Error counter (`health-metrics`).** Run `bash $V curl userinfo-bad -H "Authorization: Bearer nope" $C/userinfo`. The status is `401` with `www-authenticate: Bearer error="invalid_token"`. `tsidp_oauth_errors_total` in the next metrics transcript is one higher.
- **Proof.** The before and after metrics transcripts, with the requests between them.

## Gotchas

- Readiness can only be seen as ready here. The not-ready state (tailscaled stopped, `503`) needs a real or mock tailscaled, which `cargo test` covers and this skill does not.
- `tsidp_oauth_errors_total` counts `4xx` and `5xx` answers on discovery, jwks, `/token`, `/introspect` and `/userinfo` only. A rejected `/authorize` or client API request does not move it.
- Counters reset when the instance restarts. Compare two transcripts from the same instance.
- `bash $V exec` records the exit code in the transcript and also returns it, so a deliberately failing command makes the helper exit non-zero. That is expected for the wrong-port step.
