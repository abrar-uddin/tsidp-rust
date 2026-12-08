# Changelog

This file records each important change to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The versions follow
[Semantic Versioning](https://semver.org/). The section for a version becomes
the body of its GitHub Release.

## [Unreleased]

### Security
- Refresh tokens: a replayed refresh token revokes all tokens of the same login. Before, a request in progress could store a new token after the revocation.
- Clients: delete of a client, rotation of its secret, and a change of its redirect URIs revoke all its codes and tokens.
- Authorization codes: a second use of a code revokes the tokens that the first use issued.
- Token exchange: the new token expires no later than the subject token, and `expires_in` shows the real value. tsidp checks the user with tailscaled again. A caller without client credentials can exchange only a token that was issued to it. An actor token must belong to the caller.
- `/introspect`: a caller without client credentials sees only its own tokens.
- `/userinfo`: the claims follow the scopes of the token.
- `/token`: a `resource` parameter can not add a resource to a grant.
- Limits on pending codes, live access tokens (total and for each user), dynamically registered clients, redirect URIs and client names.
- The serve configuration is written only with `If-Match`.
- The final image base is pinned by digest. Dependabot updates cargo, docker and GitHub Actions.

### Changed
- The tailnet listener must be on loopback. A different address is a start-up error unless `--dev-identity` is set.
- A stored signing key that is not valid stops the start. tsidp does not replace it. Delete the key to get a new one.
- `/userinfo` no longer returns `email` or profile claims without the related scope.
- A refresh request with a new `resource` returns `invalid_request`.
- The Tailscale sidecar is `v1.106.4`. Container 1.106.3 and later exits when its device is deleted, so use a reusable auth key or an OAuth client secret.

### Fixed
- Two processes that start on an empty store now use one signing key.
- Two client writes at the same time no longer lose one write. A failed write no longer leaves memory different from the store.
- tsidp puts its serve handler back if another writer removes it.
- `scripts/dev.sh` works from Git Bash on Windows.

### Added
- TLA+ models of the token store, the authorization codes, the client registry, the signing key start-up and the tailscaled link (`formal/`, `make formal`, CI).
- `AGENTS.md` with the rules for documents, tools and code.
- A check that refuses code comments (`scripts/comments.py`, `make comments`, CI).

## [0.1.0] - 2026-10-14

First release of the Rust port of [tailscale/tsidp](https://github.com/tailscale/tsidp).

### Added
- OIDC identity provider backed by a `tailscaled` sidecar over LocalAPI:
  discovery, `/authorize` (identity from the caller's tailnet address),
  `/token` (authorization code with PKCE, refresh, RFC 8693 token exchange),
  `/userinfo`, `/introspect`, JWKS, RFC 7591 dynamic client registration,
  admin UI and JSON `/clients` API.
- Cluster listener serving the identity-free endpoints to in-cluster relying
  parties through a plain Service, with discovery that advertises the
  Service URL (`--cluster-public-url`) and an optional second issuer
  (`--cluster-issuer-url`).
- State backends: files (byte-compatible with the Go server's
  `oidc-key.json` / `oidc-funnel-clients.json`) and a Kubernetes Secret.
- Public (PKCE-only) clients, optional RFC 9068 JWT access tokens,
  `offline_access`, `groups` claim from the capability grant and user
  profile, opt-in tokens for tagged nodes, configurable pseudo-email domain.
- `/healthz`, `/readyz` (tracks tailscaled state and serve config),
  `/metrics` (Prometheus), `/version`, JSON logs, graceful shutdown.
- kustomize base, Helm chart, Compose example, dev container, CI with
  multi-arch distroless/static image, security hardening (CSP, CSRF,
  S256-only PKCE, loopback-only http redirect URIs, refresh-token family
  revocation).
- Verified on k3s with Headlamp and kube-apiserver
  (`docs/field-report-2026-10-14-k3s-headlamp.md`).

[Unreleased]: https://github.com/abrar-uddin/tsidp-rust/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/abrar-uddin/tsidp-rust/releases/tag/v0.1.0
