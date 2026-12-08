# Design notes

## Why a sidecar instead of tsnet

The Go tsidp contains a userspace Tailscale node (tsnet). This is easy to use on
a laptop, but it is difficult in Kubernetes (upstream issue #169). The tailnet
is the only path into and out of the process. Thus a plain `Service` can not be
in front of it. Relying parties in the cluster must use the egress proxies of
the operator to get to it. The "local port" option always uses localhost.

Rust has no tsnet. Thus this project uses a different design. This design is
also better for Kubernetes:

```
┌─ pod ──────────────────────────────────────────────────────────────────┐
│  tailscale (sidecar, userspace)         tsidp                          │
│  ───────────────────────────────        ───────────────────────────────│
│  https://idp.tn.ts.net:443  ──serve──►  127.0.0.2:8443  tailnet router │
│       (TLS, identity, funnel flag)         trusts X-Forwarded-For      │
│  /var/run/tailscale/tailscaled.sock ◄──  LocalAPI: whois, status,      │
│                                            serve-config                │
│                                         <pod ip>:8080  cluster router  │
│                                            token, userinfo, jwks only  │
│                                         <pod ip>:9464  admin router    │
│                                            /healthz /readyz /metrics   │
└────────────────────────────────────────────────────────────────────────┘
```

* `tailscale serve` ends TLS with the MagicDNS certificate of the node. It
  sends each request to tsidp on the loopback address of the pod. It sets
  `X-Forwarded-For` to the tailnet IP of the peer. For public traffic, it also
  sets `Tailscale-Funnel-Request: ?1`. tsidp finds the peer with the LocalAPI
  `whois` call. The reply gives the node, its user and the
  `tailscale.com/cap/tsidp` grants. The `-use-local-tailscaled` mode of the Go
  server did the same thing. In this server, it is the only mode.
* The **cluster listener** serves only endpoints that require a bearer token or
  client credentials. It does not read forwarded headers. Thus a workload that
  can get to the `Service` can not act as a tailnet user. The browser part of
  OIDC (`/authorize`) always uses the tailnet URL, because the identity comes
  from the tailnet.
* The two containers use the same pod network namespace. tsidp trusts
  `X-Forwarded-For` on the tailnet listener, so only `tailscale serve` must be
  able to connect to it. Two rules give this result:
  * The tailnet listener (`--listen`, `TSIDP_LISTEN`) must be on loopback. If
    it is not, tsidp stops at start-up. The only exception is
    `--dev-identity`.
  * The listener must not be on `127.0.0.1`, `::1` or a wildcard address when
    the sidecar is in userspace mode. In that mode, tailscaled sends each
    tailnet TCP connection for the node to `127.0.0.1:<port>` (see
    `wgengine/netstack` in the Tailscale source). The default is
    `127.0.0.2:8443`. tailscaled does not forward to that address, and
    `tailscale serve` accepts it as a proxy target. If the listener is on a
    forwarded address and tailscaled does not report kernel mode (`TUN` in the
    status reply), tsidp refuses each request that needs an identity and is
    not ready.
* The official tsidp does not have this problem in its default mode. It
  contains the node (`tsnet`) and reads the peer address from the connection.
  It trusts `X-Forwarded-For` only with `-use-local-tailscaled`, which it marks
  as a mode for development. The sidecar design of this project is equivalent
  to that mode, so the two rules above are necessary.
* A Unix socket was examined as the listener. tailscaled accepts a `unix:`
  proxy target only from root, and the pod does not run as root.
* In Kubernetes, the admin and cluster listeners use the pod IP, not a
  wildcard address, for the same reason.
* The two containers run as uid 65532. Thus tsidp has write access to LocalAPI
  and can install the serve configuration itself. A `TS_SERVE_CONFIG`
  ConfigMap gives the same result as a declaration. It also works when tsidp
  can not write to LocalAPI.
* The sidecar registers the node with the tailnet. Use a reusable auth key or
  an OAuth client secret for the sidecar. Tailscale 1.106.3 and later stops
  when its device is deleted from the tailnet. A reusable key lets the pod
  register again. A one-time key does not.
* For Headscale or a different control server, set
  `TS_EXTRA_ARGS=--login-server=https://...` on the sidecar. tsidp needs no
  flag for this, because the sidecar does the login.
* The sidecar can also have its own `/healthz` endpoint. Set
  `TS_ENABLE_HEALTH_CHECK=true` and `TS_LOCAL_ADDR_PORT` on the sidecar. tsidp
  does not need this endpoint.

## State

tsidp keeps two keys. The names and formats are the same as in the Go server.
Thus you can move a state directory from one server to the other in each
direction.

| key | content |
|---|---|
| `oidc-key.json` | `{"kid": <u64>, "key": "<PKCS#1 PEM>"}` |
| `oidc-funnel-clients.json` | `{ "<client_id>": { client_id, client_secret, client_name, redirect_uris, token_endpoint_auth_method, ..., created_at, redirect_uri } }` |

There are two backends. The `file` backend writes each key to a temporary file
and then renames the file. The file mode is 0600. The `kubernetes` backend
changes a Secret through the in-cluster API with the service account of the
pod. If the sidecar uses `TS_KUBE_SECRET`, the pod needs no volume.

The signing key:

* At start-up, tsidp reads `oidc-key.json`. If the stored key is not valid,
  tsidp stops with an error. It does not replace the key. To get a new key,
  delete `oidc-key.json`. Tokens that the old key signed then fail
  verification.
* If there is no key, tsidp makes a new key and writes it with
  `StateStore::put_new`. This write succeeds only if the key does not exist.
  The `file` backend uses a hard link. The `kubernetes` backend uses the
  `resourceVersion` of the Secret.
* If two tsidp processes start at the same time on an empty store, only one
  write succeeds. The other process reads the key that the first process
  wrote. Thus the two processes use the same signing key.

The client registry:

* tsidp does the writes to the client registry one at a time.
* The registry in memory changes only after the store accepts the write.
* If a write fails, tsidp reads the store again. For the case where this read
  also fails, see [Known limits](#known-limits).

Codes and tokens:

* Codes, access tokens and refresh tokens are in memory only, as in the
  upstream server. A restart ends all sessions. The relying parties must then
  authorize again.
* More than one replica is not in scope until a shared token store exists (see
  [Roadmap](#roadmap)).
* Each login starts a token family. If a refresh token comes back a second
  time, tsidp revokes all tokens of the family.
* If an authorization code comes back a second time, tsidp revokes the tokens
  that the first use of the code issued.
* These actions revoke all codes and tokens of a client: delete of the client,
  rotation of its secret, and a change of its redirect URIs in the admin UI.
  This also applies to tokens that a request in progress issues after the
  action.

The serve configuration:

* The link loop examines the serve configuration on each pass, not only until
  the first success. If a different writer removes the tsidp handler, tsidp
  adds it again.
* tsidp writes the serve configuration only when the GET reply has an ETag.
  It sends the ETag in `If-Match`.
* If tsidp must write and the reply has no ETag, `/readyz` shows the error.
  Then set `TS_SERVE_CONFIG` on the sidecar.

## Upstream issues addressed

| issue | what changed |
|---|---|
| #169 Kubernetes is hard | sidecar model, cluster listener, StatefulSet and Helm chart, Kubernetes state backend |
| field trial: `TSIDP_PORT` collided with Kubernetes service links | the issuer port variable is now `TSIDP_ISSUER_PORT`; tsidp ignores a `TSIDP_PORT` that is not a number and logs a warning; the manifests set `enableServiceLinks: false` |
| field trial: cluster discovery advertised tailnet URLs | discovery on the cluster listener gives `--cluster-public-url` (or the request Host) for token, userinfo, introspection and jwks; use `--cluster-issuer-url` for strict relying parties |
| #94 / #122 Helm chart | `charts/tsidp` |
| #113 / #114 / #96 permission denied on state | the image runs as 65532, and 65532 owns `/data`; the manifests set `fsGroup`; at start-up, tsidp tries a write and gives a clear message if it fails |
| #164 health check bypasses tailnet | `/readyz` shows the `BackendState` of tailscaled; the manifests have a readiness probe; `--check-ready` is for Compose |
| #193 auth codes never expire / wiped by cleanup | a code expires after 5 minutes; the cleanup removes only expired entries |
| #195 POST /authorize ignores body | tsidp merges the query and the form body |
| #174 / #182 public clients | tsidp accepts `token_endpoint_auth_method: none`; it requires PKCE S256; the UI has a checkbox |
| #183 / #177 opaque access tokens | `--jwt-access-tokens` issues RFC 9068 `at+jwt` tokens with scope and extra claims; `--extra-scopes` adds custom scopes to discovery |
| #109 offline_access | tsidp accepts the scope and shows it in discovery (tsidp already issued refresh tokens) |
| #180 groups claim | `groups` comes from `UserProfile.Groups` and from `groups` in the capability grant |
| #120 tagged devices | `--allow-tagged-nodes`: `sub=node:<stable id>`, a `tags` claim, no email |
| #58 / #63 pseudo-emails | `--email-domain` sets the suffix that tsidp adds to `user@github` / `user@passkey` |
| #106 CSRF blocks cross-origin DCR | the CSRF check protects the UI, `/clients` and (by default) `/register`; `--allow-cross-origin-dcr` replaces the check on `/register` with CORS for MCP clients in a browser |
| #161 secret in error messages | tsidp does not log credentials; the error says only "invalid client secret" |
| #52 duplicate clients on refresh | a form post shows a result page, so a refresh of the list does not send the POST again; the API returns 201 |
| #78 / #80 consolidate client management | the `/clients` JSON API can list, create (form or JSON), get and delete a client, and rotate its secret |
| #38 missing claims in userinfo | `/userinfo` returns claims by scope: the `email` scope gives `email`; the `profile` scope gives `name`, `preferred_username`, `picture` and `username`; `sub` is always there; `groups` follows the same rule as in the ID token |
| #92 Tailscale Services / HA | `--issuer-url` lets the Service FQDN be the issuer; a shared token store is on the roadmap |
| #84 bring your own domain | `--issuer-url` with Funnel and `AllowFunnel`; the sidecar does TLS, so a reverse proxy can be in front of it |
| #142 / #149 auth key confusion | the sidecar registers the node; the node state is in `TS_KUBE_SECRET`; use a reusable auth key or an OAuth client secret |
| #116 / #184 workload identity federation | the `tailscale/tailscale` image supports `TS_CLIENT_ID`/`TS_AUDIENCE`; set them on the sidecar |

Differences in behaviour from the Go server:

* Discovery gives `response_types_supported: ["code"]` only. The Go server
  listed `id_token`, but it did not have the implicit flow.
* If an `extraClaims` key in a grant has the same name as a protected claim,
  tsidp logs it and ignores it. The token request does not fail.
* Array `extraClaims` keep their JSON types (`[1,2,3]` stays numeric).
* Errors are always `application/json` with `error`/`error_description`.
* Redirects are `302 Found`. The cache header is `no-store` on all replies.

## Formal models

The directory `formal/` contains five TLA+ models of the shared state of the
server. TLC checks them in Docker.

| Model | Code | What the model proves |
| --- | --- | --- |
| `TokenFamily` | `src/tokens.rs`, `src/server/token.rs` | Refresh token rotation and replay detection. A revoked family stays revoked. |
| `AuthCode` | `src/tokens.rs`, `src/server/authorize.rs`, `src/server/token.rs` | A code has one use. The proof comes before the tokens. Delete and rotation are final. A code replay revokes the tokens. |
| `ClientStore` | `src/clients.rs` | No write is lost. Memory is equal to the store. A deleted client does not come back. |
| `KeyInit` | `src/server/mod.rs`, `src/store/` | All processes get one key. No process uses a partial key. tsidp does not replace a bad key. |
| `ServeLink` | `src/server/mod.rs`, `src/tailscale/localapi.rs` | Readiness. tsidp does not overwrite a changed serve configuration. tsidp puts back a removed handler. |

To run all models, use this command:

```
bash formal/check.sh all
```

`make formal` runs the same command. CI also runs it.

* `formal/checks.txt` lists 14 runs and the expected result of each run.
* A mutant configuration removes one check from a model. Each mutant run must
  fail. This shows that the model needs the check.
* The run `ClientStoreLostReplyNoRead` must also fail. It records a known
  fault (see [Known limits](#known-limits)).

The models do not include the HTTP parsers, JWT signing, the match of
capability rules, the admin UI and expiry by clock time.

## Known limits

* A registered client with valid credentials can exchange or introspect each
  live token that it has. Only callers without credentials are limited to
  their own tokens.
* All pods that the NetworkPolicy permits can get to the admin listener (9464)
  and the cluster listener (8080). `/metrics` has no authentication.
* The state keeps client secrets in clear text, in the same format as the Go
  server.
* The Kubernetes Role can not limit `create` to one Secret name.
* Sometimes the store accepts a client write, but the reply is lost, and the
  read after it also fails. Then memory is behind the store until the next
  write or restart.
* All tokens and codes are in memory. A restart ends all sessions.

## Verified

A single-node k3s cluster ran the sidecar model, the Secret state backend, the
restricted pod security profile, the cluster listener and the Headlamp and
kube-apiserver flow on 2026-10-14. The repository does not contain the report
of that test.

The repository contains these checks:

* The tests in `src/` and `tests/`. Run them with `./scripts/dev.sh cargo test`.
* The model runs in `formal/checks.txt`. Run them with
  `bash formal/check.sh all`.
* The `verify-tsidp` skill in `.claude/skills/verify-tsidp/`. It starts a real
  server and sends HTTP requests to it.

## Roadmap

* Certificate status in `/readyz`. Readiness follows the state of tailscaled.
  Thus the first HTTPS request can fail for up to one minute after the pod is
  Ready, while the sidecar gets the certificate.

* A shared token store (a Kubernetes `Lease` or Secret, or a backend that is
  compatible with Redis). Then replicas behind a Tailscale Service can share
  codes and refresh tokens.
* Signing key rotation with a JWKS that also contains the previous key.
* Support for the `Tailscale-App-Capabilities` header (`AcceptAppCaps` in the
  serve configuration) as an alternative to LocalAPI whois.
* A new authentication for device posture, similar to check mode (upstream
  #59).
