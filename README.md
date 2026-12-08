# tsidp (Rust)

tsidp is an OpenID Connect identity provider that uses the Tailscale identity
of the user. It is written in Rust for Kubernetes. The tailnet identity of the
user is the login. An application that uses OIDC (Grafana, Proxmox, Headlamp,
Portainer, MCP servers and others) can identify users by their tailnet
identity. The users do not need a password, and you do not need a second
identity provider.

This is a port of [tailscale/tsidp](https://github.com/tailscale/tsidp) with a
different deployment model. The Go server contains a userspace Tailscale node.
This server does not. It runs next to a real `tailscaled` (a pod sidecar or a
Compose service) and connects to it through the LocalAPI socket. Thus it
operates as a usual cluster workload:

* **A normal workload.** `tailscale serve` in the sidecar ends TLS for
  `https://idp.<tailnet>.ts.net` and sends the requests to tsidp on loopback.
* **A cluster listener.** A second port serves only the OAuth endpoints that
  do not need an identity (token, userinfo, jwks, discovery). Relying parties
  in the cluster use a plain `Service`. They do not use tailnet routes from
  inside the cluster.
* **No volumes are necessary.** tsidp keeps its state in Kubernetes Secrets.
  It can also keep the state in files, in the same format as the Go server.
  This makes the migration from the Go server easy.
* **Probes and metrics.** `/readyz` shows the real state of tailscaled.
  `/metrics` gives Prometheus text. The logs can be JSON.
* **A non-root, distroless, multi-arch image.** It runs as uid 65532, the same
  as the Tailscale image. Thus the two containers can share the LocalAPI
  socket.

It also fixes or adds many items from the upstream issue list (public PKCE
clients, JWT access tokens, `offline_access`, `groups`, tagged nodes, auth
codes that expire, POST `/authorize`, cross-origin DCR and others). See
[docs/design.md](docs/design.md) for the list.

> Status: experimental, the same as upstream. A test on a k3s cluster passed
> from end to end. Headlamp was the relying party and kube-apiserver accepted
> the tokens ([Headlamp in docs/kubernetes.md](docs/kubernetes.md#headlamp-verified)).
> The test suite has 106 tests and covers approximately 93% of the lines. CI
> builds the images at `ghcr.io/abrar-uddin/tsidp-rust` for amd64 and arm64.

## Quick start (Docker Compose)

```sh
echo "TS_AUTHKEY=tskey-auth-..." > .env
docker compose up -d
docker compose logs -f tailscale        # wait for "Running"
```

The sidecar image is `tailscale/tailscale:v1.106.4`. Use a reusable auth key
or an OAuth client secret. Tailscale 1.106.3 and later stops the container
when you delete its device from the tailnet. A reusable key lets the container
register again. A one-time key does not let it recover.

To use Headscale or a different control server, set
`TS_EXTRA_ARGS=--login-server=https://...` on the sidecar. In Compose, put
this line in `.env`. tsidp does not need a flag for this, because the sidecar
owns the login. The Go tsidp has a `-login-server` flag for the same purpose.

The sidecar can also have a health endpoint. Set `TS_ENABLE_HEALTH_CHECK=true`
and `TS_LOCAL_ADDR_PORT` on the sidecar to get `/healthz`. tsidp does not need
this endpoint.

Add the grant below to the tailnet policy. Then open
`https://idp.<your-tailnet>.ts.net`.

```jsonc
"grants": [{
  "src": ["autogroup:member"],
  "dst": ["autogroup:self"],           // or the tag / user owning the idp node
  "app": { "tailscale.com/cap/tsidp": [{ "allow_admin_ui": true, "allow_dcr": true }] }
}]
```

## Quick start (Kubernetes)

```sh
kubectl apply -k deploy/kubernetes/base       # image: ghcr.io/abrar-uddin/tsidp-rust:0.2.0
kubectl -n tsidp create secret generic tsidp-authkey --from-literal=TS_AUTHKEY=tskey-auth-...
```

You can also use Helm:
`helm install tsidp oci://ghcr.io/abrar-uddin/charts/tsidp --version 0.1.0 --set tailscale.authKeySecret=tsidp-authkey`.
The auth key must be reusable, as in the Compose quick start.
[docs/kubernetes.md](docs/kubernetes.md) gives more data: node authentication
with an OAuth client, the tailnet policy, the admin JSON API, a full Headlamp
and kube-apiserver example, and troubleshooting.

## Releases

Each tag `vX.Y.Z` publishes the artifacts below. Make the tag with
`scripts/release.sh X.Y.Z --push`.

| artifact | where |
|---|---|
| image | `ghcr.io/abrar-uddin/tsidp-rust:X.Y.Z`, `:X.Y`, `:latest` (amd64, arm64) |
| Helm chart | `helm install tsidp oci://ghcr.io/abrar-uddin/charts/tsidp --version X.Y.Z` |
| static binaries | `tsidp-server-vX.Y.Z-linux-{amd64,arm64}.tar.gz` with `SHA256SUMS` on the [GitHub Release](https://github.com/abrar-uddin/tsidp-rust/releases) |

A push to `main` makes only the `:main` and `:sha-...` images. The release
text is the matching section of [CHANGELOG.md](CHANGELOG.md).

## Endpoints

| path | listener | notes |
|---|---|---|
| `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/.well-known/jwks.json` | tailnet + cluster | discovery. On the cluster listener, the server-to-server endpoints use the cluster URL and `authorization_endpoint` uses the tailnet URL |
| `/authorize` | tailnet | GET or POST. The identity comes from the tailnet address of the caller. Public clients must use PKCE S256 |
| `/token` | tailnet + cluster | `authorization_code`, `refresh_token`, `urn:ietf:params:oauth:grant-type:token-exchange` (with `--enable-sts`) |
| `/userinfo`, `/introspect` | tailnet + cluster | bearer token or client credentials. `/userinfo` returns claims by scope. `/introspect` without client credentials shows only the tokens of the caller |
| `/register` | tailnet | RFC 7591 dynamic client registration. Needs `allow_dcr` |
| `/clients`, `/clients/new`, `/clients/{id}`, `/clients/{id}/secret` | tailnet | JSON API. Needs `allow_admin_ui`. See the curl examples in [docs/kubernetes.md](docs/kubernetes.md#admin-api) |
| `/`, `/new`, `/edit/{id}` | tailnet | admin UI. Needs `allow_admin_ui` |
| `/healthz`, `/readyz`, `/metrics`, `/version` | admin | probes and Prometheus |

`/userinfo` always returns `sub`. The `email` scope adds `email`. The `profile` scope adds `name`, `preferred_username`,
`picture` and `username`. The `groups` claim follows the same rule as in the
ID token.

## Configuration

Each flag is also an environment variable. tsidp also accepts `TS_STATE_DIR`
and `TS_SOCKET` as old aliases.

| flag | env | default | purpose |
|---|---|---|---|
| `--listen` | `TSIDP_LISTEN` | `127.0.0.2:8443` | tailnet listener behind `tailscale serve`. It must be a loopback address, and not `127.0.0.1` with a userspace sidecar (see Security notes) |
| `--cluster-listen` | `TSIDP_CLUSTER_LISTEN` | off | endpoints without identity for clients in the cluster |
| `--cluster-public-url` | `TSIDP_CLUSTER_PUBLIC_URL` | request Host | base URL that the discovery of the cluster listener gives for token/userinfo/jwks |
| `--cluster-issuer-url` | `TSIDP_CLUSTER_ISSUER_URL` | off | make the cluster listener a second issuer (strict RPs only, not with kube-apiserver) |
| `--admin-listen` | `TSIDP_ADMIN_LISTEN` | `0.0.0.0:9464` | probes and metrics |
| `--tailscale-socket` | `TSIDP_TAILSCALE_SOCKET` | `/var/run/tailscale/tailscaled.sock` | LocalAPI socket |
| `--port` | `TSIDP_ISSUER_PORT` | `443` | public port in the issuer URL (`TSIDP_PORT` is an old alias. tsidp ignores it if it is not a number) |
| `--issuer-url` | `TSIDP_ISSUER_URL` | from MagicDNS | override for Tailscale Services or custom domains |
| `--state-backend` | `TSIDP_STATE_BACKEND` | `file` | `file` or `kubernetes` |
| `--state-dir` | `TSIDP_STATE_DIR` | `.` | directory of the file backend |
| `--kube-secret`, `--kube-namespace` | `TSIDP_KUBE_SECRET`, `TSIDP_KUBE_NAMESPACE` | `tsidp-state`, pod ns | kubernetes backend |
| `--funnel` | `TSIDP_USE_FUNNEL` | false | permit Funnel in the serve configuration |
| `--enable-sts` | `TSIDP_ENABLE_STS` | false | RFC 8693 token exchange |
| `--configure-serve` | `TSIDP_CONFIGURE_SERVE` | true | write the serve configuration through LocalAPI |
| `--jwt-access-tokens` | `TSIDP_JWT_ACCESS_TOKENS` | false | RFC 9068 JWT access tokens |
| `--allow-tagged-nodes` | `TSIDP_ALLOW_TAGGED_NODES` | false | issue tokens to tagged nodes (`sub=node:<id>`) |
| `--allow-cross-origin-dcr` | `TSIDP_ALLOW_CROSS_ORIGIN_DCR` | false | let browser pages on other origins call `/register` (browser-based MCP clients). See Security notes |
| `--allow-http-redirect-uris` | `TSIDP_ALLOW_HTTP_REDIRECT_URIS` | false | accept `http://` redirect URIs for hosts that are not loopback |
| `--allow-loopback-admin` | `TSIDP_ALLOW_LOOPBACK_ADMIN` | false | treat a request without `X-Forwarded-For` (from inside the pod) as an administrator. For local tests |
| `--extra-scopes` | `TSIDP_EXTRA_SCOPES` | | more scopes to advertise and accept |
| `--email-domain` | `TSIDP_EMAIL_DOMAIN` | issuer host | suffix for `user@github` / `user@passkey` |
| `--access-token-ttl`, `--refresh-token-ttl`, `--code-ttl` | `TSIDP_*_TTL` | 300 / 30d / 300 | lifetimes in seconds |
| `--startup-timeout` | `TSIDP_STARTUP_TIMEOUT` | `600` | seconds after start. If tailscaled is not ready at that time, tsidp logs an error and tries again |
| `--log`, `--log-format` | `TSIDP_LOG`, `TSIDP_LOG_FORMAT` | `info`, `text` | logs |
| `--dev-identity` | `TSIDP_DEV_IDENTITY` | | for development only: a false identity and no tailscaled |
| `--check-ready` | | | exit 0 if `/readyz` is 200 (container health checks) |

## Capability grant

```jsonc
"tailscale.com/cap/tsidp": [{
  "allow_admin_ui": true,            // admin UI and /clients API
  "allow_dcr": true,                 // dynamic client registration
  "users": ["*"],                    // token exchange / resource indicators: who
  "resources": ["https://api.example.com"],   // ...may get tokens for which audiences
  "groups": ["platform"],            // added to the `groups` claim
  "extraClaims": { "email_verified": true, "roles": ["admin"] },
  "includeInUserInfo": true          // also return extraClaims from /userinfo
}]
```

## Security notes

tsidp has no login page. The tailnet identity of the caller is the
authentication. This identity goes with each request from the machine of the
user. This includes the requests that a web page in the browser of the user
makes. The defaults are set for this condition.

* **The tailnet listener must be on loopback, and not on `127.0.0.1` with a
  userspace sidecar.** The listener trusts the `X-Forwarded-For` header. A
  sidecar with `TS_USERSPACE=true` sends each tailnet connection for the node
  to `127.0.0.1:<port>`. Thus a tailnet peer that the policy permits can reach
  a listener on `127.0.0.1` or `0.0.0.0` directly and send a false header.
  The default is `127.0.0.2:8443`, which the sidecar does not forward to. The
  serve configuration uses `http://127.0.0.2:8443` as its target.
  * If `--listen` is not a loopback address, tsidp does not start.
  * If `--listen` is `127.0.0.1`, `::1`, `localhost` or a wildcard address,
    and tailscaled does not report kernel mode, tsidp refuses each request
    that needs an identity. `/readyz` returns `503` with the reason.
  * The only exception is `--dev-identity`.
  * Release 0.1.0 used `127.0.0.1:8443` and has this fault. See
    [Upgrade from 0.1.0](#upgrade-from-010).
* **The admin and cluster listeners use the pod IP in Kubernetes.** The
  manifests set `$(POD_IP):9464` and `$(POD_IP):8080`. A wildcard address
  lets a tailnet peer reach them through the userspace sidecar.
* **Browser endpoints have a CSRF check.** The admin UI, `/clients` and
  `/register` require `Sec-Fetch-Site: same-origin` (or a matching `Origin`)
  on requests that change data. Callers that are not browsers (curl,
  operators) send neither header, and the check lets them pass.
* **Cross-origin DCR is open to all pages.** Browser-based MCP clients that
  register from a different origin need `--allow-cross-origin-dcr`. This flag
  replaces the check on `/register` with permissive CORS. Then each page that a
  DCR-permitted user opens can register clients with the identity of that user.
* **No consent screen.** `/authorize` answers a valid request from a
  registered client with an immediate redirect, the same as upstream. An
  `allow_dcr` or `allow_admin_ui` grant lets a user make relying parties. Each
  tailnet user logs in to these relying parties with no prompt.
* **PKCE is S256 only** (OAuth 2.1). Public clients must use it. Confidential
  clients can use it.
* **Redirect URIs** must be `https://`, a custom scheme, or `http://` on a
  loopback host. `--allow-http-redirect-uris` removes this rule.
* **Refresh tokens rotate, and tsidp finds a replay.** Each login is a token
  family. If a client sends a refresh token two times, tsidp revokes the full
  family. Each refresh also gets the user from `whois` again. Thus a user that
  you remove from the tailnet, or whose grant changed, loses access at the
  next refresh.
* **A replayed authorization code revokes tokens.** If a client uses a code a
  second time, tsidp revokes the tokens that the first use issued.
* **A client change revokes its tokens.** When you delete a client, rotate its
  secret or change its redirect URIs in the admin UI, tsidp revokes all its
  codes and tokens. This includes the tokens that a request in progress would
  issue.
* **Resource indicators are bound.** In the code grant, `/token` refuses a
  `resource` that the authorization request did not name, if that request
  named one or more. A refresh can not add a resource.
* **Token exchange is bound** (`--enable-sts`). The new token expires no later
  than the subject token. tsidp checks the user with tailscaled again. A caller
  without client credentials (a tailnet node) can exchange only a token that
  tsidp issued to that caller. An `actor_token` must belong to the caller.
* **Client credentials never degrade.** tsidp refuses wrong or unknown
  credentials on the token exchange and introspection endpoints. Only a
  request with no credentials gets the identity of the tailnet node that
  calls. `/introspect` shows such a caller only its own tokens. Other tokens
  show `{"active": false}`.
* **Limits.** tsidp keeps a maximum of 100 pending codes for each user, 10 000
  pending codes in total and 100 000 live access tokens (1 000 for each user). It accepts a maximum
  of 1 000 dynamically registered clients and 20 redirect URIs for each
  client. A URI has a maximum of 2 048 bytes. A client name has a maximum of
  200 characters and no control characters. Over a code, token or DCR limit,
  the error is `temporarily_unavailable`. Over a metadata or URI limit, the
  error is `invalid_client_metadata` or `invalid_redirect_uri`.
* **The signing key is not replaced.** If the stored signing key
  (`oidc-key.json`) is not valid, tsidp stops at start with an error. To get a
  new key, delete the stored key. If two tsidp processes start at the same
  time on an empty store, they get the same key.
* **The client registry stays in step with the store.** tsidp writes one
  client change at a time. Memory changes only after the store accepts the
  write. After a failed write, tsidp reads the store again.
* **The serve configuration is checked on each pass.** If a different writer
  removes the tsidp handler, tsidp puts it back. This works only when tsidp
  runs as root or as the same user as tailscaled (the Kubernetes manifests do
  this). In `compose.yaml`, tailscaled runs as root and tsidp does not, so
  `TSIDP_CONFIGURE_SERVE` is off and the sidecar installs `serve.json`.
  tsidp writes only when the reply has an ETag.
* **Admin UI** output is attribute-escaped. The server sends a strict
  `Content-Security-Policy` (no inline script, no framing).
* **Admin listener** (`/healthz`, `/readyz`, `/metrics`) has no
  authentication. `/readyz` gives only readiness booleans and the issuer. Use
  the `networkPolicy.adminIngressFrom` value of the chart to limit access.
* **Dependencies.** CI checks the dependencies with `cargo deny`
  (`deny.toml`). One advisory is accepted: RUSTSEC-2023-0071 (`rsa`, no fix
  is available). `deny.toml` gives the reason next to the ignore. Dependabot
  (`.github/dependabot.yml`) updates the cargo, Docker and GitHub Actions
  dependencies each week.
* **Image.** The image is a static musl binary on
  `gcr.io/distroless/static-debian12:nonroot`, pinned by digest. It has no
  libc, OpenSSL or libstdc++ packages to patch.

### Known limits

* A person who has a used authorization code can send it again. This revokes
  the tokens of that login, and the user must log in again. tsidp does this
  before it checks the client credentials.
* A change to one client (delete, new secret, new redirect URIs) stops each
  login that is in progress at that moment, for all clients. The user must
  start the login again.
* A registered client with valid credentials can exchange or introspect each
  live token that it holds. Only callers without credentials are bound to
  their own tokens.
* All pods that the NetworkPolicy permits can reach the admin listener (9464)
  and the cluster listener (8080). `/metrics` has no authentication.
* The state contains the client secrets in clear text, in the same format as
  the Go server. The Kubernetes Role can not limit `create` to one Secret name.
* Memory can be behind the store for a short time. This occurs if the store
  accepts a client write, the reply is lost, and the read after it also fails.
  The next write or a restart corrects it.
* All tokens and codes are in memory. A restart ends all sessions.

## Development

You do not need a local Rust toolchain. Each command runs in the dev
container, and Docker is the only host tool. [AGENTS.md](AGENTS.md) gives the
rules for people and agents that change this repository: the language
standard, the tools in Docker, no code comments and the formal models.

```sh
./scripts/dev.sh cargo test                 # or .\scripts\dev.ps1 cargo test on Windows
make clippy
make comments                               # fail if the code has a comment
make formal                                 # TLA+ model checks
make coverage                               # per-file line coverage (about 93%)
make dev                                    # fake identity on http://127.0.0.1:8443
make docker-image                           # tsidp:local
make image-tar                              # dist/tsidp-<version>.tar for sideloading
scripts/e2e-login.sh https://idp.<tailnet>.ts.net <client id> <redirect uri>   # verify a deployment
```

On Windows, run `scripts/dev.sh` in Git Bash, or use `scripts/dev.ps1` in
PowerShell.

Code comments are not permitted. `make comments` runs
`scripts/comments.py check`, and CI runs the same check.

The directory `formal/` contains TLA+ models of the shared state of the
server: `TokenFamily`, `AuthCode`, `ClientStore`, `KeyInit` and `ServeLink`.
`make formal` (or `bash formal/check.sh all`) does 14 runs. Each mutant run
must fail. CI also runs the models.

Agents can use two skills. `.claude/skills/verify-tsidp` drives a real server.
`.claude/skills/formal-verify-tsidp` runs the models.

Open the folder in VS Code. Then select "Reopen in Container". The container
has rust-analyzer, kubectl and helm (`.devcontainer/devcontainer.json`).

## Upgrade from 0.1.0

Release 0.1.0 listens on `127.0.0.1:8443`. With a userspace sidecar, a tailnet
peer that the policy permits to connect to port 8443 can act as each user.
A peer that has only `tcp:443` can not. Do these steps:

1. Set `TSIDP_LISTEN=127.0.0.2:8443`, or remove the variable.
2. Change the proxy target in the serve configuration (`serve.json`, the
   ConfigMap, or the chart) to `http://127.0.0.2:8443`.
3. In Kubernetes, set `TSIDP_ADMIN_LISTEN` and `TSIDP_CLUSTER_LISTEN` to the
   pod IP, as the manifests in this repository do.
4. Do this check from a tailnet device that has access to all ports of the
   node. The connection must fail:
   `curl -H 'X-Forwarded-For: <admin ip>' http://<idp tailnet ip>:8443/clients`.

If you keep `127.0.0.1:8443` with a userspace sidecar, the new version does
not become ready. This is intended.

## Migrating from the Go tsidp

1. Deploy the sidecar pair with the file backend (`deploy/kubernetes/overlays/pvc`
   or Compose). Copy `oidc-key.json` and `oidc-funnel-clients.json` into the
   state directory. The client IDs, the secrets and the signing key stay the
   same. Thus the relying parties and the JWKS stay valid.
2. The sidecar is now the tailnet node. Use the same hostname, so that the
   issuer URL does not change. Before you start, remove the old node from the
   admin console. If you do not, the new node gets the name `idp-1`.
3. Replace `TS_STATE_DIR`/`TS_HOSTNAME`/`TS_AUTHKEY` with their sidecar
   equivalents (`TS_STATE_DIR` or `TS_KUBE_SECRET`, `TS_HOSTNAME`, `TS_AUTHKEY`
   on the `tailscale` container). Use a reusable auth key. `TSIDP_ENABLE_STS`,
   `TSIDP_USE_FUNNEL` and `TSIDP_LOG` keep their names. You do not need
   `TAILSCALE_USE_WIP_CODE`.

## License

BSD-3-Clause, the same as upstream.
