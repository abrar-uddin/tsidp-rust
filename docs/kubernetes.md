# Running tsidp on Kubernetes

tsidp runs as a StatefulSet with one replica and a `tailscale/tailscale`
sidecar. The sidecar is the tailnet node (`idp.<tailnet>.ts.net`). tsidp is a
plain HTTP service in the same pod. [design.md](design.md) gives the reasons.

This guide comes from a live deployment on k3s with Flux and Headlamp
([field report](field-report-2026-10-14-k3s-headlamp.md)). In that cluster, the
pods have no tailnet access, but the node runs `tailscaled`. The cluster
listener is for this type of cluster.

## Prerequisites

* A tailnet with MagicDNS and HTTPS certificates enabled.
* Node credentials for the sidecar: a reusable auth key or an OAuth client
  (see [Node authentication](#node-authentication)). Workload identity
  federation is also possible. For it, set `TS_CLIENT_ID` and `TS_AUDIENCE` on
  the sidecar.
* The policy entries in [Tailnet policy](#tailnet-policy).
* The image. Releases publish `ghcr.io/abrar-uddin/tsidp-rust:X.Y.Z` and
  `:latest`. Pushes to `main` publish `:main` and `:sha-...`. The packages are
  public. You do not configure anything for pulls.

## Image

Releases publish `ghcr.io/abrar-uddin/tsidp-rust:X.Y.Z` (also `:X.Y` and
`:latest`) for amd64 and arm64. Pushes to `main` publish `:main` and
`:sha-<commit>`. The packages are public, thus you do not need a pull secret.
If you copy the image into a private registry, add the necessary
`imagePullSecrets` to the `tsidp` ServiceAccount.

You can also build the image on your computer:

```sh
make docker-image                       # builds tsidp:local for the host arch
make image-tar                          # docker save -> dist/tsidp-<version>.tar
```

Load the image into a cluster without a registry:

| cluster | command |
|---|---|
| k3s | `sudo k3s ctr -n k8s.io images import dist/tsidp-<version>.tar` |
| kind | `kind load image-archive dist/tsidp-<version>.tar` |
| k0s | `sudo k0s ctr -n k8s.io images import dist/tsidp-<version>.tar` |

Then set `imagePullPolicy: Never` (or `IfNotPresent`) and the tag that you
imported. `GET :9464/version` returns the `VERSION` build argument. Use it to
find which build a pod runs after a new import.

## Node authentication

The sidecar registers the node on the first start. After that, the node
identity is in the `TS_KUBE_SECRET` Secret (or the state volume), and the
sidecar does not use the key.

The sidecar (Tailscale 1.106.3 and later) exits when someone deletes its device
from the tailnet. The pod must then register again. Thus, use a reusable auth
key or an OAuth client secret. A one-time key does not let the pod recover.

**Auth key** (the quick-start procedure): create a reusable key. Put it in a
Secret with the name `tsidp-authkey` and the key `TS_AUTHKEY`.

**OAuth client** (no long-lived key in git): create an OAuth client with the
`auth_keys` write scope for `tag:tsidp`. Obey these three rules:

1. Nodes from an OAuth client have the defaults `ephemeral=true` and
   `preauthorized=false`. If an ephemeral `idp` node stays offline for a long
   time, the control server deletes it. The stored state is then old, and the
   next start registers the node as `idp-1`. Add
   `?ephemeral=false&preauthorized=true` to the key.
2. A `secretKeyRef` cannot hold a query string. Kubernetes `$(VAR)` expansion
   can hold one, if the variable that it refers to is earlier in the list:
   ```yaml
   - name: TS_OAUTH_CLIENT_SECRET
     valueFrom: { secretKeyRef: { name: tsidp-oauth, key: client_secret } }
   - name: TS_AUTHKEY
     value: "$(TS_OAUTH_CLIENT_SECRET)?ephemeral=false&preauthorized=true"
   - name: TS_EXTRA_ARGS
     value: "--advertise-tags=tag:tsidp"
   ```
   The kustomize base has this block as a comment. The chart makes it from
   `tailscale.oauth.*`.
3. The OAuth client can make keys only for the tags that it owns.
   `tagOwners["tag:tsidp"]` must include the tag of the OAuth client itself
   (for example `tag:tailscale-operator` if you use the client of the
   operator again).

**Another control server.** For Headscale or another control server, set
`TS_EXTRA_ARGS=--login-server=https://...` on the sidecar. If `TS_EXTRA_ARGS`
already has `--advertise-tags`, put the two flags in the same value. In the
chart, use `tailscale.extraArgs`. tsidp does not need a flag for this, because
the sidecar does the login.

**Secrets from an operator.** All secret operators are possible. The Secret
must have the expected key. An example with the 1Password operator:

```yaml
apiVersion: onepassword.com/v1
kind: OnePasswordItem
metadata: { name: tsidp-oauth, namespace: tsidp }
spec: { itemPath: "vaults/homelab/items/tsidp-oauth-client" }   # field: client_secret
```

With External Secrets, use an `ExternalSecret` with `target.name` set to
`tsidp-oauth` and data that maps `client_secret`.

## Tailnet policy

Two types of sources must get access to the node on port 443. The first type
is people, through the browser. The second type is machines that get the
discovery document or the JWKS. Examples are the kube-apiserver host if it runs
`tailscaled`, or operator proxies if you use an egress Service. The people who
manage clients also need a capability grant:

```jsonc
"grants": [
  // reachability: humans and tagged machines (apiserver host, operator proxies)
  { "src": ["autogroup:member", "autogroup:tagged"], "dst": ["tag:tsidp"], "ip": ["443"] },

  // who may administer tsidp, and extra claims for everyone matched
  { "src": ["autogroup:admin"], "dst": ["tag:tsidp"],
    "app": { "tailscale.com/cap/tsidp": [{
      "allow_admin_ui": true,
      "allow_dcr": true,
      "groups": ["admins"],                     // -> `groups` claim; bind RBAC to it
      "extraClaims": { "email_verified": true },
      "includeInUserInfo": true,
      "users": ["*"], "resources": ["*"]        // only needed for token exchange
    }] } }
]
```

Grants apply immediately. A restart is not necessary. The `groups` value makes
Kubernetes RBAC easy, because the username claim is a long pseudo email
address for GitHub and passkey logins (see [kube-apiserver](#kube-apiserver)).

Permit only `tcp:443` to the tsidp node. Do not give a wider grant or ACL to
`tag:tsidp`. This is a second protection. The first protection is the listener
address: with `TS_USERSPACE=true`, tailscaled sends each tailnet connection for
the node to `127.0.0.1:<port>`, so tsidp listens on `127.0.0.2:8443` and the
other listeners use the pod IP. A grant from admins to all ports of all nodes
is common. To do a check, run these commands from a device that has such a
grant. Each command must fail to connect.

```sh
curl -m 10 -H 'X-Forwarded-For: <admin ip>' http://<idp tailnet ip>:8443/clients
curl -m 10 http://<idp tailnet ip>:9464/metrics
curl -m 10 http://<idp tailnet ip>:8080/.well-known/openid-configuration
```

For a pod with only an IPv6 address, write the listener addresses as
`[$(POD_IP)]:8080` and `[$(POD_IP)]:9464`.

## Install with kustomize

```sh
kubectl apply -k deploy/kubernetes/base
kubectl -n tsidp create secret generic tsidp-authkey --from-literal=TS_AUTHKEY=tskey-auth-...
kubectl -n tsidp rollout status sts/tsidp
```

The default base keeps all state in two Secrets. `tsidp-tailscale-state` is for
the node. `tsidp-state` is for the signing key and the clients. The Role in
`rbac.yaml` gives the permissions for both. For a PersistentVolume, use
`deploy/kubernetes/overlays/pvc`. Use this overlay also to move a Go tsidp data
directory: copy `oidc-key.json` and `oidc-funnel-clients.json` into the volume.

The base was tested on k3s without changes. These parts worked:

* The namespace label `pod-security.kubernetes.io/enforce: restricted`. Both
  containers run as 65532, with dropped capabilities and the runtime seccomp
  profile.
* The `NetworkPolicy` with the policy controller of k3s.
* The `TS_SERVE_CONFIG` ConfigMap. The sidecar applies it before tsidp starts.
  tsidp then logs `already configured`.
* The `failureThreshold: 120` of the startup probe. It gives sufficient time
  for the certificate.

The clients stayed after pod replacements and after an image change with the
Secret backend.

## Install with Helm

```sh
helm install tsidp oci://ghcr.io/abrar-uddin/charts/tsidp --version 0.1.0 \
  -n tsidp --create-namespace \
  --set tailscale.authKeySecret=tsidp-authkey \
  --set tailscale.hostname=idp
```

You can also use `charts/tsidp` from a checkout in the same way.

For an OAuth client, use these flags:

```sh
  --set tailscale.oauth.existingSecret=tsidp-oauth \
  --set tailscale.oauth.tags=tag:tsidp
```

Other useful values are `tailscale.funnel`, `tailscale.extraArgs`,
`tsidp.clusterPublicUrl`, `tsidp.clusterIssuerUrl`, `tsidp.jwtAccessTokens`,
`tsidp.allowTaggedNodes`, `tsidp.extraScopes`, `tsidp.issuerUrl`,
`serviceMonitor.enabled` and `persistence.*`. The chart makes the same objects
as the kustomize base. The chart was not yet used in a live deployment.

## First start

Read the sidecar log until the node is Running. Then read `/readyz`:

```sh
kubectl -n tsidp logs sts/tsidp -c tailscale -f
kubectl -n tsidp port-forward sts/tsidp 9464 & curl -s localhost:9464/readyz
```

```json
{"ready":true,"issuer":"https://idp.<tailnet>.ts.net","clients":0,
 "state_backend":"kubernetes secret tsidp/tsidp-state",
 "tailscaled":{"running":true,"version":"1.106.4","serve_config":{"Ok":"already configured"},...}}
```

Readiness follows the state of tailscaled, not the TLS certificate. The first
HTTPS request to `https://idp.<tailnet>.ts.net` can fail for up to one minute
after readiness. In this time, the sidecar gets the certificate from Let's
Encrypt. If the request fails, try again. This wait occurs one time for each
node.

## Admin API

The admin UI uses a JSON API on the tailnet listener. You can use the same API.
The `allow_admin_ui` grant of the device that sends the request controls
access. Run these commands from a device whose user has the grant.

```sh
IDP=https://idp.<tailnet>.ts.net

# create (public client: PKCE, no secret)
curl -s -X POST $IDP/clients/new -H 'Content-Type: application/json' \
  -d '{"name":"headlamp","redirect_uris":["https://headlamp.<tailnet>.ts.net/oidc-callback"],"public":true}'
# create (confidential client; the secret is only ever shown in this response)
curl -s -X POST $IDP/clients/new -H 'Content-Type: application/json' \
  -d '{"name":"grafana","redirect_uris":["https://grafana.example/login/generic_oauth"]}'
# the same as a form: name=..., redirect_uri=<one per line>, public=1
curl -s $IDP/clients/                          # list (secrets redacted)
curl -s $IDP/clients/<client_id>               # get
curl -s -X POST $IDP/clients/<client_id>/secret   # rotate; makes a public client confidential
curl -s -X DELETE $IDP/clients/<client_id>     # delete and revoke its tokens
```

A create request accepts these fields: `name`, `redirect_uris` (array) or
`redirect_uri` (one URI on each line), and `public` (bool). Replies use the
RFC 7591 field names (`client_id`, `client_secret`, `client_name`,
`redirect_uris`, `token_endpoint_auth_method`). tsidp checks requests from a
browser for `Sec-Fetch-Site: same-origin`. This check has no effect on curl.

An application can also register itself with RFC 7591 dynamic client
registration at `POST /register`. Its device must have `allow_dcr`.

## Wiring up relying parties

tsidp has two URLs:

| URL | who uses it | what it serves |
|---|---|---|
| `https://idp.<tailnet>.ts.net` | browsers, all devices on the tailnet | all endpoints; the tailnet address of the caller gives the identity |
| `http://tsidp.tsidp.svc.cluster.local:8080` (the cluster Service) | pods | discovery, token, userinfo, introspection, jwks; no identity, no `/authorize` |

Pods on a usual CNI network cannot resolve or get access to the tailnet name.
Thus, relying parties in the cluster use the Service URL. The discovery
document from the Service is made for this use. `authorization_endpoint` is the
tailnet URL, because the browser can get access to it. `token_endpoint`,
`userinfo_endpoint`, `introspection_endpoint` and `jwks_uri` use the Service
URL.

```sh
$ curl -s http://tsidp.tsidp.svc.cluster.local:8080/.well-known/openid-configuration
{
  "issuer": "https://idp.<tailnet>.ts.net",
  "authorization_endpoint": "https://idp.<tailnet>.ts.net/authorize",
  "token_endpoint": "http://tsidp.tsidp.svc.cluster.local:8080/token",
  "userinfo_endpoint": "http://tsidp.tsidp.svc.cluster.local:8080/userinfo",
  "introspection_endpoint": "http://tsidp.tsidp.svc.cluster.local:8080/introspect",
  "jwks_uri": "http://tsidp.tsidp.svc.cluster.local:8080/.well-known/jwks.json",
  ...
}
```

The Service URL comes from `TSIDP_CLUSTER_PUBLIC_URL`. The manifests and the
chart set it to the Service that they make. If it is not set, tsidp uses the
`Host` header of the request. In both cases, the cluster listener does not use
an `X-Forwarded-*` header for identity.

### Which issuer does the relying party see?

**Default: `issuer` is the tailnet URL.** ID tokens have
`iss: https://idp.<tailnet>.ts.net`, from each listener. Use this mode when
tokens go to a system that validates them against the tailnet issuer. The
kube-apiserver is the most important example. The relying party gets discovery
from the Service URL. Thus, it must accept an `issuer` in the document that is
different from the URL of the document. Clients based on go-oidc refuse this by
default. They need their "insecure issuer" setting. Most clients have it:

| relying party | setting |
|---|---|
| Headlamp | `config.oidc.issuerURL=http://tsidp.tsidp.svc.cluster.local:8080`, `config.oidc.validatorIssuerURL=https://idp.<tailnet>.ts.net` |
| oauth2-proxy | `--oidc-issuer-url=http://tsidp.tsidp.svc.cluster.local:8080 --insecure-oidc-skip-issuer-verification` |
| go-oidc | `oidc.InsecureIssuerURLContext(ctx, "https://idp.<tailnet>.ts.net")` |
| Grafana | discovery is not necessary: set `auth_url`, `token_url` and `api_url` one by one (below) |

**Strict mode: `TSIDP_CLUSTER_ISSUER_URL=http://tsidp.tsidp.svc.cluster.local:8080`.**
The cluster listener becomes a second issuer. Its discovery document gives the
Service URL as `issuer`. Tokens from this listener have the Service URL as
`iss`. Thus, clients without an override (Argo CD, Dex connectors, Spring
Security) work without changes. Tokens from the tailnet listener keep the
tailnet issuer. Do not use this mode if the same tokens go to kube-apiserver or
to a different system that has the tailnet issuer.

tsidp accepts a request that has the same scope two times (Headlamp sends
`openid openid profile email`). It removes the duplicate scopes.

### Headlamp (verified)

Use the admin API (above) to register a public client with the redirect URI
`https://headlamp.<tailnet>.ts.net/oidc-callback`. Set these Headlamp chart
values:

```yaml
config:
  oidc:
    clientID: <client id>
    issuerURL: http://tsidp.tsidp.svc.cluster.local:8080   # discovery, token, jwks via the Service
    validatorIssuerURL: https://idp.<tailnet>.ts.net        # `iss` in the tokens
    callbackURL: https://headlamp.<tailnet>.ts.net/oidc-callback
    scopes: "openid profile email"
    usePKCE: true
    useAccessToken: false
```

`validatorIssuerURL` is mandatory. It is the go-oidc "insecure issuer" switch
of Headlamp. Set `callbackURL` explicitly. Do not rely on `X-Forwarded-Proto`
from the ingress proxy.

The ID token that you get:

```json
{"iss":"https://idp.<tailnet>.ts.net","aud":["<client id>"],"sub":"userid:1652...",
 "email":"abrar@github.idp.<tailnet>.ts.net","preferred_username":"abrar",
 "groups":["admins"],"email_verified":true}
```

### kube-apiserver

kube-apiserver gets discovery and JWKS from *its* configured issuer URL. Thus,
the control plane itself must get access to `https://idp.<tailnet>.ts.net`.
These are the options, the most simple first:

1. **The control-plane host runs `tailscaled`** (k3s, kubeadm, Talos with the
   Tailscale extension). You do not need more. The host resolves MagicDNS.
   The certificate is a public Let's Encrypt certificate, thus you do not need
   `--oidc-ca-file`
   (`OIDC: No x509 certificates provided, will use host's root CA set`). Give
   the tag of the host access to `tag:tsidp:443` (the `autogroup:tagged` grant
   above).
2. **Operator egress Service**: use an `ExternalName` Service with the
   `tailscale.com/tailnet-fqdn: idp.<tailnet>.ts.net` annotation. Add a
   CoreDNS rewrite that resolves the tailnet name to this Service in the
   cluster. Add a grant from the proxy tag to `tag:tsidp:443`.
3. **Structured authentication configuration** (Kubernetes 1.30 and later) has
   a separate `issuer.discoveryURL`. Before you set it to the Service, make
   sure that your version accepts a plain HTTP URL. If it does not, terminate
   TLS in front of the Service.

For k3s, edit `/etc/rancher/k3s/config.yaml`:

```yaml
kube-apiserver-arg:
  - oidc-issuer-url=https://idp.<tailnet>.ts.net
  - oidc-client-id=<headlamp client id>
  - oidc-username-claim=email
  - "oidc-username-prefix=tsidp:"
  - oidc-groups-claim=groups
  - "oidc-groups-prefix=tsidp:"
```

Put quotes around the items that end in a colon. Without quotes, YAML reads
`oidc-groups-prefix=tsidp:` as a map. The apiserver then fails with
`unknown flag`, and the control plane stays down until you correct the file.

Bind RBAC to the group from the capability grant, not to the username:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: tsidp-admins }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
subjects: [{ kind: Group, name: "tsidp:admins" }]
```

With `oidc-username-claim=email`, a GitHub or passkey user becomes
`tsidp:abrar@github.idp.<tailnet>.ts.net`. This is correct but long.
`preferred_username` (`abrar`) is shorter. But it is only the local part of the
login, and two identity providers can give the same value. Use group bindings.
Use the username only as information.

Verified: `kubectl --token=<id_token> auth whoami` shows the user and
`[tsidp:admins system:authenticated]`. A changed token gives `Unauthorized`.

### Grafana

```ini
[auth.generic_oauth]
enabled = true
name = Tailscale
client_id = ...
client_secret = ...
scopes = openid email profile
auth_url = https://idp.<tailnet>.ts.net/authorize
token_url = http://tsidp.tsidp.svc.cluster.local:8080/token
api_url = http://tsidp.tsidp.svc.cluster.local:8080/userinfo
use_pkce = true
```

If a client validates access tokens offline (Incus, MCP Toolbox, apps based on
zitadel/oidc), set `tsidp.jwtAccessTokens`.

### Public / SPA / CLI clients

Make the client with `public: true` (the UI checkbox, the API field, or
`"token_endpoint_auth_method": "none"` through DCR). The client must use PKCE
with S256. It sends only `client_id` to `/token`.

## Verifying a deployment

`scripts/e2e-login.sh` does the login procedure with curl from a tailnet
device. It sends an authorization request with PKCE, exchanges the code,
decodes the ID token and calls userinfo.

```sh
scripts/e2e-login.sh https://idp.<tailnet>.ts.net <client id> https://app/cb
# add --token-url http://tsidp.tsidp.svc.cluster.local:8080/token when run inside a pod
```

## Observability

* `GET :9464/healthz` is the liveness endpoint. `GET :9464/readyz` is the
  readiness endpoint. Its JSON body shows what is missing (tailscaled state,
  DNS name, serve config).
* `GET :9464/metrics` gives Prometheus counters: tokens, codes, exchanges,
  refused requests, whois failures and gauges for live tokens.
* `GET :9464/version` gives the `VERSION` of the build.
* `TSIDP_LOG_FORMAT=json` gives structured logs. Each token gives one
  `token issued` line with `for_user`, `sub`, `client_id` and `redirect_uri`.
* Optional: set `TS_ENABLE_HEALTH_CHECK=true` and `TS_LOCAL_ADDR_PORT` on the
  sidecar to give it a `/healthz` endpoint. tsidp does not need it.

## Troubleshooting

| symptom | cause / fix |
|---|---|
| `ErrImagePull` | make sure that the tag is on the [package page](https://github.com/abrar-uddin/tsidp-rust/pkgs/container/tsidp-rust); for a private copy, add a pull secret; or load the image without a registry (see [Image](#image)) |
| a StatefulSet change does not roll out when the pod is in `CrashLoopBackOff` | RollingUpdate waits for a Ready pod; run `kubectl -n tsidp delete pod tsidp-0` |
| RP log: `Post "https://idp.<tailnet>.ts.net/token": dial tcp: lookup idp.<tailnet>.ts.net ... no such host` | the RP uses tailnet URLs; set its issuer to the cluster Service and examine `TSIDP_CLUSTER_PUBLIC_URL` |
| RP log: `issuer did not match the issuer returned by provider` | this is expected in the default mode; set the issuer validation override of the RP to the tailnet URL (Headlamp `validatorIssuerURL`), or set `TSIDP_CLUSTER_ISSUER_URL` |
| `invalid value 'tcp://...' for '--port'` (old builds) or a warning about `TSIDP_PORT` | Kubernetes adds service links for a Service with the name `tsidp`; the manifests set `enableServiceLinks: false`; current builds ignore a `TSIDP_PORT` that is not a number (use `TSIDP_ISSUER_PORT`) |
| `https://idp.<tailnet>.ts.net` gives no reply for the first minute | the sidecar gets the certificate; `/readyz` does not wait for it |
| the node registers as `idp-1` | the node state is old because the control server deleted an ephemeral node; use `?ephemeral=false` on OAuth keys, delete the old node and delete the state Secret |
| the sidecar exits after someone deleted its device from the tailnet | expected with Tailscale 1.106.3 and later; the pod registers again only with a reusable auth key or an OAuth client secret (see [Node authentication](#node-authentication)) |
| sidecar: `tag:tsidp` not permitted | `tagOwners["tag:tsidp"]` must include the tag of the OAuth client |
| the apiserver is down after you add OIDC flags on k3s | YAML reads an unquoted `...prefix=tsidp:` in `config.yaml` as a map; put quotes around it |
| `/readyz` shows `running: false` | the sidecar is not logged in; look for the login URL or an expired key in `kubectl logs -c tailscale` |
| `no DNS name` | MagicDNS or HTTPS is not enabled for the tailnet |
| `LocalAPI refused to write the serve config` | tsidp does not run as the uid of tailscaled; keep the `TS_SERVE_CONFIG` ConfigMap (the default) or run both containers as 65532 |
| `/readyz` shows `the serve-config reply has no ETag` | tsidp writes the serve config only when the GET reply has an ETag; set `TS_SERVE_CONFIG` on the sidecar |
| tsidp does not start: `the stored oidc-key.json is not a valid signing key` | tsidp does not replace a bad key; delete `oidc-key.json` from the state (the `tsidp-state` Secret or the volume) and restart; tokens that the old key signed then fail verification |
| tsidp does not start: `the tailnet listener ... is not on loopback` | the tailnet listener trusts `X-Forwarded-For`; set `--listen` (`TSIDP_LISTEN`) to `127.0.0.2:8443`; `tailscale serve` sends requests to it |
| `/readyz` returns `503` with `tailscaled is in userspace mode ... forge X-Forwarded-For` | `TSIDP_LISTEN` is `127.0.0.1`, `::1`, `localhost` or a wildcard address; set it to `127.0.0.2:8443` and set the proxy target in the serve configuration to `http://127.0.0.2:8443` |
| the issuer URL returns `502` after an upgrade | the serve configuration still has the target `http://127.0.0.1:8443`; change it to `http://127.0.0.2:8443` |
| `state directory ... is not writable by uid 65532` | set `fsGroup: 65532` (the default manifests do) or change the owner of the volume |
| the browser gets `access_denied: 100.x.y.z is not a tailnet peer` | the request did not come through `tailscale serve`, or the policy does not let the user get access to `tag:tsidp:443` |
| `application capability allow_admin_ui not granted` | add the grant above for your user |
| the token endpoint gives `invalid_client` | the secret is wrong, or a public client is registered as confidential (rotate the secret, or register again with `public: true`) |

## Not yet exercised on a live cluster

These parts have no field report yet: the Helm chart (the live run used the
kustomize base), the file backend and the PVC overlay, Funnel, token exchange,
dynamic client registration, JWT access tokens, tokens for tagged nodes,
refresh token rotation, Compose and the arm64 image. The test suite covers all
of them.
