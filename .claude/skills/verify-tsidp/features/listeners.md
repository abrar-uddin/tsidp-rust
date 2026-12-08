# Listener split

tsidp serves two audiences on two listeners. The tailnet listener serves everything and knows who the caller is. The cluster listener is for pods behind a Kubernetes Service: it serves only the endpoints that need no caller identity, and its discovery document points the server-to-server endpoints at the cluster URL while the issuer and the authorization endpoint stay on the tailnet.

## Sub-features

- `split-tailnet-discovery` advertises every endpoint, including registration, under the issuer URL.
- `split-cluster-discovery` advertises token, userinfo, introspection and jwks under the cluster URL, keeps `issuer` and `authorization_endpoint` on the tailnet, and leaves registration out.
- `split-cluster-serves` answers discovery, jwks, `/token`, `/introspect`, `/userinfo` and `/healthz` on the cluster listener.
- `split-cluster-refuses` answers `404` on the cluster listener for `/authorize`, `/register`, `/clients` and the admin UI.
- `split-shared-state` redeems on the cluster listener a code that was issued on the tailnet listener.

## How to get to it (user POV)

- A browser or a tailnet device uses `https://<issuer>/...`, which `tailscale serve` proxies to the tailnet listener.
- A pod uses the cluster Service, for example `http://tsidp.tsidp.svc.cluster.local:8080/...`, which reaches the cluster listener.

## Driving it with verify.sh

Preconditions:

- `bash $V doctor` ends in `doctor: OK`.
- The instance runs with the default flags, so neither `--cluster-public-url` nor `--cluster-issuer-url` is set.

- **Tailnet discovery (`split-tailnet-discovery`).** Run `bash $V curl tailnet-disco $T/.well-known/openid-configuration`. `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `introspection_endpoint`, `jwks_uri` and `registration_endpoint` all start with `https://tsidp.dev.example.ts.net`. `grant_types_supported` lists `authorization_code`, `refresh_token` and `urn:ietf:params:oauth:grant-type:token-exchange`.
- **Cluster discovery (`split-cluster-discovery`).** Run `bash $V curl cluster-disco $C/.well-known/openid-configuration`. `issuer` is `https://tsidp.dev.example.ts.net` and `authorization_endpoint` is `https://tsidp.dev.example.ts.net/authorize`. `token_endpoint`, `userinfo_endpoint`, `introspection_endpoint` and `jwks_uri` start with `http://127.0.0.1:8080`, which is the request's Host. There is no `registration_endpoint`.
- **Cluster serves (`split-cluster-serves`).** Run `bash $V curl cluster-jwks $C/.well-known/jwks.json`. The status is `200` and the body holds one key with `"alg":"RS256"` and `"kty":"RSA"`. Run `bash $V curl cluster-healthz $C/healthz`. The status is `200`. Run `bash $V curl cluster-oas $C/.well-known/oauth-authorization-server`. The status is `200`.
- **Cluster refuses (`split-cluster-refuses`).** Run `bash $V curl cluster-authorize "$C/authorize?client_id=x"`, `bash $V curl cluster-ui $C/`, `bash $V curl cluster-clients $C/clients/` and `bash $V curl cluster-register -X POST $C/register`. Each status is `404`.
- **Shared state (`split-shared-state`).** Follow [login.md](./login.md): authorize on `$T`, then redeem on `$C/token` and read `$C/userinfo`. Both answer `200`. Repeat the redeem and userinfo steps of a second login against `$T` to show the tailnet listener serves them too.
- **Cluster URL override.** Restart with `bash $V down` and `TSIDP_VERIFY_FLAGS="--cluster-public-url http://tsidp.tsidp.svc:8080" bash $V up`. In cluster discovery the four server-to-server endpoints now start with `http://tsidp.tsidp.svc:8080` whatever the Host header is.
- **Proof.** The two discovery transcripts side by side, plus the four `404` transcripts.

## Gotchas

- Without `--cluster-public-url` the cluster discovery URLs follow the Host header of the request. `$C` gives `http://127.0.0.1:8080`. Send `-H 'Host: tsidp.tsidp.svc:8080'` to see another value.
- `--cluster-issuer-url` makes the cluster listener a second issuer and changes `iss` in tokens minted there. Verify it on its own instance, and check the `iss` claim with `bash $V jwt`.
- The tailnet listener trusts `X-Forwarded-For`. In this dev instance the header changes nothing because the identity is fixed. Behaviour that depends on the caller's address is not covered here.
- `/readyz`, `/metrics` and `/version` are on the admin listener only. `$T/readyz` is `404`.
