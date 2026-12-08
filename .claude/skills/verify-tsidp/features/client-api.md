# Client admin API

An admin manages OIDC clients as JSON on the tailnet listener: create a confidential or public client, list and read clients, rotate a secret and delete a client. Applications with the DCR grant can also register themselves at `/register`.

## Sub-features

- `api-create` creates a confidential client and returns its secret once.
- `api-create-public` creates a public client with no secret.
- `api-list` lists clients with secrets left out.
- `api-get` reads one client with its secret left out.
- `api-rotate` replaces the secret and returns the new one.
- `api-delete` removes the client.
- `api-validate` rejects a plain `http://` redirect URI for a host that is not loopback.
- `api-dcr` registers a client through RFC 7591 dynamic client registration.
- `api-persist` writes clients to `oidc-funnel-clients.json` in the state dir.

## How to get to it (user POV)

- An admin on the tailnet runs `curl` against `https://<issuer>/clients/...`, as documented in `docs/kubernetes.md` under Admin API.
- An application posts its metadata to `https://<issuer>/register`.

## Driving it with verify.sh

Preconditions:

- `bash $V doctor` ends in `doctor: OK`.
- No client named `demo`, `pub` or `dcr-app` exists.

- **Create (`api-create`).** Run `bash $V curl client-create -X POST -H 'Content-Type: application/json' -d '{"name":"demo","redirect_uris":["https://app.example/cb"]}' $T/clients/new`. The body holds `client_id` (32 hex), `client_secret` (64 hex), `"client_name":"demo"` and `"token_endpoint_auth_method":"client_secret_basic"`. Read `ID` with `grep -o '"client_id":"[^"]*"' $E/*-client-create.txt | cut -d'"' -f4`.
- **Create public (`api-create-public`).** Run `bash $V curl public-create -X POST -H 'Content-Type: application/json' -d '{"name":"pub","redirect_uris":["https://pub.example/cb"],"public":true}' $T/clients/new`. The body holds `"token_endpoint_auth_method":"none"` and no `client_secret`.
- **List (`api-list`).** Run `bash $V curl clients-list $T/clients/`. The body is a JSON array with both clients, and `grep -c '"client_secret":' $E/*-clients-list.txt` prints `0`.
- **Get (`api-get`).** Run `bash $V curl client-get $T/clients/$ID`. The status is `200`, the body holds `"client_name":"demo"` and no `"client_secret":` key.
- **Rotate (`api-rotate`).** Run `bash $V curl rotate -X POST $T/clients/$ID/secret`. The body is `{"client_id":"<id>","client_secret":"<new 64 hex>"}` and the secret differs from the one in the create transcript. To show the old secret is dead, get a new code with the authorize step from [login.md](./login.md) and redeem it with `-u "$ID:<old secret>"`. The status is `401` and the error is `invalid_client`. Redeem a second new code with the new secret and the status is `200`.
- **Validate (`api-validate`).** Run `bash $V curl bad-uri -X POST -H 'Content-Type: application/json' -d '{"name":"bad","redirect_uris":["http://app.example/cb"]}' $T/clients/new`. The status is `400` and the description says `http:// redirect URIs are only allowed for localhost`.
- **Register (`api-dcr`).** Run `bash $V curl dcr -X POST -H 'Content-Type: application/json' -d '{"client_name":"dcr-app","redirect_uris":["https://dcr.example/cb"]}' $T/register`. The status is `201` and the body holds `client_id`, `client_secret` and `"client_secret_expires_at":0`.
- **Delete (`api-delete`).** Run `bash $V curl client-delete -X DELETE $T/clients/$ID`. The status is `204`. Run `bash $V curl client-get-deleted $T/clients/$ID`. The status is `404` and the body is `{"error":"not_found","error_description":"client not found"}`.
- **Proof (`api-persist`).** Run `bash $V exec state-files sh -c 'ls -l /tmp/tsidp-state && cat /tmp/tsidp-state/oidc-funnel-clients.json'`. The file has mode `-rw-------`, holds the clients that still exist keyed by client id, and each entry carries both `redirect_uris` and the legacy `redirect_uri` field. The deleted client is absent.

## Gotchas

- The secret appears only in the create and rotate responses. Take it from those transcripts.
- Search for the key `"client_secret":` with its colon. The plain word also matches the value `client_secret_basic`.
- `/token` finds the client through the code or refresh token before it checks the secret. A wrong secret with a made-up code answers `400 invalid_grant`, not `401`. Use a real code to see the client check.
- A browser-originated request with `Sec-Fetch-Site: cross-site` is rejected with `403` and `cross-site request rejected`. Plain curl sends no such header and passes.
- The form encoding of create takes `redirect_uri` (singular, one URI per line). The admin UI form takes `redirect_uris`. Do not mix them up.
- The caller here always has the admin and DCR grants, so the `access_denied` answers for a caller without them cannot be driven with this skill.
- The state file holds secrets in clear text. It exists only inside the container and goes away with `bash $V down`, but the `state-files` transcript stays in `.verify/`.
