# OIDC login

A relying party sends the user's browser to `/authorize`, receives a code on its redirect URI, redeems the code at `/token` for an ID token, an access token and a refresh token, and reads the user's claims from `/userinfo`. The user is whoever the tailnet says the caller is, so there is no login page and no consent screen.

## Sub-features

- `login-code` issues a code to a registered redirect URI and echoes `state`.
- `login-token` redeems the code once for `id_token`, `access_token` and `refresh_token`.
- `login-userinfo` returns the caller's claims for a bearer access token.
- `login-replay` rejects a second use of the same code, and revokes the tokens that the first use issued.
- `login-refresh` rotates the refresh token, and revokes the whole grant when an old one is replayed.
- `login-pkce` requires PKCE S256 from a public client.
- `login-redirect` refuses a redirect URI that is not registered, without redirecting.
- `login-introspect` reports whether a token is active to the client that owns it.

## How to get to it (user POV)

- A browser on the tailnet opens `https://<issuer>/authorize?...` from the relying party's login button.
- The relying party's backend posts to `/token`, on the tailnet URL or on the cluster Service.
- The relying party's backend calls `/userinfo` and `/introspect` the same way.

## Driving it with verify.sh

Preconditions:

- `bash $V doctor` ends in `doctor: OK`.
- No client named `demo` or `pub` exists.

- **Register the relying party.** Run `bash $V curl client-create -X POST -H 'Content-Type: application/json' -d '{"name":"demo","redirect_uris":["https://app.example/cb"]}' $T/clients/new`. The body holds `client_id` and `client_secret`. Read them with `ID=$(grep -o '"client_id":"[^"]*"' $E/*-client-create.txt | cut -d'"' -f4)` and `SEC=$(grep -o '"client_secret":"[^"]*"' $E/*-client-create.txt | cut -d'"' -f4)`.
- **Authorize (`login-code`).** Run `bash $V curl authorize "$T/authorize?response_type=code&client_id=$ID&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20email%20profile&state=s1&nonce=n1"`. The status is `302` and `location:` is `https://app.example/cb?code=<64 hex>&state=s1`. Read the code with `CODE=$(grep -i '^location:' $E/*-authorize.txt | sed 's/.*code=\([^&]*\).*/\1/' | tr -d '\r')`.
- **Redeem (`login-token`).** Run `bash $V curl token -u "$ID:$SEC" -d "grant_type=authorization_code&code=$CODE&redirect_uri=https://app.example/cb" $C/token`. The status is `200` and the body holds `access_token`, `id_token`, `refresh_token` and `"expires_in":300`. Read `AT` and `RT` from it the same way as the client id.
- **Check the ID token.** Run `bash $V jwt id-token-claims $E/NN-token.txt` with the real transcript name. The claims show `"iss":"https://tsidp.dev.example.ts.net"`, `"aud":["<client id>"]`, `"email":"alice@example.com"` and `"nonce":"n1"`. This decodes the token and does not check its signature.
- **Userinfo (`login-userinfo`).** Run `bash $V curl userinfo -H "Authorization: Bearer $AT" $C/userinfo`. The body is `{"email":"alice@example.com","name":"alice","preferred_username":"alice","sub":"userid:1","username":"alice"}`.
- **Refresh (`login-refresh`).** Run `bash $V curl refresh -u "$ID:$SEC" -d "grant_type=refresh_token&refresh_token=$RT" $C/token`. The status is `200` and the body holds a new `refresh_token` that differs from `$RT`. Run it again with the label `refresh-replay` and the same `$RT`. The status is `400` and the description is `refresh token already used; all tokens from this authorization are revoked`.
- **Introspect (`login-introspect`).** Run `bash $V curl introspect -u "$ID:$SEC" -d "token=$AT" $C/introspect`. Before the refresh replay the body holds `"active":true`. After it the body is `{"active":false}`.
- **Replay the code (`login-replay`).** Do this step after the refresh and introspect steps. Run the redeem command again with the label `code-replay`. The status is `400` and the body is `{"error":"invalid_grant","error_description":"code not found or expired"}`. The replay also revokes the tokens that the first redeem issued.
- **Public client (`login-pkce`).** Run `bash $V curl public-create -X POST -H 'Content-Type: application/json' -d '{"name":"pub","redirect_uris":["https://pub.example/cb"],"public":true}' $T/clients/new` and read `PID`. Run `bash $V curl public-no-pkce "$T/authorize?response_type=code&client_id=$PID&redirect_uri=https%3A%2F%2Fpub.example%2Fcb&scope=openid&state=s2"`. The status is `302` and `location:` carries `error=invalid_request` and `public+clients+must+use+PKCE`. For the passing path, run `bash $V pkce pkce`, then read `VER=$(grep '^verifier=' $E/*-pkce.txt | cut -d= -f2)` and `CH=$(grep '^challenge=' $E/*-pkce.txt | cut -d= -f2)`. Run `bash $V curl public-authorize "$T/authorize?response_type=code&client_id=$PID&redirect_uri=https%3A%2F%2Fpub.example%2Fcb&scope=openid&state=s3&code_challenge=$CH&code_challenge_method=S256"` and read `CODE` from its `location:`. Run `bash $V curl public-token -d "grant_type=authorization_code&code=$CODE&redirect_uri=https://pub.example/cb&client_id=$PID&code_verifier=$VER" $C/token` with no `-u`. The status is `200`. Change one character of `$VER` in a second attempt with a new code and the status is `400` with `invalid_grant`.
- **Unregistered redirect (`login-redirect`).** Run `bash $V curl bad-redirect "$T/authorize?response_type=code&client_id=$ID&redirect_uri=https%3A%2F%2Fevil.example%2Fcb"`. The status is `400`, there is no `location:` header, and the body is `{"error":"invalid_request","error_description":"redirect_uri mismatch"}`.
- **Proof.** Run `bash $V curl metrics $A/metrics`. `tsidp_auth_codes_issued_total` and `tsidp_tokens_issued_total` count the logins you ran, and `tsidp_oauth_errors_total` counts the rejected requests on `/token`, `/introspect` and `/userinfo`.

## Gotchas

- A code works once and lasts 300 seconds. Read it from the newest authorize transcript. `$E/*-authorize.txt` matches every transcript with that label, so use a new label for each authorize request.
- The `location:` header ends in a carriage return. Without `tr -d '\r'` the code is wrong and `/token` answers `invalid_grant`.
- Replaying a refresh token revokes the access token from the same login too. Run the introspect and userinfo steps before the replay step when you want them to pass.
- A second use of a code revokes all tokens from the same login, also the refreshed ones. If you replay the code before the refresh step, the refresh fails with `invalid_grant`.
- `/authorize` exists only on the tailnet listener. On the cluster listener it is `404`, which is correct and not a failure of login.
- The `redirect_uri` in the token request must equal the one in the authorize request.
- The issuer in the dev instance is always `https://tsidp.dev.example.ts.net`. It is not reachable. Send requests to `$T` and `$C`.
