# Admin UI

An admin opens the issuer URL in a browser and sees the list of OIDC clients. From there they add a client, see its secret once, edit its name and redirect URIs, regenerate its secret and delete it. The pages are rendered by the server and work without JavaScript, apart from the copy buttons and the confirm dialogs.

## Sub-features

- `ui-list` shows the clients with name, client id, redirect URIs and type, or an empty state.
- `ui-new` shows the create form and creates a client, showing the secret once.
- `ui-new-error` shows a form error and keeps the typed values when the input is invalid.
- `ui-edit` shows a client and saves a new name and redirect URIs.
- `ui-regenerate` issues a new secret and shows it once.
- `ui-delete` removes the client and returns to the list.
- `ui-csrf` rejects a form post that a browser marks as cross-site.
- `ui-headers` serves every page with the strict Content-Security-Policy and the other security headers.

## How to get to it (user POV)

- Open `https://<issuer>/` on a device whose user has the `allow_admin_ui` grant.
- Choose `Add New Client` on the list, which opens `/new`.
- Choose `Edit` in a client's row, which opens `/edit/<client id>`.

## Driving it with verify.sh

Preconditions:

- `bash $V doctor` ends in `doctor: OK`.
- No client named `ui-made` or `ui-renamed` exists.

- **Empty list (`ui-list`).** On a fresh instance run `bash $V curl ui-list-empty $T/`. The status is `200` and the page holds `<h3>No OIDC clients configured</h3>` and a link `Add New Client` to `/new`.
- **Open the form (`ui-new`).** Run `bash $V curl ui-new-get $T/new`. The page holds `<h2>Add New OIDC Client</h2>`, the fields `name`, `redirect_uris` and `public`, and a submit button `Create Client`.
- **Create (`ui-new`).** Run `bash $V curl ui-new-post -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'name=ui-made' --data-urlencode 'redirect_uris=https://ui.example/cb' -d action=save $T/new`. The status is `200`, the page holds the alert `Client created successfully. Save the client secret: it won't be shown again.` and two read-only inputs with `aria-label="Client ID"` and `aria-label="Client Secret"`. Read the id with `UI=$(grep -o 'action="/edit/[^"]*"' $E/*-ui-new-post.txt | head -1 | sed 's/.*edit\/\([^"]*\)"/\1/')`.
- **Invalid input (`ui-new-error`).** Run `bash $V curl ui-new-empty -H 'Sec-Fetch-Site: same-origin' -d 'name=x&redirect_uris=' $T/new`. The status is `200` and the page holds `<div class="alert alert-error">At least one redirect URI is required</div>`, with `value="x"` still in the name field.
- **Open a client (`ui-edit`).** Run `bash $V curl ui-edit-get $T/edit/$UI`. The page holds `<h2>Edit OIDC Client</h2>`, the buttons with `value="save"`, `value="regenerate_secret"` and `value="delete"`, and `Confidential (secret configured)`. The secret is not on the page.
- **Save (`ui-edit`).** Run `bash $V curl ui-edit-save -H 'Sec-Fetch-Site: same-origin' --data-urlencode 'name=ui-renamed' --data-urlencode 'redirect_uris=https://ui.example/cb2' -d action=save $T/edit/$UI`. The page holds the alert `Client updated successfully.`
- **Regenerate (`ui-regenerate`).** Run `bash $V curl ui-regen -H 'Sec-Fetch-Site: same-origin' -d action=regenerate_secret $T/edit/$UI`. The page holds the alert `New client secret generated. Save it: it won't be shown again.` and an input with `aria-label="Client Secret"` whose value differs from the one in the create transcript.
- **Confirm in the list (`ui-list`).** Run `bash $V curl ui-list $T/`. The page holds `1 client configured`, `<strong>ui-renamed</strong>`, `https://ui.example/cb2` and the badge `confidential`.
- **Cross-site post (`ui-csrf`).** Run `bash $V curl ui-cross-site -H 'Sec-Fetch-Site: cross-site' -d 'name=x&redirect_uris=https://x/cb' $T/new`. The status is `403` and the body is `{"error":"access_denied","error_description":"cross-site request rejected"}`. The list still shows one client.
- **Headers (`ui-headers`).** In any page transcript the response carries `content-security-policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `x-frame-options: DENY`, `x-content-type-options: nosniff` and `referrer-policy: no-referrer`. `bash $V curl ui-js $T/ui.js` answers `200` with `content-type: text/javascript; charset=utf-8`, and `$T/style.css` with `text/css; charset=utf-8`.
- **Delete (`ui-delete`).** Run `bash $V curl ui-delete -H 'Sec-Fetch-Site: same-origin' -d action=delete $T/edit/$UI`. The status is `303` and `location:` is `/`. Run `bash $V curl ui-edit-gone $T/edit/$UI`. The status is `404`.
- **Proof.** The list transcript after each mutation is the second view. For a change to stored data, also run the `state-files` command from [client-api.md](./client-api.md).

## Gotchas

- This harness reads HTML with curl. It does not run `ui.js`, so the `Copy` buttons and the `data-confirm` dialogs on `Regenerate Secret` and `Delete Client` are not exercised. A change to `src/server/ui-script.js` or to layout needs a real browser against `make dev`, and this skill cannot give that proof. Say so.
- The create response is the edit page with status `200`, not a redirect. The secret is in that one response only.
- The `public` checkbox is disabled on the edit form. A public client becomes confidential only through `Regenerate Secret`.
- Text in the page is HTML-escaped. Match on the escaped form when a name holds `<`, `>` or `&`, and check attribute values for `&quot;` when a name holds a double quote.
- The list is sorted by name, and other recipes' clients appear in it. Count on your own rows, not on the total.
