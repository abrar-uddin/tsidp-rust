# tsidp verification map

This directory is the maintained source for verifying the user-facing behaviour of tsidp. Read this index before driving the server, then use the matching feature file as the recipe.

## Baseline preconditions

- Start the instance with `bash $V up` and require `bash $V doctor` to end in `doctor: OK`.
- The instance starts with no clients. Each recipe creates the clients it needs.
- Every recipe starts with `V=.claude/skills/verify-tsidp/verify.sh`, `export RUN_ID=<run>`, `E=.verify/$RUN_ID`, `T=127.0.0.1:8443` (tailnet listener), `C=127.0.0.1:8080` (cluster listener) and `A=127.0.0.1:9464` (admin listener).
- The caller is always `alice@example.com` with the admin and DCR grants. A recipe that needs a caller without a grant cannot run here.
- Never drive an instance that this run did not start.

## Driving conventions

- Send every request with `bash $V curl <label> ...`. Treat the commands as literal and keep the quoting.
- Take ids, secrets, codes and tokens from the saved transcript in `$E`, not from memory.
- Requests that a browser would send carry `-H 'Sec-Fetch-Site: same-origin'`. Plain curl without that header is accepted too.
- Use `https://` redirect URIs. Plain `http://` is accepted only for loopback hosts.
- Delete the clients a recipe created when another recipe will run on the same instance. `bash $V down` discards all state.

## Proof and skip reporting

- A proof is the transcript of the action and a transcript of a second, read-only view of the result.
- Record the feature file and the sub-feature ID with every result you report.
- Report a path you could not reach with the command you tried and the precondition that was missing.
- Do not report a path that needs a real tailnet as verified. Name it as not covered.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behaviour. It then uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line for each behaviour.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify.sh` starts with `Preconditions:` and uses labelled bullets that pair each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

Keep implementation details out of the map. Name only user paths, stable handles, required state, commands and observable proof.

## Features

- [OIDC login](./login.md) covers the authorization code flow for confidential and public clients, refresh, userinfo and introspection.
- [Client admin API](./client-api.md) covers creating, listing, reading, rotating and deleting clients as JSON.
- [Admin UI](./admin-ui.md) covers the server-rendered client list and the create, edit, regenerate and delete forms.
- [Listener split](./listeners.md) covers what the tailnet and cluster listeners serve and what discovery advertises on each.
- [Health and metrics](./health-metrics.md) covers the probes, the version endpoint and the Prometheus counters.
