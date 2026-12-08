---
name: formal-verify-tsidp
description: Run the TLA+ models of tsidp-server with TLC in Docker and compare each run with its expected result. Use after a change to the token store, the authorization code path, the client registry, the signing key start-up or the tailscaled link, and when a concurrency fault is suspected.
---

# Formal verification of tsidp

The models are in `formal/`. TLC runs in Docker. No host tool other than Docker is necessary.

## Run

```
bash formal/check.sh all
bash formal/check.sh <Spec> <Config>
```

- `all` runs each line of `formal/checks.txt` and compares the result with the expected result. Exit code 0 means that each run agrees.
- The second form prints the full TLC output, with the trace when a rule fails.

## Coverage

Last sync with the code: commit `d9ef5fd`.

| Model | Code | Rules |
| --- | --- | --- |
| `TokenFamily` | `src/tokens.rs`, `src/server/token.rs` | Rotation, replay detection, revocation is final |
| `AuthCode` | `src/tokens.rs`, `src/server/authorize.rs`, `src/server/token.rs` | Single use, proof before tokens, delete and rotation are final, replay revokes |
| `ClientStore` | `src/clients.rs` | No lost update, memory equals the store, deleted clients do not return |
| `KeyInit` | `src/server/mod.rs`, `src/store/` | One key for all processes, no partial key, a bad key is not replaced |
| `ServeLink` | `src/server/mod.rs`, `src/tailscale/localapi.rs` | Readiness, no overwrite of a changed serve configuration, restore of the handler |

Not covered: the HTTP parsers, JWT signing, capability rule matching, the admin UI, expiry by clock time.

Known open fault that a run records: `ClientStoreLostReplyNoRead` fails. The store accepts a write, the reply is lost, and the read after the failure also fails. Memory is then behind the store until the next write or restart.

## Procedure for a code change

1. Read the model that describes the code. Each action has a comment that names its function.
2. Change the model to agree with the new code. One lock scope is one step. Each `.await` between lock scopes lets other requests run.
3. For a new check in the code, add a boolean constant that removes it, and add a configuration where it is `TRUE`. That run must fail.
4. Add each new configuration to `formal/checks.txt` with `pass` or `fail`.
5. Run `bash formal/check.sh all`.
6. If a rule fails for the real code, do not change the rule. Read the trace, write a test that shows the fault, and correct the code.
7. Update the sync commit in this file.

Use the `/statechart` skill if a diagram of a model is necessary.
