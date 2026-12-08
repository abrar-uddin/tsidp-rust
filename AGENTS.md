# Instructions for agents

These rules apply to each person and each AI agent that changes this repository.

## Language

Write all documents and all agent output in ASD-STE100 Simplified Technical English. This includes README files, files in `docs/`, the changelog, commit messages, pull request text, review comments and chat replies.

- Use short sentences. A procedure sentence has a maximum of 20 words. A description sentence has a maximum of 25 words.
- Give one instruction in each sentence. Use the imperative: "Run the test."
- Use the active voice. Use the simple present, simple past or simple future tense.
- Use one word for one meaning. Use the same term for the same thing each time.
- Do not use the "-ing" form of a verb as a noun or in a progressive tense. Technical names such as "signing key" are permitted.
- Do not omit articles ("the", "a") or the word "that".
- Do not use idioms, slang or figures of speech.
- Keep technical names as they are: commands, flags, file names, protocol terms and product names.
- Put a condition before the instruction: "If the check fails, read the trace."

## Tools run in Docker

Do not install Rust, Java, Helm or other tools on the host. Docker is the only host tool. Each command below starts a container.

| Task | Command |
| --- | --- |
| Build | `./scripts/dev.sh cargo build` |
| Test | `./scripts/dev.sh cargo test` |
| Lint | `make clippy` |
| Format | `make fmt` |
| Comment check | `./scripts/dev.sh python3 scripts/comments.py check` |
| Model checks (TLA+) | `bash formal/check.sh all` |
| Dependency audit | `make deny` |
| Container image | `make docker-image` |
| Run the server for a manual check | `.claude/skills/verify-tsidp/verify.sh up` |

- `scripts/dev.sh` uses the image `rust:1-bookworm` and the volumes `tsidp-rust-cargo-registry` and `tsidp-rust-target`.
- `formal/check.sh` uses the image `eclipse-temurin:21-jre` and the volume `tsidp-rust-tla`. It downloads TLC 1.7.4 and checks its SHA-256 hash.
- On Windows, run the commands in Git Bash. PowerShell users can use `scripts/dev.ps1`.
- Run only one test suite at a time. Parallel suites use the same build volume.

## No code comments

Code comments are not permitted. This follows the tinygrad standard: the code must be clear without them.

- The rule applies to `.rs`, `.js`, `.css`, `.sh`, `.py` and `.ps1` files in `src/`, `tests/` and `scripts/`, and to `formal/check.sh`.
- Doc comments (`///`, `//!`) are comments. Put command-line help in clap `help` attributes.
- If code is not clear, change the names or the structure. If a reason is necessary, put it in the commit message or in `docs/design.md`.
- `scripts/comments.py check` fails when it finds a comment. `scripts/comments.py strip` removes them. CI runs the check.
- Exceptions: the shebang line, comments in TLA+ specifications (they connect each action to its code), and comments in configuration files (YAML, TOML, Dockerfile, Makefile).

## Formal models

The directory `formal/` contains TLA+ models of the shared state of the server.

| Model | Subject |
| --- | --- |
| `TokenFamily` | Refresh token rotation, replay detection, revocation |
| `AuthCode` | Authorization codes, code replay, client delete, secret rotation |
| `ClientStore` | Client registry writes and the persisted copy |
| `KeyInit` | Creation of the signing key when two processes start |
| `ServeLink` | The tailscaled link, readiness and the serve configuration |

- `formal/checks.txt` lists each run and the expected result. A `Mutant` configuration removes one check from the model and must fail.
- If you change code that a model describes, change the model in the same commit. Then run `bash formal/check.sh all`.
- If you add a check to the code, add a mutant configuration that proves that the model needs the check.
- Do not make a rule weaker to get a pass. Report the trace.

## Before a commit

1. Run `./scripts/dev.sh cargo test`.
2. Run `make clippy` and `make fmt`.
3. Run `./scripts/dev.sh python3 scripts/comments.py check`.
4. Run `bash formal/check.sh all`.
5. If the change affects an HTTP endpoint, use the `verify-tsidp` skill to test the server.
6. If the change affects behaviour, update `README.md`, `docs/` and `CHANGELOG.md`.
