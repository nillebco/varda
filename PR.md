Credential injector 1/5: trusted secret configuration and host resolution

Proposed branch: `feat/credential-injector-secrets` → `main`. The branch also carries the planning commits.

## Problem

The first iteration added a secret catalog but left the binary and test fixtures uncompilable. An included sandbox could supply the fnox scope for a centrally configured secret, and `task add --reuse --secret` could persist an invalid name. Some credentials also need to be minted on demand by a trusted host command.

## Change

- Restore compilation and classify central-only secret fields in the fragment approval coverage test.
- Merge trusted catalogs before applying repo host and path restrictions. Reject resolver or scope changes from repo policy or included fragments.
- Validate `--secret` against the effective sandbox and routed agent before writing. Persist valid reuse selections in both task state and the repo definition when present.
- Resolve through scoped fnox or a trusted host command on first use. Cache per task, refresh command results after an optional TTL, and zeroize resolver-owned values and output buffers. Resolver errors omit child output.
- Add validated path prefixes for the proxy steps to enforce.

## Tests

- `cargo check --all-targets` passed. Cargo ended with `Finished dev profile [unoptimized + debuginfo] target(s) in 2.40s`.
- All 24 focused tests passed, including fake fnox, scoped bindings, command refresh, config narrowing and reused tasks.
- A CLI smoke test selected an agent secret through a role, rejected a secret excluded by repo policy, and rejected a reuse typo without changing the saved task.
- `cargo test` and `cargo test --bins` each reported 758 passed, 59 failed and 21 ignored. All 59 failures reported `Operation not permitted` when binding local TCP or Unix sockets. Run the full suites in a host environment that permits those test listeners.
