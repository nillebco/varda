Credential injector 1/5: trusted secret configuration and host resolution

Proposed branch `feat/credential-injector-secrets` → `main`. The branch also carries the planning commits.

## Problem

The credential injector needs a host-only catalog of stored and minted secrets with explicit task selection. Review found that an empty selection exposed the whole catalog, repo-selected sandboxes could bring in sandbox-specific secrets and fnox scope, and resolver commands could hang. Reusing a task could also rewrite definition comments and formatting.

## Change

- Add trusted central, agent, and sandbox secret configuration with exact hosts, optional path prefixes, header and injection mode. Repo policy can narrow the effective catalog. Sandbox-specific secrets and fnox scope require a trusted route, central default, or operator pin.
- Accept `secrets:` frontmatter and repeatable `--secret` flags. An absent or empty selection grants zero secrets. Validate selection at creation, reuse, and launch. Reuse preserves the surrounding definition text for regular block and flow YAML lists and fails safely on unsupported forms such as aliased lists.
- Resolve through scoped fnox or a trusted host command with a 30-second deadline per subprocess. Cache lazily in zeroizing memory and refresh command secrets after an optional TTL. Reject embedded CR, LF and NUL in resolved header values. Store canonical host names.
- This step supplies configuration and host resolution. Request injection is planned for subsequent steps.

## Tests

- `cargo check --all-targets` passed. Cargo ended with `Finished dev profile [unoptimized + debuginfo] target(s) in 1.65s`. The resolver is awaiting its production caller and generates dead-code warnings.
- `cargo test --bins secrets` reported `30 passed; 0 failed`.
- `cargo test --bins config` reported `176 passed; 0 failed` with `VARDA_HOME` set to a temporary directory.
- `cargo test --bins task` reported `137 passed; 2 failed`. Both failures raised `Operation not permitted` when binding local TCP or Unix sockets. Rerunning with those two socket tests filtered out reported `137 passed; 0 failed`.
- Independent agent cross-review completed. Run the full suite on the host.
