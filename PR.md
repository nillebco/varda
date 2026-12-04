Preserve task routing pins and edit the live task brief

## Problem

Routing updates could overwrite newer runtime state or reserialize a repo-only
definition with runtime fields. Some valid YAML definitions could fail a pin
update, and a state write error could hide that the new pin was already active
in the definition. The editor could save a brief in the operations copy that
dispatch would replace with the repo brief. Agent validation also rejected
stdin-driven ACP subprocesses that take zero arguments.

## Change

- Read and update routing under the task lock used by runner checkpoints and
  tracker refreshes. Resolve repo-only tasks to operations state, matching a
  renamed definition by task ID.
- Stage both files before publishing the definition first. Report the saved
  definition if the final operations rename fails so the command can be retried.
- Validate the YAML rewrite against the original mapping and preserve the
  brief, unrelated keys, and line endings. Cover duplicate keys, aliases,
  quoted keys, block scalars, and YAML-special routing names.
- Open the authoritative brief in the task editor and use verified include
  metadata to validate agent pins. Accept zero-argument ACP commands that
  consume stdin and reject bare shells and supported interactive CLIs.

## Verification

- `cargo check --all-targets` passed.
- All 139 focused task, routing, runner, and tracker-sync tests passed.
- `cargo test --bins` reported 742 passed, 72 failed, and 21 ignored. The same
  72 tests failed on the original checkout under the same sandbox. The failures
  involved local socket access or writes to the default Varda home.
- CLI smoke testing passed for repo-only routing updates, CRLF preservation,
  interactive-only agent rejection, the interactive add bypass, editing the
  live brief, and dispatching to a zero-argument ACP subprocess.
- `git diff --check` passed.
