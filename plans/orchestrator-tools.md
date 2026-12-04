# Orchestrator tools

The resident (`varda orchestrate`) can only use the varda broker's task and subtask tools:
`create_task`, `get_task`, `list_tasks`, `set_task_status`, `spawn_subtask`, `run_subtask`,
`await_subtask(s)`, `subtask_result`, `subtask_diff`, `integrate_subtasks`. Every recent stall
was a step only the human could do on the host:

- re-pinning a task (`.varda` is read-only in the box),
- verifying a worker's change (the resident must not build: a Linux build in the rw workspace
  corrupts the macOS `target/`),
- reading the real session log (the recap is replaced by a budget verdict at the ceiling, #662),
- telling a quiet worker from a dead one,
- pushing a branch and opening a PR (no GitHub credential in the box, by design).

## Decisions

- **GitHub and git go through gcp-broker, not a new varda feature.** gcp-broker already has
  `git_fetch/pull/push` (protected branches refused unless `--allow-push`, fast-forward only),
  `gh_pr_list/view/create/comment`, and `gh_pr_review/merge` behind its approval page, using the
  host's `gh`/git credentials. vsh starts one per session (`gcp-broker serve --git-only --repo`).
  Varda does the same for the orchestrate session.
- **One generic "session sidecar" in varda**: a host process started per session/task, with a
  free port and a random bearer token, torn down with the sandbox, reachable from the box at
  `host.microsandbox.internal:<port>` (docker: sidecar network; processcontainer: loopback). The
  credential injector (plan `credential-injector.md`, #1570) is the same shape and reuses it.
- **Everything else is a varda broker tool**, host-side, keyed on the resident's own lineage
  (a resident may only act on its own subtasks, plus the tasks it may already read).
- Stays human: rebuilding images, installing binaries, editing central config, approving merges
  to `main` (gcp-broker's approval page).

## Steps (one task each)

1. **Session sidecars.** Config, e.g. on the sandbox or `[orchestration]`:

   ```toml
   [[sandboxes.orchestrate.sidecars]]
   name = "git"
   command = ["gcp-broker", "serve", "--git-only", "--repo", "{mother_project}", "--port", "{port}"]
   token_env = "GCP_BROKER_BEARER_TOKEN"   # how the sidecar receives the bearer token
   mcp = true                               # register as an MCP server for the agent
   ```

   Varda allocates the port and token, starts the process before the sandbox, waits for the
   port, passes `<NAME>_URL`/`<NAME>_TOKEN` (or an MCP entry) into the box, kills it at session
   end, logs to `operations/runs/<session>.<name>.log`. Central config only (an untrusted
   `.varda` must not add host processes). Host-side tests with a dummy sidecar.
2. **Resident GitHub access.** Wire gcp-broker as the orchestrate sidecar; check `--git-only`
   exposes the `gh_pr_*` tools (if not, a gcp-broker flag); `.varda/WORKFLOW.md`: the resident
   pushes worker branches and opens PRs instead of handing that to the human. Missing in
   gcp-broker: `gh_run_view` (CI logs of a PR's failed check), filed there.
3. **`update_task`.** Broker tool: assignee, sandbox, bounds, and an appended body addendum, on a
   task in the resident's lineage or project. Written through to the repo definition and the
   operations copy (shares #1576's write-through). Agent must be headless-capable.
4. **`verify_subtask(id)`.** Runs the route's `verify` command on the host in the subtask's
   checkout (bounded by a timeout), returns exit code and an output tail. Refuses when no
   `verify` is configured.
5. **`subtask_log(id, tail_lines)`.** Tail of `operations/runs/<session>.log` for a subtask in
   the lineage, secrets redacted the same way recaps are.
6. **`subtask_status` with liveness + `cancel_subtask(id)`.** Box state from the sandbox
   primitive (`msb ls` is the truth, not `task inspect`), pid alive, seconds since last output;
   cancel tears down the box and marks the task failed with a reason.
7. **`request_user(question)`.** Sets the task `needs_user`, sends a notification
   (`notify.rs`), and returns when the human answers (`varda task resume`) or a timeout passes.
   Reuse task 1592's host delivery backend in `src/notify.rs` for the
   notification record, desktop alert, and configured command. The broker
   supplies the question and session context directly to the host.

## Verify

Per task: unit tests on the host, `cargo check --all-targets`, `cargo test --bins`. End to end
once 1–2 land: an orchestrate session spawns a worker, verifies on the host, pushes its branch
and opens a PR without the human touching git.
