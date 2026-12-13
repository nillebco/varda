# Sandboxing

Sandbox providers, credentials, per-folder overrides, and the isolation invariants.

What each primitive actually blocks (files, egress, env, desktop, resources), with what is
verified and what is not: [isolation.md](./isolation.md).

## Sandbox providers

Varda can run an agent inside an isolated sandbox instead of directly on your machine:

```toml
[defaults]
sandbox = "local"          # default provider for routes that don't override it

[[routes]]
glob = "/work/project/**"
agents = ["codex"]
sandbox = "docker"         # per-route override
env = { GCLOUD_PROJECT = "healthy-silo-31898" }  # per-project static, non-secret env

[sandboxes.docker]
image = "varda:latest"        # image/rootfs, or use `build` below instead
primitive = "docker"          # isolation kind; defaults to "docker" when omitted
# engine = "podman"           # docker primitive: "docker" (default) or "podman" CLI
egress = ["api.example.com"]  # optional egress allow-list (default-deny)
# egress_mode = "strict"      # docker: strict/proxy = forward-proxy sidecar; "dns-pin" = legacy
# egress_proxy_image = "varda-egress-proxy:latest"  # override the forward-proxy image (proxy mode)
mounts = ["/opt/cache"]       # optional extra read-only host mounts
# task_mounts = ["/opt/toolstore"]  # roots `task add --mount DIR:ro` may pick from (empty = refused)
env = { TOOLCHAIN_HOME = "/opt/toolchain" }  # image-intrinsic static env
# memory = "4g"                # optional memory ceiling, docker `--memory` grammar
# cpus = "2"                   # optional CPU ceiling, docker `--cpus` grammar

[sandboxes.rustvm]
build = "./testdata/Dockerfile.rust"  # build the image from a Dockerfile at prepare()

[sandboxes.devc]
image_from = "devcontainer"   # take the image from the project's .devcontainer/
```

The effective provider for a route resolves as `route.sandbox` → `defaults.sandbox` → `"local"`. All keys are optional, so existing `config.toml` files parse and re-serialize unchanged. These keys are orthogonal to Codex's own `--sandbox workspace-write` CLI flag in the agent `args`.

Two knobs are deliberately separate. **`image`/`build`** decides *what tools are installed* (the OCI image or rootfs); **`primitive`** decides *what kind of boundary* runs it. The same image can run under `docker` (shared kernel) or an own-kernel microVM, so nested projects can pick both independently.

- **`image`** names a pre-existing image tag/reference.
- **`build`** points at a Dockerfile; the docker provider builds it at run time and uses the resulting content-addressed tag (an unchanged Dockerfile reuses the cached image). When both are set, `build` wins.
- **`image_from = "devcontainer"`** sources the image from the project's own [`.devcontainer/devcontainer.json`](https://containers.dev/) (falling back to a top-level `.devcontainer.json`) so Varda doesn't duplicate the environment definition. At `prepare()` it reads the devcontainer's `image` (used verbatim) or its `build.dockerfile` + `build.context` (built via docker, content-addressed like `build`), resolved relative to the `.devcontainer/` dir. The JSONC form (comments, trailing commas) is tolerated. `image_from` takes precedence over `image`/`build` when several are set.
  - **Isolation invariant (image source only).** A `devcontainer.json` may declare host `mounts` (`~/.aws`/SSH), docker-socket forwarding, access-widening `runArgs`, or lifecycle hooks (`postCreateCommand`, …). Varda takes **only the image/build** and **nothing else** — those fields are not even deserialized, so they can never leak into the run. Varda keeps sole control of mounts, egress, and credentials (the same project-only-mount, default-deny-egress, no-`$HOME` hardening as any other docker sandbox). A devcontainer that tries to bind-mount host `$HOME` does **not** make the host `$HOME`/`~/.aws` visible in the container.
- **`primitive`** is one of `"docker"` (default), `"local"`, `"microsandbox"`, or `"processcontainer"`. `microsandbox` is an own-kernel microVM runtime backed by the `msb` CLI (see below); `processcontainer` is a Windows MXC BaseContainer that needs no admin rights.
- **`engine`** picks the CLI the `docker` primitive drives: `"docker"` (default) or `"podman"`. Podman's CLI is docker-compatible for everything varda runs (`create`/`cp`/`start`, internal networks, named volumes). Rootless podman maps the project mount through a user namespace, so check file ownership after a first run.

Run **`varda doctor`** to see which backends work on this host (docker and podman daemons, `msb`, the MXC probe) and whether every configured `[sandboxes.*]` entry can launch here; it exits non-zero when one cannot.
- **`memory`/`cpus`** are opt-in resource ceilings, absent by default (⇒ unbounded, exactly today's behavior — no surprise ceiling breaks a build or a large diff that works today). Both use **docker's own grammar**: `memory` is a size string (`"4g"`, `"512m"`); `cpus` is a decimal core count (`"2"`, `"1.5"`). Under `docker` they are emitted verbatim as `--memory`/`--cpus`, plus a `--memory-swap` equal to `--memory` (without it docker grants swap equal to the limit again, silently doubling the effective footprint) — so an oversized box is OOMKilled **alone**, as a cgroup kill docker reports on that one container, rather than the host kernel picking an unrelated victim by score. Under `microsandbox` the same two keys are translated onto `msb run`'s own `--memory` (MB integer) / `--cpus` (integer core count) flags rather than forking the config surface; a value that fails to parse against docker's grammar is dropped with a warning instead of failing the run. `local` does not support ceilings today; setting `memory`/`cpus` there has no effect.

**`local`** (the default provider name) runs the agent exactly as before — no isolation. Setting `primitive = "local"` on a named sandbox does the same, even if an `image` is present.

**`docker`** wraps the agent invocation in `docker run --rm --init -i` and executes it inside the resolved `image` (or the image built from `build`). The container's environment is built solely from the agent's configured `env` (passed as `-e K=V`); the host environment is not inherited.

- **Project-only mounts, plus opt-in context mounts.** Only the task's **project directory** is bind-mounted by default, at the same absolute path, so host secrets outside the project (e.g. `~/.aws`) are not reachable. Extra mounts may be declared at two trusted origins that **merge** (union, de-duplicated by target): `[sandboxes.X].mounts` (image-intrinsic, same for every project using that image) and `Route.mounts` (project context, e.g. a route for `**/dev/AsianDevBank/**` also mounting `~/dev/brain/AsianDevBank:ro`). Extra mounts are **read-only by default**.
- **Project-local Varda rules.** For every non-`local` sandbox, Varda automatically mounts the current task's policy project's `.varda/` directory read-only at `/opt/varda-rules` when that directory exists. This exposes that project's `WORKFLOW.md` and task definitions without manual sandbox configuration; projects without `.varda/` are unchanged. When the policy project is also the read-write project mount, Varda additionally masks its original `.varda/` path with a nested read-only bind so the same files cannot be edited through that alias. Microsandbox cannot bind one source twice; in that same-project case it keeps the security mask at `<project>/.varda` and omits `/opt/varda-rules`. The source is selected from the task's stable `policy_project`, never another project and never the shared `$HOME/.varda` control plane. The latter remains forbidden by the control-plane denylist.
- **Static env maps.** Non-secret static values may be declared at `[agents.X].env`, `[sandboxes.X].env`, `[[routes]].env`, and inline `.varda` `[sandbox].env`. They merge as `agent.env` → `sandbox.env` → `route.env` → `.varda` env, so the more-specific origin wins. Values support the same `{project}` and `~` expansion as agent env and mount paths. Use this for project constants such as `GCLOUD_PROJECT`; secrets and tokens belong in `auth_token_env`/credential injection, not static env.
- **Mount grammar (`source:target:mode`, docker-style).** `SOURCE` (target = same absolute path, `:ro`) · `SOURCE:ro|:w` · `SOURCE:TARGET` (absolute TARGET, `:ro`) · `SOURCE:TARGET:ro|:w`; a TOML table form `{ source, target, mode }` is also accepted. `~` and `{project}` expand; relative sources resolve against the project root.
- **Host mount visibility (VM-backed docker).** With a VM-backed daemon (Colima/Lima/Docker Desktop) only paths the VM actually shares are visible; a bind-mount whose **source is outside the VM's shared tree binds as an empty stub** (docker creates the mount point inside the VM). Keep mount sources — including the project and any context dirs — under a VM-mounted root (e.g. Colima's configured mount). See "Resume-capture" for how this affects the session store.
- **Egress modes are explicit.** With no `egress` hosts the sandbox gets `--network none` and is fully offline; this is strict/offline for every provider. For a non-empty Docker allow-list, `egress_mode` picks the enforcement:
  - **`strict` (default) / `proxy` — allow-listing forward-proxy sidecar.** Varda stands up a per-session **internal** docker network (no route to the internet) plus a small forward-proxy container that is dual-homed onto that internal network *and* the bridge. The sandbox joins only the internal network and receives `HTTP_PROXY`/`HTTPS_PROXY` pointing at the proxy (`http://egress-proxy:8888`); the proxy default-denies and forwards HTTP(S) CONNECT to the allow-listed hosts **only**. This is **real enforcement** — a denied host is genuinely unroutable, not just DNS-broken — and it works with apps that do their own DNS resolution (claude-code, codex), which the DNS-pin mode breaks. It needs no `NET_ADMIN`. Trade-off: it covers **proxy-aware HTTP(S)** traffic (the agent + git-over-https + npm/pip/cargo registries); raw non-proxy TCP is not forwarded. The proxy image is `varda-egress-proxy:latest` by default — Alpine's tinyproxy, built locally from `Dockerfile.egress-proxy` with `make egress-proxy-image` into every docker context that runs sandboxes — and is overridable per sandbox via `egress_proxy_image` (any image running a tinyproxy-compatible proxy that reads `/etc/varda-proxy/tinyproxy.conf`).
    Egress entries here are exact hosts, `*.domain` (exactly one extra label), or a glob inside the **first label** such as `*vsblobprodsea*.blob.core.windows.net` (`*` = any run of `[a-z0-9-]`, at least 4 literal characters). The glob is for services that hand out random host names inside a shared domain, where `*.domain` would admit every tenant: Azure Artifacts redirects downloads to `<random>vsblobprodsea<N>.blob.core.windows.net`, while `*.blob.core.windows.net` would reach any storage account. It needs this proxy: on `microsandbox`, `processcontainer` and `dns-pin` the config is refused.
  - **`dns-pin` — legacy name-pin (compat).** Varda attaches the container to the bridge network, disables ambient DNS (`--dns 0.0.0.0`), and pins only the allow-listed hostnames via `--add-host`. It blocks non-allow-listed **hostnames**, but an agent that already knows an IP can still make direct-IP connections, and apps doing their own DNS (bypassing `/etc/hosts`) break. Opt into it explicitly only for the legacy worker behavior; it is **not** microsandbox-equivalent firewalling.
- **Resident egress is stricter than worker egress.** `varda orchestrate` validates the long-lived resident against an agent-specific exact host inventory and a strict egress provider: Claude may use `api.anthropic.com` and `platform.claude.com` (the latter is a hard startup-connectivity requirement from Claude Code v2.x on); Codex/OpenAI may use `api.openai.com`, `chatgpt.com`, and `auth.openai.com`; Copilot resident mode currently fails closed until exact non-push Copilot auth/API endpoints are known. Do not add blanket `github.com` to resident egress. Ordinary worker sandboxes may still opt into broader route/user-approved egress where the workflow explicitly permits it.
- **Resume-capture without exposing `$HOME` (per-session volume + `docker cp`), keyed on TASK identity for `--reuse`.** The container's `HOME` is a dedicated **per-run docker named volume** (not a host bind mount) — the host's real `$HOME` is never mounted, so credentials stay out. The agent writes its session store (claude/copilot/codex) under that HOME; after the run Varda `docker cp`s the store out of the container to a host directory under `~/.varda/sessions/{store_key}` and reads it back to produce a working `resume_command`. `{store_key}` is a SHA-256 of the task's `(policy_project, task id or path)` — **not** the per-run session id — so a `--reuse` rerun of the SAME task resolves to the SAME store directory its predecessor populated, and before the agent starts Varda `docker cp`s that prior store back INTO the fresh container's HOME (skipped when the store is empty, e.g. a genuinely first-ever run). Because the volume lives in daemon storage and `docker cp` streams through the daemon to the host, this works on **any** backend — including a VM-backed daemon whose share excludes `~/.varda` (e.g. a Colima profile mounting only `~/dev`), where a host bind of the session dir would silently bind an empty in-VM stub. The container drops `--rm` so it outlives its process long enough for the copy, then teardown removes both container and volume (the host-side, task-keyed store itself is never deleted, by design — it must survive to seed the next `--reuse` rerun). A file or credential Varda itself staged into the guest THIS run (the prompt, a `file`-target credential) is scrubbed back out of the freshly extracted store — best-effort per entry; a removal that fails (permissions, a busy file) is logged rather than silently ignored, so a scrub failure is visible in the session log instead of leaving a credential to linger unnoticed. The egress-proxy sidecar's own scratch config lives in a separate, per-run scratch directory outside this store, so it never pollutes the "does this task already have a stored session?" check.
- **Fail-loud mounts.** A declared bind-mount whose host source does not exist is rejected with a clear error rather than silently mounting an empty stub (on a VM-backed daemon docker would otherwise create an empty in-VM mount point that *looks* successful).

**`microsandbox`** shells to the `msb` CLI (install with the microsandbox project; expects `msb` on `PATH`) and runs the agent inside an **own-kernel microVM** — a stronger inward boundary than docker's shared kernel, plus Windows coverage. It mirrors the docker provider: the same `image`/`build` inputs (a `build` Dockerfile is built via docker into a tag `msb` runs), the same project-only + opt-in merged mounts (`msb --mount HOST:GUEST`, read-only by default), the same resume-capture model (the guest `HOME` lives in VM storage and is `msb cp`-ed out to the same task-keyed `~/.varda/sessions/{store_key}` after the run, so the host `$HOME`/credentials are never exposed) — **with one gap**: unlike docker, `msb run` boots straight from a single command with no create-then-boot window to seed a prior store back into the guest before the agent starts, so a `--reuse` rerun under `microsandbox` still extracts its store correctly but always starts from a **fresh** guest HOME rather than picking up a predecessor's conversation state (docker-only for now), and default-deny egress (fully offline with no `egress`; `egress` hosts become per-host `msb` net allow-rules — enforced in-guest, so hostnames/CIDRs are passed directly rather than pre-resolved to IPs as docker requires). Because msb 0.6.x has no env-file option, Varda stages `env`-target credential values in a private read-only file with `--copy-file` and imports them inside the guest; secret values never appear in the ps-visible `msb run` argv. Ordinary non-secret environment settings continue to use `--env`. The keys never enter the VM, and an OCI image can bake in the agent CLI (e.g. the copilot CLI for the Windows path). *The `msb` argv spellings are centralized in `MicrosandboxSession::wrap`/`extract_session_store`; confirm them against your installed `msb --help` — see the M4 task notes on live verification.*

**`processcontainer`** (Windows only) spawns the agent through `mxc-sdk` 1.0.1 in an MXC BaseContainer with no admin rights. The container reaches the network only through one loopback endpoint, which is served by the allow-listing proxy in the `varda sandbox-exec` relay on the host. Hostnames follow the docker rules, and a host port must be named explicitly (`"127.0.0.1:8765"`). Paths are not remapped: the project and declared mounts appear at their host paths, with read-only mounts enforced by the container's ACLs. Only env-target credentials are supported. **OS requirement:** Windows 11 24H2/25H2 build 26100.9711 / 26200.9711 or later. On earlier builds `GetFinalPathNameByHandleW(VOLUME_NAME_DOS)` is denied inside the container ([microsoft/mxc#1464](https://github.com/microsoft/mxc/issues/1464)), which breaks git's working-directory lookup, Node's `fs.realpathSync.native` and Rust's `std::fs::canonicalize`, and with them most agent CLIs. The MSYS runtime (Git Bash, `sh.exe`-based git hooks) still cannot start in the container ([microsoft/mxc#1061](https://github.com/microsoft/mxc/issues/1061)).

### Offline `cargo` builds in the worker sandbox (crates.io off the egress allowlist)

A worker sandbox (`[sandboxes.worker]`, image `varda-agents:latest`, see `Dockerfile.agents`)
builds and tests varda itself as part of ordinary task work. That build must not need
`crates.io` / `static.crates.io` / `index.crates.io` on the egress allowlist — removing them is
a net reduction in the box's network surface and makes the build reproducible for a given
lockfile regardless of registry flakiness.

**A read-only bind mount of the host's `~/.cargo/registry` does not work** and must not be
re-proposed: cargo takes an in-directory `.package-cache` lock during resolution (fails
immediately on a `ro` mount, before any build starts) and extracts crate sources into
`registry/src/` (also a write). Both are writes cargo performs *into* the registry directory
itself, so a read-only mount of that directory breaks before compilation even begins.

**Mechanism: per-lockfile vendored crates, prepared on the host (`cargo_vendor = true`, #1587).**
Opt in per sandbox in the central config:

```toml
[sandboxes.worker]
primitive = "microsandbox"   # or "docker"
cargo_vendor = true
```

Before such a sandbox launches for a project with a `Cargo.lock`, Varda runs on the **host**
(which has network) `cargo vendor --locked --versioned-dirs` into
`<varda_home>/cache/cargo-vendor/<key>/`, where `<key>` is a sha256 over the `Cargo.lock` and the
root `Cargo.toml`, unless that entry already exists — so the first launch after a lockfile change
pays for the download and every later launch on the same lockfile and manifest (any clone of the
repo) reuses it. The step is bounded (10 minutes, lock wait included), vendors into a staging
dir that is atomically renamed into place (a failed or interrupted run publishes nothing), runs
`cargo` from inside the cache dir so the project's own `.cargo/config.toml`/`rust-toolchain.toml`
cannot choose what executes on the host, and keeps the 8 most recently used entries (an entry a
running box still uses is never pruned). Each entry holds two read-only bind mounts:

- `crates/` → `/opt/cargo-vendor` — the fully extracted vendor tree. Unlike a read-only
  `~/.cargo/registry`, nothing is extracted or locked inside it, so read-only works;
- `cargo-config/` → `/.cargo` — a `config.toml` with the source replacement
  (`[source.crates-io] replace-with = "vendored-sources"`,
  `[source.vendored-sources] directory = "/opt/cargo-vendor"`) and `[net] offline = true`.
  `/.cargo/config.toml` is an ancestor of every guest cwd, so every `cargo` invocation picks it up
  without rewriting the agent command or touching the image's `$CARGO_HOME`; a project's own
  `.cargo/config.toml` still merges on top.

The box also gets `CARGO_NET_OFFLINE=true` and `VARDA_CARGO_VENDOR=<key>`.
`cargo_vendor` is central-config only: it is refused for `local`, for sandboxes declared by a
less-trusted include fragment, and for a repo-committed inline `.varda` `[sandbox]` (it runs
`cargo` on the host, so a repo must not be able to opt into it).

**Trust boundary.** Enabling `cargo_vendor` is an operator decision to run `cargo vendor` on the
host against the manifests of every project routed to that sandbox. `cargo vendor` never runs
build scripts or proc macros, and it is invoked from inside the host-owned cache dir so a
project's `.cargo/config.toml`/`rust-toolchain.toml` cannot choose what executes on the host. It
does, however, resolve the project's manifests on the host, so Varda refuses (#1600):

- a symlinked `Cargo.lock` or `Cargo.toml` (checked with `symlink_metadata` and opened with
  `O_NOFOLLOW`), so a lockfile cannot point at a host file;
- git dependencies, unless the sandbox also sets `cargo_vendor_git = true` (central config only):
  `cargo vendor` fetches them with the host user's git credentials;
- a path dependency whose manifest resolves (symlinks followed) outside the project root, checked
  on every launch — cache hit or not — with an offline `cargo metadata` against the vendor tree.

Only enable it for sandboxes whose projects you trust to that degree: cargo still reads the
project's other manifests on the host.

**A failed vendor step is loud, never silent.** If `cargo vendor` fails (no network, a bad
lockfile, `cargo` not on varda's `PATH`, timeout), Varda prints an `ERROR:` line and appends it
to the run's session log; the box gets only a fixed notice in `VARDA_CARGO_VENDOR_ERROR` (never the
raw error, which can quote host files), and the launch proceeds without the vendor mounts — offline builds then see only whatever crate cache the image carries, and fail
with cargo's offline-resolution error if it is stale.

**Docker on a VM-backed daemon:** the vendor entry is a host bind mount, so the daemon must share
`<varda_home>/cache/cargo-vendor` (Docker Desktop shares `/Users` by default; a Colima profile
mounting only `~/dev` would bind an empty stub and cargo would fall back to the image cache).
`microsandbox` binds host paths directly.

**Why the image-baked cache was replaced.** Previously `Dockerfile.agents` ran `cargo fetch
--locked` at image build into an agent-owned `$CARGO_HOME`, with `CARGO_NET_OFFLINE=true` baked in.
That cache only matched the `Cargo.lock` of the day the image was built: every dependency change
(e.g. `zeroize`) made workers unable to `cargo check`/`cargo test` until someone remembered to run
`make agents-image`, and nothing flagged the staleness — on 2026-12-04 a two-month-old image held
106 of 205 locked packages, and workers had been shipping unverified code for weeks. Keying the
crates on the lockfile hash and preparing them per launch on the host removes the manual step.
The `cargo fetch` layer stays in `Dockerfile.agents` as a warm fallback for sandboxes without
`cargo_vendor` (or when the vendor step fails); with `cargo_vendor` on, the source replacement
takes precedence and the image cache is not consulted. `cargo local-registry` was not chosen: it
needs a separate tool for no gain over `cargo vendor`, which ships with cargo.

**Operator action required (outside this repo):** remove `crates.io`, `static.crates.io`, and
`index.crates.io` from `[sandboxes.worker].egress` in the central `config.toml` — that egress
list is host/operator config, not something this repo can commit on your behalf. The resident
(`[sandboxes.orchestrate]`) is unaffected either way: it still does not build (its rw
`/workspace` mount means a Linux-guest build would land in the macOS host's `target/`), so it
never needed `crates.io` egress in the first place.

### Interactive sandbox (real agents): TTY, prompt staging, injected auth, and the docker lifecycle

`--interactive` runs now put the **real coding agents** (`claude`, `codex`, `copilot`) — not just a bare shell — inside `docker` and `microsandbox`, not just `local`. Each default agent ships an `interactive_command`/`interactive_args` that launches the agent through a login shell reading the staged prompt (`sh -c '<agent> "$(cat $VARDA_PROMPT_FILE)" …'`); when the resolved sandbox is not `local`, Varda attaches **your terminal** to that agent *inside the box*. The project is mounted, but `~/.aws`/`~/.ssh`/`~/.claude`/etc. stay invisible (the same isolation as a batch run), and teardown removes the container/microVM and its volume on every exit path.

- **The agent authenticates via injected identity, not a creds-dir mount.** The interactive path reuses the same `SandboxIdentity` channels as a batch run (M11/M11-ext): a scoped, host-minted token injected as an in-box env var (or staged as a read-only `0o400` file), the read-only git identity (`GIT_AUTHOR_*`/`GIT_COMMITTER_*`), and — when `forward_ssh_agent` is set and a live `$SSH_AUTH_SOCK` exists — the host **SSH agent socket forwarded** as a bind (`… :/ssh-agent`) with the in-guest `SSH_AUTH_SOCK` pointing at it, so `git push` signs on the host and **no private key ever enters the box**. `~/.aws`/`~/.ssh` and every credential dir remain unmounted; identity injection is mode-agnostic (the batch and interactive argv carry the exact same channels).
- **A real terminal is required.** A sandboxed interactive launch needs a TTY on stdin (`docker -it` / `msb -t` fail without one). Varda checks `stdin` up front and fails clearly if you pipe input or run headless — use a batch run (no `--interactive`) or `sandbox = "local"` in that case.
- **The prompt is staged *into* the guest.** The task prompt is copied to `/home/agent/.varda-prompt.txt` inside the box and exposed as `$VARDA_PROMPT_FILE`, so the in-guest agent can read the task even though the host temp file is not visible in the guest. (Under `local`, `$VARDA_PROMPT_FILE` points at a host temp, exactly as before.)
- **Docker interactive is a different lifecycle, not just `-it`.** Because the container `HOME` is a per-session named volume and a host bind of `~/.varda` hits the VM-visibility trap, Varda cannot `docker run` an interactive session directly. Instead it:
  1. `docker create … -it …` — create the container (do **not** run it),
  2. `docker cp <host session store>/. <container>:/home/agent` — seed a prior run's store, if the task-keyed store already has one (`--reuse`),
  3. `docker cp` the staged prompt into it,
  4. `docker start -ai <container>` — attach *your* TTY,
  5. `docker cp <container>:/home/agent/. <host session store>` — extract the session store after you exit, then scrub the paths staged in step 3 back out of it,
  6. `docker rm -f` the container and `docker volume rm -f` its volume.

  `microsandbox` needs no such dance: it stages the prompt with native pre-boot copy flags and runs the VM command with a TTY. Session capture and the `resume_command` are produced after the run by copying the guest HOME back to the host.
- **Ctrl-C** under `-it` propagates to the guest process; the `SessionTeardownGuard` still fires on the way out, so no `varda-sbx-*` container or volume leaks.
- **The interpretation pass stays local.** After the interactive session ends, Varda's post-session interpretation pass only reads the host session log to produce the recap and the captured `resume_command` (no untrusted exec), so it runs **un-sandboxed** on the host. An optional `interpreter_agent` on the agent config selects which agent runs that pass; when unset it defaults to the same agent that drove the session (a real agent re-reads its own transcript; a bare `sh` shell that can't emit a Varda recap should point `interpreter_agent` at a real agent).

> Resuming an interactive session under `docker` runs the resume invocation (`sh -c "<resume_command>"`) through the same create → inject-store → cp → start lifecycle as a fresh interactive launch, so the prior run's task-keyed store is seeded into the new container's HOME before the agent starts. `microsandbox` has no create-then-boot window to seed that store pre-start, so it still refuses an interactive resume outright rather than attempt an unsupported mid-boot seed — resume under `microsandbox` remains `local`-only. Either way a resume that cannot be satisfied inside the pinned sandbox refuses; it never silently falls back to running on the host.

### Per-folder `.varda` (untrusted origin) and the hardening floor

A folder can commit its own sandbox choice in a **`.varda`** file. When resolving the sandbox for a task, Varda walks **up** from the task's project/target path to the routing root and uses the **nearest `.varda`**. Precedence:

```
task-pin (task add --sandbox)  →  nearest .varda  →  central route (glob)  →  defaults.sandbox  →  "local"
```

A task-pinned sandbox (`varda task add --sandbox <NAME>`, persisted as the
`sandbox:` task-frontmatter field) is a trusted operator origin, so it wins over
even the nearest `.varda` and is not subject to the `.varda` hardening floor.

`.varda` is TOML in one of two forms:

```toml
# Reference form — select a central [sandboxes.X]:
sandbox = "rust"
```

```toml
# Inline form — a self-contained sandbox:
[sandbox]
image = "rust:latest"
primitive = "docker"
mounts = ["ctx:/ctx"]        # relative to the .varda dir
egress = ["crates.io"]
env = { GCLOUD_PROJECT = "healthy-silo-31898" }
```

Inline `mounts` join the docker/microsandbox mount merge as a **third origin** (`MountOrigin::Varda`), unioned with the trusted `Sandbox`- and `Route`-origin mounts.

**Hardening floor (security).** Central `config.toml` (routes and `[sandboxes]`) stays **trusted**; a `.varda` is committed alongside possibly-untrusted code, so it is **clamped** — the floor applies **only** to the `.varda` origin (trust-by-origin: the same mount from a `Route` is allowed):

- **No escaping the box.** A `.varda` cannot select `primitive = "local"` unless `defaults.allow_local_varda = true` (default false).
- **In-tree, read-only mounts.** A `.varda` mount SOURCE must resolve **inside the project root** (out-of-tree / host paths are rejected), and is forced `:ro` unless `defaults.allow_varda_writable_mounts = true`.
- **Safe target.** A mount TARGET may not be `/`, a system dir (`/etc`, `/usr`, …), nor collide with / shadow the project mount.
- **Egress ceiling.** If `defaults.egress_ceiling` is set, a `.varda` may not widen egress beyond it.
- **Env key floor.** A `.varda` env map cannot set reserved process/control keys (`PATH`, `HOME`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `VARDA_*`, `SSH_AUTH_SOCK`) and cannot override trusted agent/route env or a credential injection target.
- On any violation Varda **refuses to run** with an error naming the offending `.varda` and key.

**Credential-directory denylist (ALL origins, trusted config included).** Any mount whose SOURCE resolves (symlinks followed) into a known secret/identity store is refused regardless of origin: `~/.claude`, `~/.codex`, `~/.copilot`, `~/.aws`, `~/.azure`, `~/.terraform.d`, `~/.ssh`, `~/.config/gcloud`, `~/.config/fnox`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.netrc`, `~/.git-credentials`. These carry live LLM tokens **and** cross-project history; mounting one defeats the sandbox and leaks other clients' data.

### Passing identity & auth into the box (three channels)

A sandboxed agent must be authenticated to run the LLM **and** "know who the user is" — but it must get there **without** mounting `~/.claude`/`~/.codex`/`~/.copilot`/`~/.aws`/`~/.ssh` (those carry live tokens + cross-project history; see the credential denylist above). Varda forwards identity through **three separable, opt-in channels**. Guiding principle: **share the minimum**.

**1. Auth-token injection (channel 1).** Instead of mounting a credential dir, inject a **dedicated, scoped, rotatable sandbox token** as an env var so the agent boots already signed in. The token is resolved from a **host env var / secret store at run time — never a raw secret in the repo or the task**. Prefer a purpose-provisioned token (own spend limit, lower privilege) over the user's primary credential.

```toml
[agents.claude]
# Name of a HOST env var holding the scoped sandbox token (resolved from the
# environment / a secret store like fnox — NOT a literal secret here).
auth_token_env = "CLAUDE_SANDBOX_TOKEN"
# In-box env var the agent reads its token from (defaults to auth_token_env).
auth_token_target = "ANTHROPIC_API_KEY"
```

At `prepare`, Varda reads `$CLAUDE_SANDBOX_TOKEN` on the host and re-exports its value into the box as `-e ANTHROPIC_API_KEY=…`. If the host var is unset/empty the run still boots (with a warning) — it just isn't authenticated. The stronger form — the agent never holds the key, LLM calls proxied through a broker — is the **M8 capability-broker** pattern (out of scope here).

**Multiple credentials per agent (`[[agents.X.credentials]]`).** The single `auth_token_env` pair is **one-entry sugar** over a general credential list. Each entry names exactly one **source** (where the scoped value is minted, on the host) and exactly one **target** (how it reaches the box). None of them ever mounts a credential dir — only the resolved, minimal value crosses the boundary.

| | key | meaning |
|---|---|---|
| **source** (one) | `from_env = "NAME"` | value of a HOST env var |
| | `from_secret = "name"` | a named secret from the host store (`fnox get name`) |
| | `from_fnox = "name"` | explicit alias of `from_secret` — same `fnox get name` resolution; prefer it when standardizing on fnox as the store |
| | `command = "…"` | run on the HOST at `prepare`; stdout (newline-trimmed) is the value — for host-minted, least-privilege, short-lived tokens |
| **target** (one) | `env = "IN_BOX_VAR"` | scoped `-e IN_BOX_VAR=…` (default) |
| | `file = "/guest/abs/path"` | the minimal value is staged as a **read-only** (`0o400`) file in the guest — in **both** batch and interactive runs (docker `cp` / msb `--copy-file`), and both the host temp and the guest copy are removed on teardown |

A `from_env`/`from_secret` source that is unset is skipped (the box still boots unauthenticated); a `command` that errors or prints nothing **fails the run loudly** — a broken mint must never silently degrade to an unauthenticated session. `refresh_seconds` is accepted for forward-compat but the value is currently minted **once** at `prepare` (periodic re-mint is a follow-up). Sources belong in the **trusted central `config.toml`** only; a `.varda` may reference a secret *name* (`from_secret`) but never a raw value or a `command`.

Recipes (each injects a scoped value — **no** `~/.config/gcloud`, `~/.azure`, `~/.aws`, `~/.terraform.d` mount):

```toml
# GCP deploy with a host-minted, impersonated, short-lived access token — no local Docker.
# Use with `gcloud run deploy --source` inside the box.
[[agents.claude.credentials]]
command = "gcloud auth print-access-token --impersonate-service-account=deployer@PROJECT.iam"
env = "CLOUDSDK_AUTH_ACCESS_TOKEN"
[[agents.claude.credentials]]
command = "gcloud auth print-access-token --impersonate-service-account=deployer@PROJECT.iam"
env = "GOOGLE_OAUTH_ACCESS_TOKEN"

# Terraform Cloud API token from the host secret store.
[[agents.claude.credentials]]
from_secret = "tfc-token"
env = "TF_TOKEN_app_terraform_io"

# Azure DevOps PAT from the host secret store.
[[agents.claude.credentials]]
from_secret = "azdo-pat"
env = "AZURE_DEVOPS_EXT_PAT"

# Azure CLI — service principal via env (NOT a ~/.azure mount)…
[[agents.claude.credentials]]
from_secret = "azure-client-id"
env = "AZURE_CLIENT_ID"
[[agents.claude.credentials]]
from_secret = "azure-client-secret"
env = "AZURE_CLIENT_SECRET"
[[agents.claude.credentials]]
from_secret = "azure-tenant-id"
env = "AZURE_TENANT_ID"
# …or a host-minted access token instead of the SP secret:
[[agents.claude.credentials]]
command = "az account get-access-token --query accessToken -o tsv"
env = "AZURE_TOKEN"
```

**fnox-bound static env vars.** A plain static env var — in `[agents.X].env`, `[sandboxes.X].env`, or a `[[routes]].env` — can be **bound to a fnox secret** instead of carrying a literal value, using the whole-value sentinel `"${fnox:NAME}"`. fnox lives on the **exterior**, side-by-side with Varda: at `prepare` Varda resolves the secret on the host (`fnox get NAME`) and injects **only the resolved value** into the box. The agent/sandbox never contacts fnox, never sees the sentinel, and `~/.config/fnox` is never mounted — same isolation model as credential injection, extended to the static env maps.

```toml
# The value is resolved from fnox on the host; the box sees only NPM_TOKEN=<value>.
[sandboxes.build.env]
NPM_TOKEN = "${fnox:npm-publish-token}"

[[routes]]
glob = "infra/**"
env = { HCLOUD_TOKEN = "${fnox:hcloud-token}" }
```

Only a **whole-value** `"${fnox:NAME}"` is a binding (never a substring of a larger literal), so the resolved secret is never embedded in — nor logged as part of — a bigger string. A missing/failed/empty fnox resolution **fails the run loudly** (redacted: only the key and secret *name* are surfaced, never the value). A fnox binding declared by an **untrusted origin** is **refused** — repo-committed config must not be able to bind an arbitrary host secret and exfiltrate it through the agent's env; use the trusted central `config.toml` for fnox-bound env. Untrusted origins are the per-folder `.varda` (see below) **and** any `[agents.X]`/`[sandboxes.X]`/`[[routes]]` merged in from an `include`d fragment rather than declared directly in the central config — a shared bundle is exactly as untrusted for this purpose as a repo-committed `.varda`, and the same refusal applies to that fragment's own `credentials`/`auth_token_env` (see above).

**2. Git identity via SSH-agent forwarding (channel 2).** Forward the host **SSH agent socket** so `git push` signs/authenticates on the host and **private keys never enter the box** (`ls ~/.ssh` in-guest stays empty). The read-only git identity is forwarded as `GIT_AUTHOR_*`/`GIT_COMMITTER_*` env so commits are attributed correctly without mounting `~/.gitconfig`.

```toml
[defaults]
forward_ssh_agent = true            # bind $SSH_AUTH_SOCK → /ssh-agent, set SSH_AUTH_SOCK
git_user_name  = "Ada Lovelace"
git_user_email = "ada@example.com"
```

(docker binds the socket file directly; on the own-kernel microVM the socket bind is best-effort at directory granularity.)

**3. Curated identity/context (channel 3).** `defaults.identity_context` mounts specific, **read-only FILES** so the agent learns "who the user is" without secrets:

```toml
[defaults]
identity_context = ["~/.claude/CLAUDE.md:/root/CLAUDE.md:ro", "~/profile.md:/root/profile.md:ro"]
```

Files only (never a whole dotdir, never `projects/` transcripts); the credential-**filename** denylist still applies, so a `.credentials.json` can never sneak in even when the file lives inside an otherwise-denylisted dir. All three channels are off by default — nothing is forwarded unless you opt in.

Current limitations:

- **Resume under `microsandbox` is `local`-only.** Fresh interactive sessions run under `docker`/`microsandbox` (the real `claude`/`codex`/`copilot` agents attach to your TTY inside the box — see [Interactive sandbox](#interactive-sandbox-real-agents-tty-prompt-staging-injected-auth-and-the-docker-lifecycle)). **Resuming** an interactive session under `docker` re-seeds the task-keyed session store into a fresh container before the agent starts, same as a fresh `docker` interactive launch; resuming under any other non-`local` sandbox (`microsandbox` included) still returns a clear error rather than falling back to the host.

## Task secrets (credential injector)

A task can use an API key without the key ever entering the box. Declare the secret on the host,
select it per task, and varda starts a per-task injector next to the sandbox that adds the value to
matching requests.

```toml
# Central config (trusted). Also allowed: [sandboxes.X.secrets.NAME], [agents.X.secrets.NAME].
[secrets.EXAMPLE]
fnox = "EXAMPLE_API_KEY"          # fnox manifest entry, resolved on the host; or `command = "..."`
hosts = ["api.example.com"]       # exact hosts (optional :port); the only place the value goes
header = "x-api-key"              # reverse mode: where to put it (default `Authorization: Bearer`)
paths = ["/v1/"]                  # optional: path prefixes, by whole segment
mode = "reverse"                  # reverse (default) | mitm

[secrets.GH]
fnox = "GITHUB_PAT"
hosts = ["api.github.com", "github.com"]
mode = "mitm"
placeholder_prefix = "github_pat_" # optional: for clients that check the token format
```

```sh
varda task add --secret EXAMPLE --secret GH "…"
```

An agent's own LLM login can be marked `always = true` under `[agents.X.secrets.NAME]` (central
config only): it is then selected on every sandboxed run of that agent without `--secret`,
including orchestrated workers and the resident, which cannot select secrets themselves. A local
run gets nothing (there is no injector), and `always` is refused on `[secrets.*]` and
`[sandboxes.X.secrets.*]`.

The value is resolved lazily on the host (on the first matching request), cached for the task and
wiped at task end. It never appears in the box env, argv, files, logs or error bodies. If an
upstream echoes it back in a response, the echo is masked with `*`. A repo `.varda` may only narrow
secrets (fewer names, hosts or paths), never add one or change its resolver, header, mode or
placeholder prefix.

**Modes.**

- **`reverse`.** The box gets `<NAME>_BASE_URL`, an HTTP URL on the injector that carries a per-task
  bearer. Point the client's base URL at it: `curl "$EXAMPLE_BASE_URL/v1/items"` goes to
  `https://api.example.com/v1/items` with the header added. `$<NAME>_BASE_URL/…` uses the first
  declared host; `…/<NAME>~other.host/…` picks another declared one. No CA is involved.
- **`mitm`.** For clients that cannot change their base URL (gh, git, uv, NuGet). The box gets
  `<NAME>=vplaceholder_<random>` (or `placeholder_prefix` + random) and trusts a per-task CA. The
  injector terminates TLS only for the secret's hosts, replaces the placeholder in the request
  headers (also inside `Authorization: Basic`, decoded and re-encoded), and re-encrypts upstream.
  A placeholder sent to another host, in a URL, or an unknown or expired placeholder gets 403 and is
  never forwarded. Every other CONNECT is a blind tunnel, within the box's allow-list.

The secret hosts are removed from the box's direct egress, together with any wildcard covering them
(msb's `*.example.com` also admits `example.com`) and every IP/CIDR rule. A client that bypasses the
injector fails.

**Per primitive.**

| | How the box reaches the injector | Where the MITM CA lands |
|---|---|---|
| `microsandbox` | directly, `host.microsandbox.internal:<port>` (msb `allow@host`); in MITM mode it is the box's `HTTPS_PROXY` | `/home/agent/varda-task-ca.pem`, `/home/agent/varda-ca-bundle.pem` (pre-boot `--copy-file`, read-only) |
| `docker` | always through the proxy sidecar, even under `dns-pin` or with no other egress. tinyproxy chains `credentials.varda.internal` and the MITM hosts to the host listener (`upstream`, `--add-host varda-host.internal:host-gateway`). Needs an engine whose `host-gateway` reaches the host loopback (Docker Desktop, Colima, OrbStack). A readiness probe fails the launch otherwise | same paths (`docker cp` before start) |
| `processcontainer` | the relay's egress proxy chains the same names to the injector on loopback | the session's read-only staged dir |
| `local` | refused | — |

**Trust in MITM mode.** varda sets these variables in the box. `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`CURL_CA_BUNDLE` and `GIT_SSL_CAINFO` point at the bundle (public roots + task CA), because OpenSSL
clients replace their store with it. `NODE_EXTRA_CA_CERTS` points at the task CA alone, because Node
adds it to its own roots. By runtime:

| Runtime | Trusts the task CA via | Status |
|---|---|---|
| curl, Python `ssl`/urllib | the env above | tested live (curl on msb, Python urllib on docker) |
| git (OpenSSL build), Python `requests` | `GIT_SSL_CAINFO`, `REQUESTS_CA_BUNDLE` | implied |
| uv | `SSL_CERT_FILE` (or `UV_NATIVE_TLS=1` with the CA in the system store) | implied |
| Node | `NODE_EXTRA_CA_CERTS` | implied |
| dotnet / NuGet on Linux | the system store only: `update-ca-certificates` with the CA in the image start script | not done by varda |
| Windows schannel clients (git's default backend, .NET, PowerShell) | the Windows certificate store, not env | not done by varda; the vsh start script installs it |

**Limits.**

- HTTP(S) only. SSH keys, database passwords and AWS SigV4 signing are out of scope.
- MITM speaks HTTP/1.1 only: one request per TLS connection, no WebSocket and no HTTP/2-only (gRPC)
  clients.
- Tools that pin certificates or sign locally (gcloud, az) cannot use MITM. Keep them on the
  host-minted token pattern above.
- Only a literal echo of the value is masked. A compressed or re-encoded echo is not.
- The CA key stays in memory only and dies with the task, but it is not guaranteed to be zeroed. The
  CA is name-constrained to the secret hosts.

What each claim rests on, probe by probe: [isolation.md](isolation.md#task-secrets-credential-injector).

## Session sidecars (host processes per session)

A sandbox can declare **sidecars**: host processes Varda starts for each session, before the box, and kills with it. They give the box a narrow, token-gated service that holds a credential the box never sees (e.g. `gcp-broker serve --git-only`, which pushes branches and opens PRs with the host's `git`/`gh`).

```toml
[sandboxes.orchestrate]
primitive = "microsandbox"

[[sandboxes.orchestrate.sidecars]]
name = "git"                                   # [a-z_][a-z0-9_-]*; guest env prefix GIT_
command = ["gcp-broker", "serve", "--git-only", "--repo", "{mother_project}", "--port", "{port}"]
token_env = "GCP_BROKER_BEARER_TOKEN"          # how the sidecar receives the bearer token
url_path = "/mcp"                              # appended to GIT_URL (optional)
mcp = true                                     # also register it as an MCP server for the agent
# ready_timeout_secs = 20                      # readiness wait, 1..=120
```

Per session Varda:

1. picks a free loopback port and mints a random 256-bit bearer token;
2. starts `command` in its own process group, cwd = the task project, placeholders `{port}`, `{project}`, `{mother_project}` (the policy/mother repo for an isolated worker, else the project) and `{session}` expanded; the token is passed **only** in the `token_env` environment variable — never on an argv, never logged, never written to a task file;
3. appends the sidecar's stdout/stderr to `operations/runs/<session>.<name>.log`;
4. waits until the port accepts connections (bounded by `ready_timeout_secs`; a sidecar that exits or never listens fails the launch and is killed);
5. hands the box `<NAME>_URL` (e.g. `GIT_URL=http://host.microsandbox.internal:<port>/mcp`) and `<NAME>_TOKEN`; with `mcp = true` it also stages an MCP config (`{"mcpServers": {"<name>": {"type": "http", "url": …, "headers": {"Authorization": "Bearer …"}}}}`), exports its path as `VARDA_SIDECAR_MCP_CONFIG`, and passes `--mcp-config <path>` to a Claude agent launched directly (an interactive `sh -c` wrapper can reference `"$VARDA_SIDECAR_MCP_CONFIG"` itself, or a `.mcp.json` can use `${GIT_URL}`/`${GIT_TOKEN}`);
6. on session end (normal exit, failure, or cancel) sends SIGTERM to the process group, then SIGKILL after 3 s.

Reachability by primitive:

- `microsandbox` — the guest dials `host.microsandbox.internal`; the run's env carries `VARDA_SIDECAR_HOST`, which makes `MicrosandboxSession::wrap` add `--net-rule allow@host` (the same mechanism as the MCP broker; msb denies host access otherwise). The token and the MCP config cross the boundary as staged `--copy-file` files under `/opt/varda/` (sourced by a `sh -c` wrapper), never as `--env` on the `msb run` argv.
- `local` — `127.0.0.1`; the token is set in the agent's process env.
- `docker`, `processcontainer` — **not supported yet** (a sidecar network / a loopback grant is still to be wired); config load refuses sidecars on these primitives.

**Trust.** Sidecars start host processes, so only the central `config.toml` can declare them: an inline `.varda` `[sandbox]` with `sidecars`, or an included fragment's sandbox with `sidecars`, is refused at load. A sandbox *selected* by an untrusted origin — a repo-authored task pin, a `.varda` reference to a sandbox other than the route's, or a fragment route — runs **without** its sidecars (a warning says so). Operator pins and the central route keep them. Keep a sidecar-bearing sandbox out of the orchestration policy's spawnable sandboxes (`deny_sandboxes`) unless workers should get it too.

## Per-folder `.varda` overrides

A project subtree can pin its own sandbox by placing a `.varda` file in (or above) the task's project directory. At launch Varda walks up from the project path to the git root and uses the **nearest** `.varda`, with precedence:

```
task-pin (task add --sandbox)  →  nearest .varda  →  central route sandbox  →  defaults.sandbox  →  "local"
```

A `.varda` is TOML in one of two forms:

```toml
# reference a central [sandboxes.X]
sandbox = "rustvm"
```
```toml
# or inline a self-contained sandbox
[sandbox]
image     = "rust:1.95"
primitive = "docker"
mounts    = ["../docs:/docs:ro"]
env       = { GCLOUD_PROJECT = "healthy-silo-31898" }
```

Because a `.varda` is repo-committed (attacker-influenceable on untrusted code), the inline form is clamped by a **hardening floor**: it cannot select `primitive = "local"` (unless `defaults.allow_local_varda`), cannot mount sources outside the project or any credential directory (see the invariants below), cannot target `/` or a system dir or shadow the project mount, cannot widen egress beyond `defaults.egress_ceiling`, and cannot set reserved env keys or override trusted agent/route env or credential injection targets. A floor violation refuses the run with a clear error. Central `config.toml` mounts and env are trusted and skip the `.varda` floor — except the credential denylist, which applies to every mount origin.

## Isolation invariants (never violate)

These rules are what make the sandbox meaningful; breaking any turns it into theatre:

1. **Never mount the docker socket** (`/var/run/docker.sock`) into an agent container — it is equivalent to host root.
2. **Never mount `~/.varda`** (the control-plane root: tasks, config, routes, all sessions) or install the `varda` binary into an agent container — it hands the agent the control plane. A single per-session scratch dir is not the root; the docker/microVM providers use a per-session volume + `cp`, not a host bind of `~/.varda`.
3. **No `--privileged` / no docker-in-docker** for agent containers. Sub-sandboxes are siblings spawned by the host, never nested.
4. **Never mount credential/identity directories** (`~/.claude`, `~/.codex`, `~/.copilot`, `~/.aws`, `~/.ssh`, `~/.config/gcloud`, `~/.config/fnox`, …) to "authenticate the agent" — they hold live tokens and cross-project history. Pass identity via an injected scoped token + SSH-agent forwarding + a curated read-only profile file instead. Enforced by `CREDENTIAL_DENYLIST` / `check_credential_denylist` across **all** mount origins.
5. Extra mounts default to read-only; the host `$HOME` is never mounted.

### Why these are defence-in-depth, not a guarantee

Trail of Bits, [*VMs won't contain cyber-capable agents*](https://blog.trailofbits.com/2026/08/26/vms-wont-contain-cyber-capable-agents/)
(August 2026), reports an agent autonomously finding three 0-days and escaping a VM three
times — via a host kernel bug, via **libslirp**, and via a chain against **QEMU/KVM**. Its
conclusion: "you can no longer assume a mere VM will contain a sufficiently advanced AI agent."

Two of those three vectors do not port to this codebase, and it is worth being precise about
why rather than claiming immunity. Varda's `microsandbox` primitive runs on **libkrun**, a
minimal VMM with a small device model, and microsandbox credits **smoltcp** — a Rust userspace
TCP/IP stack — rather than libslirp. So the specific libslirp bug and the QEMU device-model
chain describe a stack varda does not run. The *class* of risk transfers intact: smoltcp and
libkrun are a different attack surface, not an absent one, and libkrun sits on KVM (Linux) or
Hypervisor.framework (macOS), so a hypervisor-level escape remains conceivable.

The article's own recommendations line up with the invariants above and with choices already
made elsewhere in varda: least privilege on network (allow-listed egress per sandbox, no open
internet), pristine per-run environments (a fresh box and session store per run), and time
limits (`max_seconds`, the idle watchdog). Its one recommendation varda does **not** yet
implement is active monitoring of a running box.

Read the invariants in that light. They are not a proof of containment; they remove the cheap
escapes — the mounted docker socket, the handed-over control plane, the live credential
directory — so that escaping costs an actual exploit chain rather than a misconfiguration.
That is the property being defended, and it is why "the sandbox holds" is never a reason to
relax one of them.

[← back to the README](../README.md)
