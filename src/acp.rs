//! ACP transport support.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time;

use crate::agent::{
    AgentClient, AgentRunRequest, AgentRunResult, build_agent_instructions,
    build_bare_result_instructions, build_interactive_instructions,
    build_interpretation_instructions, build_planning_instructions,
    recap_requires_user_interaction,
};
use crate::config::AgentConfig;
use crate::sandbox::{
    CommandSpec, LaunchMode, LocalProvider, SandboxContext, SandboxProvider, SandboxSession,
    mark_sandboxed,
};

/// Guest-visible path the staged task prompt lands at inside a non-`local`
/// sandbox. Advertised to the agent via `VARDA_PROMPT_FILE` (M13a §5).
///
/// MUST live OUTSIDE the agent's `/home/agent` HOME: microsandbox's `--copy-file`
/// creates the destination's parent dir as **root-owned** in the guest overlay,
/// so staging into `$HOME` re-owns HOME to root and the uid-1001 `agent` can no
/// longer write `~/.claude` (Claude Code then fails every Bash call and its own
/// config/transcript writes with `EACCES: mkdir '/home/agent/.claude'`). Staging
/// under `/opt/varda` keeps HOME image-owned and writable; the file lands
/// root-owned `0644`, still world-readable so the agent can `cat` it.
const GUEST_PROMPT_FILE: &str = "/opt/varda/prompt.txt";

/// Guest-visible hostname that resolves to the HOST machine from inside an
/// own-kernel microVM guest (`microsandbox`). The broker BINDS to host
/// loopback (`127.0.0.1`), but the guest's own `127.0.0.1` is NOT the host — the
/// guest reaches the host's loopback service by dialing `host.microsandbox.internal`
/// instead. So for a VM-backed primitive the guest-visible broker host is this
/// name (paired with `VARDA_MCP_PORT`), distinct from the host bind address.
/// (msb DENIES host access by default, so the `host` net-rule group must also be
/// allowed — see `MicrosandboxSession::wrap`.)
const GUEST_BROKER_HOST: &str = crate::sandbox::credential_proxy::MSB_ALIAS;

/// M11-ext — stage every file-target credential the identity resolved
/// ([`SandboxSession::identity_files`]) into the guest via `stage_credential_file`,
/// so the value lands as a READ-ONLY file inside the box in BOTH launch modes
/// (docker cp / msb `--copy-file`; cleaned on teardown). Env-target credentials
/// fold in via the provider's `guest_env()` at wrap and need no staging. Must run
/// after `prepare` and before `wrap` (providers bake staging into the argv).
fn stage_identity_files(session: &dyn SandboxSession, sandbox_name: &str) -> Result<()> {
    for (guest_path, value) in session.identity_files() {
        session
            .stage_credential_file(&value, &guest_path)
            .with_context(|| {
                format!(
                    "failed to stage credential file '{guest_path}' into '{sandbox_name}' sandbox"
                )
            })?;
    }
    Ok(())
}

/// Owns the prepared sandbox [`SandboxSession`] and guarantees `teardown()` runs
/// on EVERY exit path — including a cancel, where the M10 idle/budget watchdog
/// drops the in-flight `run_task` future before it reaches the inline teardown.
///
/// Rust has no async `Drop`, so the two paths differ:
/// - **Normal exit** — once result/status/session metadata is captured, the caller
///   invokes [`Self::detach_teardown`] so cleanup cannot delay task settlement.
/// - **Cancel** — the future is dropped with the session still held, so [`Drop`]
///   performs the same detach onto the current Tokio runtime. Sandbox teardown is
///   idempotent `docker rm -f` / `volume rm -f`, so fire-and-forget is enough to
///   stop `varda-sbx-*` containers/volumes from leaking on an idle/budget kill.
struct SessionTeardownGuard {
    session: Option<Box<dyn SandboxSession>>,
}

impl SessionTeardownGuard {
    fn new(session: Box<dyn SandboxSession>) -> Self {
        Self {
            session: Some(session),
        }
    }

    /// Borrow the live session for the `&self` calls (`wrap`, `validate_mounts`,
    /// `extract_session_store`, …) made while the run is in flight.
    fn session(&self) -> &dyn SandboxSession {
        self.session
            .as_deref()
            .expect("session is present until teardown() or Drop consumes it")
    }

    /// Result-producing work is complete. Reclaim the sandbox asynchronously so
    /// a slow provider teardown cannot hold a finished task open until its budget.
    fn detach_teardown(mut self) {
        if let Some(session) = self.session.take() {
            spawn_session_teardown(session);
        }
    }
}

fn spawn_session_teardown(session: Box<dyn SandboxSession>) {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            let task = handle.spawn(async move {
                if let Err(error) = session.teardown().await {
                    eprintln!("warning: failed to tear down sandbox session: {error:#}");
                }
            });
            pending_session_teardowns()
                .lock()
                .expect("session teardown queue poisoned")
                .push(task);
        }
        Err(_) => {
            eprintln!("warning: sandbox session dropped outside a Tokio runtime; teardown skipped");
        }
    }
}

fn pending_session_teardowns() -> &'static std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>> {
    static PENDING: std::sync::OnceLock<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        std::sync::OnceLock::new();
    PENDING.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Await cleanup only after command results have settled. This keeps teardown
/// out of the task's completion critical path without letting a one-shot CLI
/// runtime abort outstanding sandbox cleanup on exit.
pub(crate) async fn drain_session_teardowns() {
    let tasks = {
        let mut pending = pending_session_teardowns()
            .lock()
            .expect("session teardown queue poisoned");
        std::mem::take(&mut *pending)
    };
    for task in tasks {
        let _ = task.await;
    }
}

impl Drop for SessionTeardownGuard {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        // Cancel path: the future was dropped before the inline teardown ran.
        // Detach teardown onto the runtime so the container/volume are still
        // reclaimed. Best-effort — nothing awaits it, but sandbox removal is
        // idempotent, so a fire-and-forget task is enough to prevent the leak.
        spawn_session_teardown(session);
    }
}

#[derive(Clone)]
pub struct AcpSubprocessClient {
    agent_name: String,
    command: String,
    args: Vec<String>,
    working_dir: Option<String>,
    env: BTreeMap<String, String>,
    static_env: BTreeMap<String, String>,
    interactive_command: Option<String>,
    interactive_args: Option<Vec<String>>,
    resume_command_template: Option<String>,
    sandbox: Arc<dyn SandboxProvider>,
    credentials: Option<crate::sandbox::credential_proxy::CredentialConfig>,
}

impl AcpSubprocessClient {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(agent_name: impl Into<String>, config: &AgentConfig) -> Self {
        // Default to the identity `local` provider so callers that do not opt
        // into sandboxing keep the exact pre-provider behavior.
        Self::with_sandbox(agent_name, config, Arc::new(LocalProvider))
    }

    pub fn with_sandbox(
        agent_name: impl Into<String>,
        config: &AgentConfig,
        sandbox: Arc<dyn SandboxProvider>,
    ) -> Self {
        Self::with_sandbox_env(agent_name, config, sandbox, BTreeMap::new())
    }

    pub fn with_sandbox_env(
        agent_name: impl Into<String>,
        config: &AgentConfig,
        sandbox: Arc<dyn SandboxProvider>,
        static_env: BTreeMap<String, String>,
    ) -> Self {
        Self {
            agent_name: agent_name.into(),
            command: config.command.clone(),
            args: config.args.clone(),
            working_dir: config.working_dir.clone(),
            env: config.env.clone(),
            static_env,
            interactive_command: config.interactive_command.clone(),
            interactive_args: config.interactive_args.clone(),
            resume_command_template: config.resume_command_template.clone(),
            sandbox,
            credentials: None,
        }
    }

    pub(crate) fn with_credentials(
        mut self,
        config: Option<crate::sandbox::credential_proxy::CredentialConfig>,
    ) -> Self {
        self.credentials = config;
        self
    }
}

#[async_trait]
impl AgentClient for AcpSubprocessClient {
    async fn run_task(&self, request: AgentRunRequest) -> Result<AgentRunResult> {
        let prompt = build_prompt(&request);
        let args = args_for_request(&self.args, &request);
        self.execute(prompt, args, &request).await
    }

    async fn plan_task(&self, request: AgentRunRequest) -> Result<AgentRunResult> {
        let prompt = build_planning_prompt(&request);
        let args = args_for_request(&self.args, &request);
        self.execute(prompt, args, &request).await
    }
}

impl AcpSubprocessClient {
    async fn execute(
        &self,
        prompt: String,
        args: Vec<String>,
        request: &AgentRunRequest,
    ) -> Result<AgentRunResult> {
        if request.interactive {
            return self.execute_interactive(prompt, args, request).await;
        }
        let started_at = SystemTime::now();
        let fresh_command = expand_request_value(&self.command, request);
        // The M12 capability check below must reflect the ORIGINAL agent command,
        // not the "sh" wrapper a resume hop rebinds `command` to just below —
        // otherwise a resumed hop silently loses its `allow_commands` posture.
        let is_claude_backend = crate::capability::is_claude_backend(&fresh_command);
        let is_resume = request.resume_command.is_some();
        let (command, mut args) = if let Some(resume) = request.resume_command.as_deref() {
            // Headless continuations must execute the captured resume command. Running
            // it through the guest shell keeps the invocation inside the selected
            // sandbox; treating it as a fresh agent command silently starts a new
            // session and makes auto-resume illusory.
            (
                "sh".to_owned(),
                vec!["-c".to_owned(), expand_varda_project(resume)],
            )
        } else {
            (fresh_command, args)
        };

        // M12 per-task capability allowlist: for the Claude Code backend, a
        // headless (`-p`) run has no interactive approver, so any command not
        // pre-authorized is denied. Materialize the task's declared
        // `allow_commands` into a run-scoped settings file carrying
        // `permissions.allow` and inject it via `--settings` — deterministic,
        // scoped to exactly those commands, never a blanket bypass.
        if is_claude_backend && !request.frontmatter.allow_commands.is_empty() {
            if let Some(log_path) = request.session_log_path.as_deref() {
                match crate::capability::write_claude_run_settings(
                    Path::new(log_path),
                    &request.frontmatter.allow_commands,
                ) {
                    Ok(Some(settings_path)) => {
                        if is_resume {
                            // args is exactly ["-c", "<resume string>"]: `--settings`
                            // must be injected into the opaque resume string itself
                            // (appended as trailing words on the `claude --resume ...`
                            // command line) since pushing a separate argv entry would
                            // hand it to `sh`, not to the wrapped `claude` invocation.
                            if let Some(resume_arg) = args.get_mut(1) {
                                resume_arg.push_str(" --settings ");
                                resume_arg.push_str(&crate::capability::shell_single_quote(
                                    &settings_path.display().to_string(),
                                ));
                            } else {
                                eprintln!(
                                    "warning: allow_commands declared but the resume \
                                     command had no argument to inject --settings into; \
                                     the capability allowlist was not injected"
                                );
                            }
                        } else {
                            args.push("--settings".to_owned());
                            args.push(settings_path.display().to_string());
                        }
                        let _ = append_session_log(
                            log_path,
                            &format!(
                                "allow_commands={:?}\nrun_settings={}\n",
                                request.frontmatter.allow_commands,
                                settings_path.display()
                            ),
                        );
                    }
                    Ok(None) => {}
                    Err(error) => {
                        eprintln!(
                            "warning: failed to write run settings for allow_commands: {error:#}"
                        );
                    }
                }
            } else {
                eprintln!(
                    "warning: allow_commands declared but no session log path is set; \
                     the capability allowlist was not injected"
                );
            }
        }
        let working_dir = self
            .working_dir
            .as_deref()
            .map(|dir| expand_request_value(dir, request));
        let env = env_for_request(&self.env, &self.static_env, request);
        if let Some(log_path) = request.session_log_path.as_deref() {
            // A resume hop's `args` is the captured resume command, which may embed
            // trusted-but-sensitive operator steering text pulled from the workspace
            // inbox (see runner.rs's `consume_operator_inbox`). Logging it verbatim
            // here would defeat that redaction by writing the same session log via a
            // second, independent path.
            let logged_args = if is_resume {
                "<redacted: resume command containing operator input>".to_owned()
            } else {
                format!("{args:?}")
            };
            let _ = append_session_log(
                log_path,
                &format!(
                    "session_id={}\nagent={}\ntask={}\ncommand={} args={}\nworking_dir={:?}\n",
                    request.session_id,
                    self.agent_name,
                    request.task_path,
                    command,
                    logged_args,
                    working_dir
                ),
            );
        }

        // Resolve the invocation, then let the sandbox provider rewrite it. For
        // the `local` provider this is the identity, so the spawn below is
        // byte-for-byte the same command as before providers existed.
        let mut spec = CommandSpec {
            program: command.clone(),
            args: args.clone(),
            env: env.clone(),
            cwd: working_dir.as_deref().map(PathBuf::from),
        };
        let sandbox_ctx = SandboxContext {
            project_root: Path::new(
                request
                    .frontmatter
                    .project
                    .as_deref()
                    .unwrap_or_else(|| working_dir.as_deref().unwrap_or(".")),
            ),
            route_glob: "",
            agent_kind: crate::config::AgentKind::Acp,
            session_id: &request.session_id,
            policy_project: request
                .frontmatter
                .policy_project()
                .map(String::as_str)
                .unwrap_or_else(|| working_dir.as_deref().unwrap_or(".")),
            task_path: &request.task_path,
            task_id: request.frontmatter.id,
            credentials: self.credentials.as_ref(),
            session_log_path: request.session_log_path.as_deref(),
        };
        let session = self
            .sandbox
            .prepare(&sandbox_ctx)
            .await
            .with_context(|| format!("failed to prepare '{}' sandbox", self.sandbox.name()))?;
        // Own the session in a guard so `teardown()` runs on EVERY exit path —
        // including a watchdog/budget cancel that drops this future mid-run
        // (otherwise the `varda-sbx-*` container/volume leak). All `&self` uses
        // below go through `guard.session()`; after result metadata is captured,
        // cleanup is detached so provider teardown cannot delay settlement.
        let guard = SessionTeardownGuard::new(session);
        let session = guard.session();
        let session_store_root = session.session_store_root();
        if session_store_root.is_none() {
            eprintln!("WARN resume-command unavailable under sandbox");
        }
        // Fail loudly if a declared bind-mount source is unreachable on the host
        // (a would-be empty in-VM stub on a VM-backed daemon) before we run.
        session
            .validate_mounts()
            .with_context(|| format!("unusable mount for '{}' sandbox", self.sandbox.name()))?;
        // Config-load-time injection (`add_varda_project_dir_to_default_agents`)
        // added `--add-dir <host varda path>` before this session's sandbox — and
        // therefore its mounts — was known. Now that it is known, drop any such
        // flag whose path does not resolve inside THIS guest.
        if let Some(mount_targets) = session.mount_targets() {
            drop_unreachable_varda_add_dirs(&mut spec, &mount_targets);
        }
        // M11-ext — stage any file-target credentials as read-only guest files
        // before wrap bakes the argv. env-target credentials fold in via the
        // provider's `guest_env()` at wrap; file targets need the live session.
        stage_identity_files(session, self.sandbox.name())?;
        // microVM sandboxes (msb) do NOT forward host stdin into the guest, so a
        // batch agent that reads its prompt from stdin (e.g. `claude -p`) would
        // wait, warn "no stdin data received", and exit 1. For those, stage the
        // prompt as a guest FILE (via `--copy-file`) and let `wrap` redirect it
        // into the agent's stdin IN-GUEST; the host-side stdin pipe goes unused.
        let batch_prompt_via_file = session.prompt_via_file() && request.resume_command.is_none();
        if batch_prompt_via_file {
            let guest_prompt = session
                .stage_file(&prompt, GUEST_PROMPT_FILE)
                .context("failed to stage batch task prompt file")?;
            spec.env
                .insert("VARDA_PROMPT_FILE".to_owned(), guest_prompt);
        }
        // Live stores (local) are polled while the agent runs; extracted stores
        // (docker volume + `docker cp`) are only discovered post-exit.
        let store_is_live = session.store_is_live();
        // Prove "running inside a sandbox" to the guest process regardless of
        // whether orchestration's MCP broker is wired (#806) — must run before
        // `wrap()`, which bakes `env` into the wrapped argv for some providers.
        mark_sandboxed(&mut spec, self.sandbox.name());
        let spec = session.wrap(spec, LaunchMode::Batch).with_context(|| {
            format!(
                "failed to wrap command for '{}' sandbox",
                self.sandbox.name()
            )
        })?;
        // Provider-specific batch pre-start staging: docker `create` → `docker cp`
        // any file-target credentials → `start -ai` so they actually reach the
        // guest (its `docker run` streaming form cannot copy a file in first).
        // local/msb return the wrapped command unchanged.
        let spec = session.begin_batch(spec).await.with_context(|| {
            format!(
                "failed to begin batch session for '{}' sandbox",
                self.sandbox.name()
            )
        })?;

        let mut command_builder = Command::new(&spec.program);
        command_builder
            .args(&spec.args)
            .env_remove(crate::notify::OUTBOX_ENV)
            .envs(&spec.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        protect_interpreter_from_terminal_sigint(&mut command_builder, request);
        if let Some(cwd) = spec.cwd.as_deref() {
            command_builder.current_dir(cwd);
        }

        let mut child = command_builder.spawn().with_context(|| {
            format!(
                "failed to start agent '{}' with command '{}'",
                self.agent_name, spec.program
            )
        })?;

        if batch_prompt_via_file || request.resume_command.is_some() {
            // Prompt reaches the agent via the staged guest file + in-guest stdin
            // redirect (see `prompt_via_file`), or positionally in a resume command.
            // In either case the host-side fresh-task prompt must not also reach stdin.
            drop(child.stdin.take());
        } else {
            let mut stdin = child.stdin.take().context("failed to open agent stdin")?;
            stdin
                .write_all(prompt.as_bytes())
                .await
                .context("failed to write task prompt to agent stdin")?;
            drop(stdin);
        }

        // Resume-capture depends on reaching the agent's session store on the
        // host. For a LIVE store (host `$HOME` for `local`) discovery polls while
        // the agent runs, exactly where it writes. For an EXTRACTED store
        // (`docker` volume) the store is not host-visible yet, so we defer
        // discovery until after the run has been `docker cp`-ed out (below).
        // Handle for the async session-store discovery task; awaited after the run
        // to build the resume command. Set for BOTH a live store (local: polled
        // while the agent runs, below) and an extracted store (docker: recorded
        // after `docker cp`). Previously the live handle was discarded, so `local`
        // headless runs never produced a resume_command and auto-resume never fired.
        let mut record_handle = None;
        if store_is_live && let Some(session_root) = session_store_root.as_deref() {
            record_handle = self.record_external_session(request, started_at, session_root);
        }

        let stdout = child.stdout.take().context("failed to open agent stdout")?;
        let stderr = child.stderr.take().context("failed to open agent stderr")?;
        let log_path = request.session_log_path.clone();
        let stdout_log_path = log_path.clone();
        let stderr_log_path = log_path.clone();

        use std::io::IsTerminal as _;
        let stream_to_terminal = request.stream && std::io::stdout().is_terminal();
        let stdout_task = async move {
            if stream_to_terminal {
                collect_stream_tee(stdout, stdout_log_path, "stdout").await
            } else {
                collect_stream(stdout, stdout_log_path, "stdout").await
            }
        };
        let stderr_task = collect_stream(stderr, stderr_log_path, "stderr");
        let wait_task = async {
            child
                .wait()
                .await
                .context("failed to wait for agent subprocess")
        };
        let (stdout, stderr, status) = tokio::try_join!(stdout_task, stderr_task, wait_task)
            .context("failed while waiting for agent subprocess")?;

        let relay_connected = session.guest_relay_connected().await;
        if let Some(log_path) = request.session_log_path.as_deref() {
            let value =
                relay_connected.map_or("unknown", |v| if v { "true" } else { "false" });
            append_session_log(log_path, &format!("\nsandbox_relay_connected={value}\n"))
                .context("failed to persist sandbox relay state")?;
        }

        // Extracted stores (docker): the agent has exited, so materialize its
        // session store on the host (`docker cp` from the volume) and THEN run a
        // single discovery pass — the files already exist, so the first poll hits
        // immediately. This is the container→host round-trip that makes
        // resume-capture work on a VM-backed daemon with a narrow share.
        if !store_is_live {
            match session.extract_session_store().await {
                Ok(()) => {
                    if let Some(session_root) = session_store_root.as_deref() {
                        record_handle =
                            self.record_external_session(request, started_at, session_root);
                    }
                }
                Err(error) => {
                    eprintln!("warning: failed to extract sandbox session store: {error:#}");
                }
            }
        }

        // The external session id (hence resume command) comes from the discovery
        // task: for a live store it polled during the run; for an extracted store it
        // ran against the copied-out store above.
        let resume_command = match record_handle {
            Some(handle) => {
                let external_session_id = handle.await.ok().flatten();
                self.build_resume_command(request, external_session_id.as_deref())
            }
            None => None,
        };

        if let Some(log_path) = request.session_log_path.as_deref() {
            let _ = append_session_log(log_path, &format!("\nstatus={status}\n"));
        }

        if !status.success() {
            // Some agent CLIs (e.g. Claude Code's "Not logged in" failure) write
            // their only diagnostic to stdout, not stderr. A sandboxed caller has
            // no other path to that text (the host session log is outside any
            // sandbox mount), so both streams must be surfaced here or the
            // failure is undiagnosable from inside the sandbox (see #1017).
            let stdout_tail = tail_for_failure_message(&stdout);
            let stderr_tail = tail_for_failure_message(&stderr);
            bail!(
                "agent '{}' exited with status {}; stdout: {}; stderr: {}",
                self.agent_name,
                status,
                stdout_tail,
                stderr_tail
            );
        }

        let recap = String::from_utf8(stdout)
            .context("agent stdout was not valid UTF-8")?
            .trim()
            .to_owned();

        if recap.is_empty() {
            bail!("agent '{}' produced an empty recap", self.agent_name);
        }

        let result = AgentRunResult {
            requires_user: recap_requires_user_interaction(&recap),
            suggested_agent: None,
            recap,
            resume_command,
        };
        guard.detach_teardown();
        Ok(result)
    }

    async fn execute_interactive(
        &self,
        prompt: String,
        args: Vec<String>,
        request: &AgentRunRequest,
    ) -> Result<AgentRunResult> {
        // M13a: the interactive SHELL path (an `interactive_command` is set) now
        // runs inside docker/microsandbox too — see the sandboxed branch below.
        // The resume and pipe-fallback sub-paths remain local-only (guarded at
        // their own sites); `local` keeps its byte-for-byte pre-M13a behavior.
        let command = expand_request_value(&self.command, request);
        let working_dir = self
            .working_dir
            .as_deref()
            .map(|dir| expand_request_value(dir, request));
        let mut env = env_for_request(&self.env, &self.static_env, request);

        if let Some(log_path) = request.session_log_path.as_deref() {
            let _ = append_session_log(
                log_path,
                &format!(
                    "session_id={}\nagent={}\ntask={}\ncommand={} args={:?}\nworking_dir={:?}\n[interactive]\n",
                    request.session_id,
                    self.agent_name,
                    request.task_path,
                    command,
                    args,
                    working_dir
                ),
            );
        }

        if let Some(resume_command) = request.resume_command.as_deref() {
            // Resuming under a non-identity sandbox must NEVER fall back to
            // running on the host — that would be a sandbox escape. Docker can
            // seed a prior run's session store into a fresh container before it
            // starts (see `supports_interactive_resume`), so it gets a real
            // sandboxed resume path; any other non-local sandbox (e.g.
            // microsandbox, which boots straight from the image with no
            // pre-start seed window) still refuses clearly.
            if self.sandbox.name() != "local" {
                if !self.sandbox.supports_interactive_resume() {
                    bail!(
                        "resuming an interactive session under the '{}' sandbox is not supported; \
                         use sandbox=\"local\", or a sandbox backed by docker",
                        self.sandbox.name()
                    );
                }
                return self
                    .execute_interactive_resume_sandboxed(
                        request,
                        resume_command,
                        working_dir,
                        env,
                    )
                    .await;
            }
            let interactive_cmd = self
                .interactive_command
                .as_deref()
                .map(|cmd| expand_request_value(cmd, request))
                .unwrap_or_else(|| "sh".to_owned());
            let interactive_args = resume_args_for_command(&interactive_cmd, resume_command);

            if let Some(log_path) = request.session_log_path.as_deref() {
                let _ = append_session_log(
                    log_path,
                    &format!(
                        "resume_command={resume_command}\nresume_invocation={} {:?}\n",
                        interactive_cmd, interactive_args
                    ),
                );
            }

            let mut command_builder = Command::new(&interactive_cmd);
            command_builder
                .args(&interactive_args)
                .env_remove(crate::notify::OUTBOX_ENV)
                .envs(env)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            if let Some(working_dir) = working_dir.as_deref() {
                command_builder.current_dir(working_dir);
            }

            set_terminal_title_for_agent(&self.agent_name);

            let mut child = command_builder.spawn().with_context(|| {
                format!(
                    "failed to resume interactive agent '{}' with command '{}'",
                    self.agent_name, interactive_cmd
                )
            })?;

            let status = child
                .wait()
                .await
                .context("failed to wait for resumed interactive agent subprocess")?;

            if let Some(log_path) = request.session_log_path.as_deref() {
                let _ = append_session_log(log_path, &format!("\nstatus={status}\n"));
            }

            if !status.success() {
                bail!("agent '{}' exited with status {}", self.agent_name, status,);
            }

            return Ok(AgentRunResult {
                recap: "Interactive resume session completed.\n\nrequires_user: false".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            });
        }

        // M13a: route the interactive SHELL (an `interactive_command` is set)
        // through the sandbox provider when it isn't `local`. The prompt is staged
        // INTO the guest and the user's TTY is attached; teardown is guaranteed.
        if self.sandbox.name() != "local" {
            if let Some(interactive_cmd) = self.interactive_command.clone() {
                return self
                    .execute_interactive_sandboxed(
                        request,
                        &interactive_cmd,
                        &prompt,
                        working_dir,
                        env,
                    )
                    .await;
            }
            bail!(
                "the pipe-based interactive fallback is not supported under the '{}' sandbox; \
                 set `interactive_command` (e.g. \"sh\") or use sandbox=\"local\"",
                self.sandbox.name()
            );
        }

        // Write the task prompt to a temp file so truly-interactive agents can read it.
        let prompt_file =
            std::env::temp_dir().join(format!("varda-prompt-{}.txt", request.session_id));
        std::fs::write(&prompt_file, prompt.as_bytes())
            .context("failed to write prompt to temp file")?;
        env.insert(
            "VARDA_PROMPT_FILE".to_owned(),
            prompt_file.display().to_string(),
        );

        if let Some(interactive_cmd) = &self.interactive_command {
            // Truly interactive: inherit all terminal streams so the user can interact directly.
            let interactive_cmd = expand_request_value(interactive_cmd, request);
            let interactive_args =
                args_for_request(self.interactive_args.as_deref().unwrap_or(&[]), request);

            let started_at = SystemTime::now();
            let mut command_builder = Command::new(&interactive_cmd);
            command_builder
                .args(&interactive_args)
                .env_remove(crate::notify::OUTBOX_ENV)
                .envs(env)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            if let Some(working_dir) = working_dir.as_deref() {
                command_builder.current_dir(working_dir);
            }

            set_terminal_title_for_agent(&self.agent_name);

            let mut child = command_builder.spawn().with_context(|| {
                format!(
                    "failed to start interactive agent '{}' with command '{}'",
                    self.agent_name, interactive_cmd
                )
            })?;

            // Interactive runs are local-only (guarded above), so the agent's
            // session store lives under the host's real HOME.
            let record_handle =
                self.record_external_session(request, started_at, &host_session_root());

            let status = child
                .wait()
                .await
                .context("failed to wait for interactive agent subprocess")?;
            let _ = std::fs::remove_file(&prompt_file);

            if let Some(log_path) = request.session_log_path.as_deref() {
                let _ = append_session_log(log_path, &format!("\nstatus={status}\n"));
            }

            if !status.success() {
                bail!("agent '{}' exited with status {}", self.agent_name, status,);
            }

            let external_session_id = match record_handle {
                Some(handle) => handle.await.ok().flatten(),
                None => None,
            };
            let resume_command = self.build_resume_command(request, external_session_id.as_deref());

            return Ok(AgentRunResult {
                recap: "Interactive session completed.\n\nrequires_user: false".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command,
            });
        }

        // Fallback: pipe-based interactive mode (prompt written to stdin, terminal forwarded).
        let started_at = SystemTime::now();
        let prompt = std::fs::read_to_string(&prompt_file)
            .context("failed to read prompt from temp file")?;
        let _ = std::fs::remove_file(&prompt_file);

        let mut command_builder = Command::new(&command);
        command_builder
            .args(&args)
            .env_remove(crate::notify::OUTBOX_ENV)
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(working_dir) = working_dir.as_deref() {
            command_builder.current_dir(working_dir);
        }

        set_terminal_title_for_agent(&self.agent_name);

        let mut child = command_builder.spawn().with_context(|| {
            format!(
                "failed to start agent '{}' with command '{}'",
                self.agent_name, command
            )
        })?;

        let mut stdin = child.stdin.take().context("failed to open agent stdin")?;
        stdin
            .write_all(prompt.as_bytes())
            .await
            .context("failed to write task prompt to agent stdin")?;
        // Forward terminal stdin to the agent so the user can interact.
        tokio::spawn(async move {
            let mut terminal_stdin = tokio::io::stdin();
            let _ = tokio::io::copy(&mut terminal_stdin, &mut stdin).await;
        });

        // Local-only interactive fallback: store lives under the host's HOME.
        let record_handle = self.record_external_session(request, started_at, &host_session_root());

        let stdout = child.stdout.take().context("failed to open agent stdout")?;
        let log_path = request.session_log_path.clone();
        let tee_task = collect_stream_tee(stdout, log_path, "stdout");

        let (stdout_bytes, status) = tokio::try_join!(tee_task, async {
            child
                .wait()
                .await
                .context("failed to wait for agent subprocess")
        })
        .context("failed while waiting for agent subprocess")?;

        if let Some(log_path) = request.session_log_path.as_deref() {
            let _ = append_session_log(log_path, &format!("\nstatus={status}\n"));
        }

        if !status.success() {
            bail!("agent '{}' exited with status {}", self.agent_name, status,);
        }

        // Interactive sessions don't produce a structured Varda recap on stdout;
        // the runner runs a separate interpretation pass over the session log.
        // We still consume stdout above so it gets logged via the tee.
        drop(stdout_bytes);

        let external_session_id = match record_handle {
            Some(handle) => handle.await.ok().flatten(),
            None => None,
        };
        let resume_command = self.build_resume_command(request, external_session_id.as_deref());

        Ok(AgentRunResult {
            recap: "Interactive session completed.".to_owned(),
            requires_user: false,
            suggested_agent: None,
            resume_command,
        })
    }

    /// Interactive SHELL launch inside a non-`local` sandbox (M13a §4–§6).
    ///
    /// Stages the task prompt INTO the guest, wraps the interactive command in
    /// [`LaunchMode::Interactive`] (docker `-it`/create-cp-start, `msb -t`),
    /// attaches the user's TTY with inherited stdio, then — mirroring the batch
    /// extracted-store path — extracts the session store, records the external
    /// session, and builds a resume command. Teardown is guaranteed via
    /// [`SessionTeardownGuard`] on every exit path.
    async fn execute_interactive_sandboxed(
        &self,
        request: &AgentRunRequest,
        interactive_cmd: &str,
        prompt: &str,
        working_dir: Option<String>,
        mut env: BTreeMap<String, String>,
    ) -> Result<AgentRunResult> {
        // A sandboxed interactive launch needs a real TTY: `docker -it` / `msb -t`
        // error out otherwise. Fail clearly BEFORE we prepare the box.
        use std::io::IsTerminal as _;
        if !std::io::stdin().is_terminal() {
            bail!(
                "an interactive sandboxed run needs a terminal on stdin; \
                 `{}` interactive requires a TTY (are you piping input or running headless?)",
                self.sandbox.name()
            );
        }

        let interactive_cmd = expand_request_value(interactive_cmd, request);
        let interactive_args =
            args_for_request(self.interactive_args.as_deref().unwrap_or(&[]), request);

        let spec = CommandSpec {
            program: interactive_cmd.clone(),
            args: interactive_args,
            env: env.clone(),
            cwd: working_dir.as_deref().map(PathBuf::from),
        };
        let sandbox_ctx = SandboxContext {
            project_root: Path::new(
                request
                    .frontmatter
                    .project
                    .as_deref()
                    .unwrap_or_else(|| working_dir.as_deref().unwrap_or(".")),
            ),
            route_glob: "",
            agent_kind: crate::config::AgentKind::Acp,
            session_id: &request.session_id,
            policy_project: request
                .frontmatter
                .policy_project()
                .map(String::as_str)
                .unwrap_or_else(|| working_dir.as_deref().unwrap_or(".")),
            task_path: &request.task_path,
            task_id: request.frontmatter.id,
            credentials: self.credentials.as_ref(),
            session_log_path: request.session_log_path.as_deref(),
        };
        let session = self
            .sandbox
            .prepare(&sandbox_ctx)
            .await
            .with_context(|| format!("failed to prepare '{}' sandbox", self.sandbox.name()))?;
        let guard = SessionTeardownGuard::new(session);
        let session = guard.session();
        session
            .validate_mounts()
            .with_context(|| format!("unusable mount for '{}' sandbox", self.sandbox.name()))?;

        // Stage the prompt into a GUEST-visible file and advertise its guest path,
        // so the interactive shell/agent can read the task without the host temp
        // (invisible in-guest) — M13a §5. env must carry VARDA_PROMPT_FILE BEFORE
        // wrap(), since providers bake env into the wrapped argv.
        let guest_prompt = session
            .stage_file(prompt, GUEST_PROMPT_FILE)
            .context("failed to stage the task prompt into the sandbox")?;
        env.insert("VARDA_PROMPT_FILE".to_owned(), guest_prompt.clone());
        // M11-ext — stage file-target credentials (env targets fold in via env above).
        stage_identity_files(session, self.sandbox.name())?;
        let mut spec = CommandSpec {
            env: env.clone(),
            ..spec
        };
        // Same host-path-vs-guest-reachability check as the batch path — see the
        // comment at the equivalent call in `execute`.
        if let Some(mount_targets) = session.mount_targets() {
            drop_unreachable_varda_add_dirs(&mut spec, &mount_targets);
        }

        if let Some(log_path) = request.session_log_path.as_deref() {
            let _ = append_session_log(
                log_path,
                &format!(
                    "[interactive-sandboxed]\nsandbox={}\nVARDA_PROMPT_FILE={}\n",
                    self.sandbox.name(),
                    guest_prompt
                ),
            );
        }

        let started_at = SystemTime::now();
        let session_store_root = session.session_store_root();
        let store_is_live = session.store_is_live();

        // Prove "running inside a sandbox" to the guest process regardless of
        // whether orchestration's MCP broker is wired (#806) — must run before
        // `wrap()`, which bakes `env` into the wrapped argv for some providers.
        // This function is only reached for a non-`local` sandbox (guarded at
        // the call site), so the marker always applies here.
        mark_sandboxed(&mut spec, self.sandbox.name());
        let wrapped = session
            .wrap(spec, LaunchMode::Interactive)
            .with_context(|| {
                format!(
                    "failed to wrap interactive command for '{}' sandbox",
                    self.sandbox.name()
                )
            })?;
        // Provider-specific interactive lifecycle: docker create → cp → start -ai;
        // msb/local return the wrapped command directly.
        let launch = session.begin_interactive(wrapped).await.with_context(|| {
            format!(
                "failed to begin interactive session for '{}' sandbox",
                self.sandbox.name()
            )
        })?;

        // Live stores (would be local; not this path) poll during the run; the
        // extracted docker/msb store is discovered post-exit.
        let mut record_handle = None;
        if store_is_live && let Some(session_root) = session_store_root.as_deref() {
            record_handle = self.record_external_session(request, started_at, session_root);
        }

        let mut command_builder = Command::new(&launch.program);
        command_builder
            .args(&launch.args)
            .env_remove(crate::notify::OUTBOX_ENV)
            .envs(&launch.env)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Some(cwd) = launch.cwd.as_deref() {
            command_builder.current_dir(cwd);
        }

        set_terminal_title_for_agent(&self.agent_name);

        let mut child = command_builder.spawn().with_context(|| {
            format!(
                "failed to start interactive sandboxed agent '{}' with command '{}'",
                self.agent_name, launch.program
            )
        })?;
        let status = child
            .wait()
            .await
            .context("failed to wait for interactive sandboxed agent subprocess")?;

        // Extracted stores: materialize the guest session store on the host, THEN
        // discover once (mirrors the batch extracted-store path).
        if !store_is_live {
            match session.extract_session_store().await {
                Ok(()) => {
                    if let Some(session_root) = session_store_root.as_deref() {
                        record_handle =
                            self.record_external_session(request, started_at, session_root);
                    }
                }
                Err(error) => {
                    eprintln!("warning: failed to extract sandbox session store: {error:#}");
                }
            }
        }

        if let Some(log_path) = request.session_log_path.as_deref() {
            let _ = append_session_log(log_path, &format!("\nstatus={status}\n"));
        }
        if !status.success() {
            bail!("agent '{}' exited with status {}", self.agent_name, status);
        }

        let external_session_id = match record_handle {
            Some(handle) => handle.await.ok().flatten(),
            None => None,
        };
        let resume_command = self.build_resume_command(request, external_session_id.as_deref());

        let result = AgentRunResult {
            recap: "Interactive sandboxed session completed.\n\nrequires_user: false".to_owned(),
            requires_user: false,
            suggested_agent: None,
            resume_command,
        };
        guard.detach_teardown();
        Ok(result)
    }

    /// Interactive resume under a sandbox that supports it (docker; gated by
    /// `supports_interactive_resume` at the call site).
    ///
    /// Mirrors [`execute_interactive_sandboxed`](Self::execute_interactive_sandboxed)
    /// but wraps the resume invocation (`sh -c "<resume_command>"`, matching the
    /// `local` resume path) instead of a fresh agent launch, and skips prompt
    /// staging — a resume command is already fully formed. The prior run's
    /// session store is seeded into the fresh container's HOME before the agent
    /// starts by `wrap`/`begin_interactive` (docker detects the stored session
    /// and forces the create→inject→cp→start lifecycle — see
    /// `DockerSession::inject_session_store`), so the resumed process finds its
    /// predecessor's conversation state without this function doing anything
    /// store-specific itself.
    async fn execute_interactive_resume_sandboxed(
        &self,
        request: &AgentRunRequest,
        resume_command: &str,
        working_dir: Option<String>,
        env: BTreeMap<String, String>,
    ) -> Result<AgentRunResult> {
        use std::io::IsTerminal as _;
        if !std::io::stdin().is_terminal() {
            bail!(
                "an interactive sandboxed resume needs a terminal on stdin; \
                 `{}` interactive requires a TTY (are you piping input or running headless?)",
                self.sandbox.name()
            );
        }

        let interactive_cmd = self
            .interactive_command
            .as_deref()
            .map(|cmd| expand_request_value(cmd, request))
            .unwrap_or_else(|| "sh".to_owned());
        let interactive_args = resume_args_for_command(&interactive_cmd, resume_command);

        if let Some(log_path) = request.session_log_path.as_deref() {
            let _ = append_session_log(
                log_path,
                &format!(
                    "[interactive-resume-sandboxed]\nsandbox={}\nresume_invocation={} {:?}\n",
                    self.sandbox.name(),
                    interactive_cmd,
                    interactive_args
                ),
            );
        }

        let mut spec = CommandSpec {
            program: interactive_cmd,
            args: interactive_args,
            env,
            cwd: working_dir.as_deref().map(PathBuf::from),
        };
        let sandbox_ctx = SandboxContext {
            project_root: Path::new(
                request
                    .frontmatter
                    .project
                    .as_deref()
                    .unwrap_or_else(|| working_dir.as_deref().unwrap_or(".")),
            ),
            route_glob: "",
            agent_kind: crate::config::AgentKind::Acp,
            session_id: &request.session_id,
            policy_project: request
                .frontmatter
                .policy_project()
                .map(String::as_str)
                .unwrap_or_else(|| working_dir.as_deref().unwrap_or(".")),
            task_path: &request.task_path,
            task_id: request.frontmatter.id,
            credentials: self.credentials.as_ref(),
            session_log_path: request.session_log_path.as_deref(),
        };
        let session = self
            .sandbox
            .prepare(&sandbox_ctx)
            .await
            .with_context(|| format!("failed to prepare '{}' sandbox", self.sandbox.name()))?;
        let guard = SessionTeardownGuard::new(session);
        let session = guard.session();
        session
            .validate_mounts()
            .with_context(|| format!("unusable mount for '{}' sandbox", self.sandbox.name()))?;

        // M11-ext — stage file-target credentials (env targets fold in via env above).
        stage_identity_files(session, self.sandbox.name())?;
        if let Some(mount_targets) = session.mount_targets() {
            drop_unreachable_varda_add_dirs(&mut spec, &mount_targets);
        }

        let started_at = SystemTime::now();
        let session_store_root = session.session_store_root();
        let store_is_live = session.store_is_live();

        mark_sandboxed(&mut spec, self.sandbox.name());
        let wrapped = session
            .wrap(spec, LaunchMode::Interactive)
            .with_context(|| {
                format!(
                    "failed to wrap interactive resume command for '{}' sandbox",
                    self.sandbox.name()
                )
            })?;
        let launch = session.begin_interactive(wrapped).await.with_context(|| {
            format!(
                "failed to begin interactive resume session for '{}' sandbox",
                self.sandbox.name()
            )
        })?;

        let mut record_handle = None;
        if store_is_live && let Some(session_root) = session_store_root.as_deref() {
            record_handle = self.record_external_session(request, started_at, session_root);
        }

        let mut command_builder = Command::new(&launch.program);
        command_builder
            .args(&launch.args)
            .env_remove(crate::notify::OUTBOX_ENV)
            .envs(&launch.env)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Some(cwd) = launch.cwd.as_deref() {
            command_builder.current_dir(cwd);
        }

        set_terminal_title_for_agent(&self.agent_name);

        let mut child = command_builder.spawn().with_context(|| {
            format!(
                "failed to resume interactive sandboxed agent '{}' with command '{}'",
                self.agent_name, launch.program
            )
        })?;
        let status = child
            .wait()
            .await
            .context("failed to wait for resumed interactive sandboxed agent subprocess")?;

        if !store_is_live {
            match session.extract_session_store().await {
                Ok(()) => {
                    if let Some(session_root) = session_store_root.as_deref() {
                        record_handle =
                            self.record_external_session(request, started_at, session_root);
                    }
                }
                Err(error) => {
                    eprintln!("warning: failed to extract sandbox session store: {error:#}");
                }
            }
        }

        if let Some(log_path) = request.session_log_path.as_deref() {
            let _ = append_session_log(log_path, &format!("\nstatus={status}\n"));
        }
        if !status.success() {
            bail!("agent '{}' exited with status {}", self.agent_name, status);
        }

        let external_session_id = match record_handle {
            Some(handle) => handle.await.ok().flatten(),
            None => None,
        };
        let resume_command = self.build_resume_command(request, external_session_id.as_deref());

        let result = AgentRunResult {
            recap: "Resumed interactive sandboxed session.\n\nrequires_user: false".to_owned(),
            requires_user: false,
            suggested_agent: None,
            resume_command,
        };
        guard.detach_teardown();
        Ok(result)
    }

    /// Spawns the per-agent external-session discovery task and returns a handle whose
    /// output is the agent's own session id (when found). The spawned task also writes
    /// `external_session_id=...` to the Varda session log as a side effect.
    ///
    /// Dispatches on `crate::config::agent_cli_kind`, the single shared predicate for
    /// "which CLI does this agent invocation exec" — do not reintroduce a local
    /// `command == "..."` / substring check here (see task #783).
    fn record_external_session(
        &self,
        request: &AgentRunRequest,
        started_at: SystemTime,
        session_root: &Path,
    ) -> Option<tokio::task::JoinHandle<Option<String>>> {
        let log_path = request.session_log_path.as_deref()?.to_owned();
        let session_root = session_root.to_path_buf();

        match crate::config::agent_cli_kind(&self.command, &self.args) {
            Some(crate::config::AgentCli::Claude) => {
                let project = request.frontmatter.project.as_deref()?.to_owned();
                let varda_session_id = request.session_id.clone();
                Some(tokio::spawn(async move {
                    record_claude_external_session(
                        session_root,
                        log_path,
                        project,
                        varda_session_id,
                        started_at,
                    )
                    .await
                }))
            }
            Some(crate::config::AgentCli::Copilot) => Some(tokio::spawn(async move {
                record_copilot_external_session(session_root, log_path, started_at).await
            })),
            Some(crate::config::AgentCli::Codex) => {
                let project = request.frontmatter.project.clone();
                Some(tokio::spawn(async move {
                    record_codex_external_session(session_root, log_path, started_at, project).await
                }))
            }
            None => None,
        }
    }

    /// Build a resume command from the configured template by substituting the
    /// agent's external session id and the task's project path. The project path is
    /// shell-single-quoted since this command is now auto-executed via `sh -c` on
    /// the headless auto-resume path, with no human review to catch word-splitting
    /// from an unquoted space (e.g. a macOS home directory). A `{prompt}` slot is
    /// intentionally preserved for the runner to fill from the operator inbox just
    /// before each continuation hop. Returns None when
    /// no template is configured or no session id was discovered.
    fn build_resume_command(
        &self,
        request: &AgentRunRequest,
        external_session_id: Option<&str>,
    ) -> Option<String> {
        let template = self.resume_command_template.as_deref()?;
        Some(expand_resume_template(
            template,
            external_session_id?,
            request.frontmatter.project.as_deref().unwrap_or(""),
        ))
    }
}

/// Fill a `resume_command_template` with the agent's session id and the
/// project path, both shell-single-quoted. `{varda_project}`/`{varda_home}` stay
/// placeholders: `resume_args_for_command` expands them at replay, so a stored
/// command does not pin the source dir of the varda build that captured it (a
/// rebuild elsewhere left a stale `--add-dir` the sandbox drop pass missed).
pub(crate) fn expand_resume_template(template: &str, session_id: &str, project: &str) -> String {
    template
        .replace(
            "{external_session_id}",
            &crate::capability::shell_single_quote(session_id),
        )
        .replace("{project}", &crate::capability::shell_single_quote(project))
}

async fn record_claude_external_session(
    session_root: PathBuf,
    log_path: String,
    project: String,
    varda_session_id: String,
    started_at: SystemTime,
) -> Option<String> {
    for _ in 0..20 {
        if let Some(transcript) =
            find_claude_transcript(&session_root, &project, &varda_session_id, started_at)
        {
            let session_id = transcript
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("unknown")
                .to_owned();
            let _ = append_session_log(
                &log_path,
                &format!(
                    "external_session_id={session_id}\nexternal_session_log={}\n",
                    transcript.display()
                ),
            );
            return Some(session_id);
        }
        time::sleep(Duration::from_millis(250)).await;
    }
    None
}

fn find_copilot_process_log(session_root: &Path, started_at: SystemTime) -> Option<PathBuf> {
    let logs_dir = session_root.join(".copilot/logs");
    find_copilot_process_log_in(&logs_dir, started_at)
}

/// Epoch-ms START stamp encoded in a real copilot process-log NAME
/// (`process-<epoch_ms>-<pid>.log`). `None` for any other shape, which keeps the
/// mtime fallback below for logs whose name carries no stamp.
fn copilot_process_log_started_ms(name: &str) -> Option<u128> {
    let rest = name.strip_prefix("process-")?.strip_suffix(".log")?;
    let (stamp, pid) = rest.split_once('-')?;
    if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    stamp.parse::<u128>().ok()
}

fn find_copilot_process_log_in(logs_dir: &Path, started_at: SystemTime) -> Option<PathBuf> {
    // Order by the START stamp in the file NAME when it has one, NOT by mtime. A
    // copilot session that is still running keeps appending to its own log, so
    // EVERY concurrent session's mtime is >= started_at and the earliest-mtime
    // pick could return a FOREIGN, hours-old session's log — and hence a foreign
    // workspace id, feeding the interpreter someone else's transcript. The name
    // stamp is fixed when the process starts, so ">= started_at" selects only a
    // log born with this run. Logs whose name carries no stamp keep the old
    // mtime behaviour.
    let started_ms = started_at
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_millis();
    let mut candidates: Vec<(u128, PathBuf)> = std::fs::read_dir(logs_dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            let name = path.file_name()?.to_str()?.to_owned();
            if !name.starts_with("process-") || !name.ends_with(".log") {
                return None;
            }
            let key = match copilot_process_log_started_ms(&name) {
                Some(stamp) => stamp,
                None => e
                    .metadata()
                    .ok()?
                    .modified()
                    .ok()?
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()?
                    .as_millis(),
            };
            if key < started_ms {
                return None;
            }
            Some((key, path))
        })
        .collect();
    // Pick the file that started closest to (and at or after) started_at.
    candidates.sort_by_key(|(key, _)| *key);
    candidates.into_iter().map(|(_, p)| p).next()
}

/// The session id to replay with `copilot --resume=<id>`: the LAST foreground
/// session the process registered. On `--resume=<X>` copilot first initializes
/// (and registers) a throwaway placeholder workspace, then switches the
/// foreground to X ~2s later; the placeholder never gets an `events.jsonl`, so
/// replaying it fails with "No session, task, or name matched" (#1076). Taking
/// the FIRST "Workspace initialized" line recorded exactly that placeholder.
/// Falls back to the last "Workspace initialized" id for logs with no
/// foreground registration.
fn extract_copilot_workspace_id(log_path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(log_path).ok()?;
    let last_id_after = |marker: &str| {
        content
            .lines()
            .filter(|line| !line.contains("Unregistering"))
            .filter_map(|line| line.split(marker).nth(1)?.split_whitespace().next())
            .last()
            .map(str::to_owned)
    };
    last_id_after("Registering foreground session: ")
        .or_else(|| last_id_after("Workspace initialized: "))
}

async fn record_copilot_external_session(
    session_root: PathBuf,
    log_path: String,
    started_at: SystemTime,
) -> Option<String> {
    // Keep polling while the best candidate has no events.jsonl yet: that is the
    // resume placeholder window (see extract_copilot_workspace_id). If the budget
    // runs out (e.g. a fresh interactive session with no message yet), record the
    // last candidate seen — a fresh session has only the one id anyway.
    let mut candidate = None;
    for _ in 0..20 {
        if let Some(process_log) = find_copilot_process_log(&session_root, started_at)
            && let Some(workspace_id) = extract_copilot_workspace_id(&process_log)
        {
            let has_events = copilot_events_path(&session_root, &workspace_id).exists();
            candidate = Some(workspace_id);
            if has_events {
                break;
            }
        }
        time::sleep(Duration::from_millis(500)).await;
    }
    let workspace_id = candidate?;
    let _ = append_session_log(
        &log_path,
        &format!(
            "external_session_id={workspace_id}\nexternal_session_log={}\n",
            copilot_events_path(&session_root, &workspace_id).display()
        ),
    );
    Some(workspace_id)
}

fn copilot_events_path(session_root: &Path, workspace_id: &str) -> PathBuf {
    session_root
        .join(".copilot/session-state")
        .join(workspace_id)
        .join("events.jsonl")
}

fn find_codex_session(
    session_root: &Path,
    started_at: SystemTime,
    project: Option<&str>,
) -> Option<PathBuf> {
    let sessions_base = session_root.join(".codex/sessions");
    let mut matches: Vec<(SystemTime, PathBuf)> = Vec::new();

    let years = std::fs::read_dir(&sessions_base).ok()?;
    for year in years.flatten() {
        for month in std::fs::read_dir(year.path())
            .ok()
            .into_iter()
            .flatten()
            .flatten()
        {
            for day in std::fs::read_dir(month.path())
                .ok()
                .into_iter()
                .flatten()
                .flatten()
            {
                for file in std::fs::read_dir(day.path())
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    let path = file.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                        continue;
                    }
                    let Ok(meta) = file.metadata() else { continue };
                    let Ok(modified) = meta.modified() else {
                        continue;
                    };
                    if modified < started_at {
                        continue;
                    }
                    if let Some(project) = project
                        && let Ok(content) = std::fs::read_to_string(&path)
                        && let Some(first_line) = content.lines().next()
                        && let Ok(event) = serde_json::from_str::<serde_json::Value>(first_line)
                    {
                        let cwd = event["payload"]["cwd"].as_str().unwrap_or_default();
                        if !cwd.starts_with(project) && cwd != project {
                            continue;
                        }
                    }
                    matches.push((modified, path));
                }
            }
        }
    }

    matches.sort_by_key(|item| std::cmp::Reverse(item.0));
    matches.into_iter().map(|(_, p)| p).next()
}

fn extract_codex_session_id(path: &Path) -> Option<String> {
    // Filename stem: "rollout-YYYY-MM-DDTHH-MM-SS-<uuid>" where uuid is 36 chars.
    let stem = path.file_stem()?.to_str()?;
    if stem.len() >= 36 {
        Some(stem[stem.len() - 36..].to_owned())
    } else {
        None
    }
}

async fn record_codex_external_session(
    session_root: PathBuf,
    log_path: String,
    started_at: SystemTime,
    project: Option<String>,
) -> Option<String> {
    for _ in 0..20 {
        if let Some(session_path) =
            find_codex_session(&session_root, started_at, project.as_deref())
        {
            let session_id =
                extract_codex_session_id(&session_path).unwrap_or_else(|| "unknown".to_owned());
            let _ = append_session_log(
                &log_path,
                &format!(
                    "external_session_id={session_id}\nexternal_session_log={}\n",
                    session_path.display()
                ),
            );
            return Some(session_id);
        }
        time::sleep(Duration::from_millis(500)).await;
    }
    None
}

/// Bound on how much of a failed agent's stdout/stderr goes into the `bail!`
/// message below — the full text is already written to the session log; the
/// failure message only needs enough of the tail to diagnose the failure from
/// a sandbox that has no other access to that log (see #1017).
const MAX_FAILURE_OUTPUT_BYTES: usize = 4096;

/// Tail-truncate captured stdout/stderr for inclusion in a failure message,
/// trimming at a UTF-8 char boundary so `String::from_utf8_lossy` output isn't
/// mangled mid-character.
fn tail_for_failure_message(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.is_empty() {
        return String::new();
    }
    if text.len() <= MAX_FAILURE_OUTPUT_BYTES {
        return text.to_owned();
    }
    let min_start = text.len() - MAX_FAILURE_OUTPUT_BYTES;
    let start = (min_start..=text.len())
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(text.len());
    format!(
        "... (truncated, {} bytes total, showing last {}) ...\n{}",
        text.len(),
        MAX_FAILURE_OUTPUT_BYTES,
        &text[start..]
    )
}

async fn collect_stream<R>(
    mut stream: R,
    log_path: Option<String>,
    label: &'static str,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut output = Vec::new();
    let mut buffer = [0_u8; 8192];
    let mut wrote_header = false;

    loop {
        let bytes_read = stream
            .read(&mut buffer)
            .await
            .with_context(|| format!("failed to read agent {label}"))?;
        if bytes_read == 0 {
            break;
        }

        output.extend_from_slice(&buffer[..bytes_read]);
        if let Some(log_path) = log_path.as_deref() {
            if !wrote_header {
                let _ = append_session_log(log_path, &format!("\n{label}:\n"));
                wrote_header = true;
            }
            let _ = append_session_log(log_path, &String::from_utf8_lossy(&buffer[..bytes_read]));
        }
    }

    Ok(output)
}

async fn collect_stream_tee<R>(
    mut stream: R,
    log_path: Option<String>,
    label: &'static str,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    use std::io::Write as _;

    let mut output = Vec::new();
    let mut buffer = [0_u8; 8192];
    let mut wrote_header = false;

    loop {
        let bytes_read = stream
            .read(&mut buffer)
            .await
            .with_context(|| format!("failed to read agent {label}"))?;
        if bytes_read == 0 {
            break;
        }

        let chunk = &buffer[..bytes_read];
        output.extend_from_slice(chunk);

        let _ = std::io::stdout().write_all(chunk);
        let _ = std::io::stdout().flush();

        if let Some(log_path) = log_path.as_deref() {
            if !wrote_header {
                let _ = append_session_log(log_path, &format!("\n{label}:\n"));
                wrote_header = true;
            }
            let _ = append_session_log(log_path, &String::from_utf8_lossy(chunk));
        }
    }

    Ok(output)
}

fn load_project_instructions(project: &str) -> String {
    let files = ["CLAUDE.md", "AGENTS.md", "copilot-instructions.md"];
    let sections: Vec<String> = files
        .iter()
        .filter_map(|name| {
            let path = std::path::Path::new(project).join(name);
            let content = std::fs::read_to_string(&path).ok()?;
            if content.trim().is_empty() {
                return None;
            }
            Some(format!("### {name}\n{content}"))
        })
        .collect();
    sections.join("\n\n")
}

fn build_prompt(request: &AgentRunRequest) -> String {
    let project_instructions = request
        .frontmatter
        .project
        .as_deref()
        .map(load_project_instructions)
        .unwrap_or_default();

    let role_section = request
        .role_instructions
        .as_deref()
        .map(|instr| format!("\n## Role\n\n{instr}\n"))
        .unwrap_or_default();

    let instructions_section = if project_instructions.is_empty() {
        String::new()
    } else {
        format!("\n## Project instructions\n\n{project_instructions}\n")
    };

    let plan_section = request
        .frontmatter
        .plan
        .as_deref()
        .and_then(|plan_path| std::fs::read_to_string(plan_path).ok())
        .map(|content| format!("\n## Task plan\n\n{content}\n"))
        .unwrap_or_default();
    let orchestration_section = request
        .orchestration_socket_path
        .as_deref()
        .map(|socket| {
            format!(
                "\n## Nested orchestration MCP\n\nA host-gated MCP broker is available at Unix socket `{socket}`. Speak newline-delimited JSON-RPC over that socket; `tools/list` advertises the available tools. The only launch capability is `run_subtask`, which runs an EXISTING task by id; to start new work, first file it with `create_task` (never re-describe an existing task into a new one), and denials are hard errors. The broker also exposes task control-plane tools — `list_tasks`, `get_task`, `create_task`, and `set_task_status` — scoped to your own project; use `list_tasks` (or `.varda/tasks/*.md` in the workspace) to discover work, since there is no GitHub egress and no `varda` CLI inside this box, and call `set_task_status` on your OWN task id once you finish (running -> done/needs_user/failed only; review -> done is a human-only gate). If you are the root/orchestrator of this run, you may also call `set_task_status` on any task in your project, not just your own — an ordinary spawned worker stays self-only.\n"
            )
        })
        .unwrap_or_default();

    format!(
        r#"{instructions}{role_section}{instructions_section}{plan_section}{orchestration_section}
Agent: {agent}
Task path: {task_path}
Task frontmatter:
{frontmatter}

Task markdown:
{body}
"#,
        instructions = if request.interactive {
            build_interactive_instructions()
        } else if request.interpret {
            build_interpretation_instructions()
        } else if request.frontmatter.bounds.bare_result {
            build_bare_result_instructions(request.timeout)
        } else {
            build_agent_instructions(request.timeout)
        },
        agent = request.agent_name,
        task_path = request.task_path,
        frontmatter = serde_yaml::to_string(&request.frontmatter.sanitized_for_prompt())
            .unwrap_or_else(|_| "<frontmatter serialization failed>".to_owned()),
        body = request.body,
    )
}

fn build_planning_prompt(request: &AgentRunRequest) -> String {
    let project_instructions = request
        .frontmatter
        .project
        .as_deref()
        .map(load_project_instructions)
        .unwrap_or_default();

    let instructions_section = if project_instructions.is_empty() {
        String::new()
    } else {
        format!("\n## Project instructions\n\n{project_instructions}\n")
    };

    format!(
        r#"{instructions}{instructions_section}
Agent: {agent}
Task path: {task_path}
Task frontmatter:
{frontmatter}

Task markdown:
{body}
"#,
        instructions = build_planning_instructions(request.timeout),
        agent = request.agent_name,
        task_path = request.task_path,
        frontmatter = serde_yaml::to_string(&request.frontmatter.sanitized_for_prompt())
            .unwrap_or_else(|_| "<frontmatter serialization failed>".to_owned()),
        body = request.body,
    )
}

fn args_for_request(args: &[String], request: &AgentRunRequest) -> Vec<String> {
    let Some(project) = request.frontmatter.project.as_deref() else {
        return args
            .iter()
            .map(|arg| expand_request_value(arg, request))
            .collect();
    };

    let mut resolved = Vec::with_capacity(args.len());
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        resolved.push(expand_arg(arg, request, project));

        if arg == "--cd"
            && let Some(value) = args.get(index + 1)
        {
            resolved.push(if value == "." {
                project.to_owned()
            } else {
                expand_arg(value, request, project)
            });
            index += 2;
            continue;
        }

        index += 1;
    }

    resolved
}

fn expand_arg(arg: &str, request: &AgentRunRequest, project: &str) -> String {
    expand_varda_project(arg)
        .replace("{project}", project)
        .replace("{task}", &request.task_path)
}

/// Commands recorded before `build_resume_command` expanded them still carry
/// the config-injected `{varda_project}`/`{varda_home}` placeholders; expand them
/// here so the sandbox drop pass can match the host paths and the agent never
/// sees a literal `--add-dir {varda_project}`.
fn resume_args_for_command(command: &str, resume_command: &str) -> Vec<String> {
    let resume_command = expand_varda_project(resume_command);
    if command == "sh" || command.ends_with("/sh") {
        vec!["-c".to_owned(), resume_command]
    } else {
        vec![resume_command]
    }
}

#[cfg(unix)]
fn protect_interpreter_from_terminal_sigint(
    command_builder: &mut Command,
    request: &AgentRunRequest,
) {
    if request.interpret {
        command_builder.process_group(0);
    }
}

#[cfg(not(unix))]
fn protect_interpreter_from_terminal_sigint(
    _command_builder: &mut Command,
    _request: &AgentRunRequest,
) {
}

fn expand_request_value(value: &str, request: &AgentRunRequest) -> String {
    let Some(project) = request.frontmatter.project.as_deref() else {
        return expand_varda_project(value).replace("{task}", &request.task_path);
    };
    expand_arg(value, request, project)
}

fn expand_varda_project(value: &str) -> String {
    value
        .replace("{varda_project}", env!("CARGO_MANIFEST_DIR"))
        .replace("{varda_home}", &default_varda_home())
}

/// Drop a `--add-dir {varda_project}`/`--add-dir {varda_home}` flag injected
/// at config-load time (`add_varda_project_dir_to_default_agents` in
/// `config.rs`) when the expanded HOST path is not reachable inside THIS
/// session's guest — that injection runs before the sandbox is known, so it
/// cannot make this call itself. `mount_targets` is
/// `session.mount_targets()`'s `Some(..)` payload; callers must skip this
/// entirely when that is `None` (unrestricted — e.g. `local`).
///
/// Handles both the argv-pair form (`["--add-dir", path]`, from `claude`/
/// `codex` agents) and the shell-embedded form (`sh -c "copilot ... --add-dir
/// path ..."`, from `copilot`-wrapping agents). Dropping is silent: varda
/// injected these flags itself, so an unmounted one is expected (every vadb
/// box), not a narrowing of what the user configured. Returns the dropped
/// paths for tests.
fn drop_unreachable_varda_add_dirs(
    spec: &mut CommandSpec,
    mount_targets: &[PathBuf],
) -> Vec<String> {
    let mut candidates = vec![env!("CARGO_MANIFEST_DIR").to_owned(), default_varda_home()];
    // Resume commands captured before placeholders were kept carry the source dir
    // of whichever varda build recorded them (e.g. a worktree build); drop those too.
    for path in stale_varda_checkout_add_dirs(spec) {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    }
    let mut dropped = Vec::new();

    for path in candidates {
        let reachable = mount_targets
            .iter()
            .any(|target| Path::new(&path).starts_with(target));
        if reachable {
            continue;
        }

        let mut removed_any = false;

        let mut index = 0;
        while index + 1 < spec.args.len() {
            if spec.args[index] == "--add-dir" && spec.args[index + 1] == path {
                spec.args.drain(index..index + 2);
                removed_any = true;
                continue;
            }
            index += 1;
        }

        // Plain substring replace would also match `path` as a PREFIX of a
        // longer, unrelated path (e.g. fragment " --add-dir /repo" matching
        // inside " --add-dir /repo/data"), corrupting that unrelated flag.
        // Only remove a match where `path` is immediately followed by
        // whitespace or end-of-string.
        let fragment = format!(" --add-dir {path}");
        for arg in spec.args.iter_mut() {
            let mut search_from = 0;
            while let Some(rel_pos) = arg[search_from..].find(&fragment) {
                let match_start = search_from + rel_pos;
                let match_end = match_start + fragment.len();
                let complete_match = arg[match_end..]
                    .chars()
                    .next()
                    .is_none_or(|c| c.is_whitespace());
                if complete_match {
                    arg.replace_range(match_start..match_end, "");
                    removed_any = true;
                    search_from = match_start;
                } else {
                    search_from = match_start + 1;
                }
            }
        }

        if removed_any {
            dropped.push(path);
        }
    }

    dropped
}

/// `--add-dir` values in `spec` (argv pairs or shell-embedded) that are a varda
/// source checkout on the host: a directory whose `Cargo.toml` declares the
/// `varda` package.
fn stale_varda_checkout_add_dirs(spec: &CommandSpec) -> Vec<String> {
    let mut values = Vec::new();
    for pair in spec.args.windows(2) {
        if pair[0] == "--add-dir" {
            values.push(pair[1].clone());
        }
    }
    for arg in &spec.args {
        let mut words = arg.split_whitespace();
        while let Some(word) = words.next() {
            if word == "--add-dir"
                && let Some(value) = words.next()
            {
                values.push(value.to_owned());
            }
        }
    }
    values.retain(|value| is_varda_checkout(Path::new(value)));
    values.sort();
    values.dedup();
    values
}

fn is_varda_checkout(path: &Path) -> bool {
    path.is_absolute()
        && std::fs::read_to_string(path.join("Cargo.toml")).is_ok_and(|manifest| {
            manifest
                .lines()
                .take_while(|line| !line.starts_with('[') || line.trim() == "[package]")
                .any(|line| line.trim().replace(' ', "") == "name=\"varda\"")
        })
}

/// Host `$HOME` as the session-store root for un-sandboxed (interactive) runs,
/// mirroring [`crate::sandbox::LocalSession::session_store_root`].
fn host_session_root() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

fn default_varda_home() -> String {
    if let Ok(home) = std::env::var("VARDA_HOME")
        && !home.trim().is_empty()
    {
        return home;
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_owned());
    std::path::Path::new(&home)
        .join(".varda")
        .display()
        .to_string()
}

fn env_for_request(
    env: &BTreeMap<String, String>,
    static_env: &BTreeMap<String, String>,
    request: &AgentRunRequest,
) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = env
        .iter()
        .map(|(key, value)| (key.clone(), expand_env_value(value, request)))
        .collect();
    out.extend(
        static_env
            .iter()
            .map(|(key, value)| (key.clone(), expand_env_value(value, request))),
    );
    out.remove(crate::notify::OUTBOX_ENV);
    if request.interactive && let Some(path) = request.notification_outbox.as_deref() {
        out.insert(crate::notify::OUTBOX_ENV.to_owned(), path.display().to_string());
    }
    // M8-transport: expose the per-session MCP broker to the sandboxed agent. A
    // `local`/`docker` guest reaches it through the bind-mounted Unix socket
    // (`VARDA_MCP_SOCKET`); an own-kernel microVM guest (microsandbox) cannot
    // `connect()` that socket and instead dials the host over TCP, so it gets
    // `VARDA_MCP_ADDR` (host:port) plus `VARDA_MCP_PORT` (the port alone).
    if let Some(socket) = request.orchestration_socket_path.as_deref() {
        out.insert("VARDA_MCP_SOCKET".to_owned(), socket.to_owned());
    }
    if let Some(addr) = request.orchestration_addr.as_deref() {
        out.insert("VARDA_MCP_ADDR".to_owned(), addr.to_owned());
        if let Some((_host, port)) = addr.rsplit_once(':') {
            out.insert("VARDA_MCP_PORT".to_owned(), port.to_owned());
        }
        // Guest-visible broker HOST ≠ the host bind address. `orchestration_addr`
        // is set only for a VM-backed TCP broker (`primitive_needs_tcp_broker`),
        // whose broker binds host loopback — which is NOT the guest's own loopback.
        // The guest bridge dials `host.microsandbox.internal:$VARDA_MCP_PORT`, so
        // advertise that name as the connect host (the port stays the real bound
        // ephemeral port from `VARDA_MCP_ADDR`).
        out.insert("VARDA_MCP_HOST".to_owned(), GUEST_BROKER_HOST.to_owned());
    }
    out
}

fn expand_env_value(value: &str, request: &AgentRunRequest) -> String {
    let expanded = expand_request_value(value, request);
    expand_leading_tilde(&expanded)
}

fn expand_leading_tilde(value: &str) -> String {
    if value == "~" {
        return std::env::var("HOME").unwrap_or_else(|_| value.to_owned());
    }
    if let Some(rest) = value.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return format!("{home}/{rest}");
    }
    value.to_owned()
}

fn find_claude_transcript(
    session_root: &Path,
    project: &str,
    varda_session_id: &str,
    started_at: SystemTime,
) -> Option<PathBuf> {
    let project_dir = claude_project_dir(session_root, project)?;
    let entries = std::fs::read_dir(project_dir).ok()?;
    let mut matches = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("jsonl") {
            continue;
        }

        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if modified < started_at {
            continue;
        }

        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        if content.contains(varda_session_id) {
            matches.push((modified, path));
        }
    }

    matches.sort_by_key(|item| std::cmp::Reverse(item.0));
    matches.into_iter().map(|(_, path)| path).next()
}

fn claude_project_dir(session_root: &Path, project: &str) -> Option<PathBuf> {
    Some(session_root.join(".claude/projects").join(claude_project_slug(project)))
}

/// The `projects/` subdirectory Claude Code files a session under: the cwd with
/// every non-alphanumeric character replaced by `-`, not only `/`
/// (`/Users/me/dev/my_app.v2` → `-Users-me-dev-my-app-v2`).
fn claude_project_slug(project: &str) -> String {
    project
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

pub(crate) fn append_session_log(path: &str, content: &str) -> Result<()> {
    use std::io::Write;

    let path = std::path::Path::new(path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create session log directory {}",
                parent.display()
            )
        })?;
    }

    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open session log {}", path.display()))?;
    file.write_all(content.as_bytes())
        .with_context(|| format!("failed to write session log {}", path.display()))?;
    Ok(())
}

fn set_terminal_title_for_agent(agent_name: &str) {
    if !std::io::stdout().is_terminal() {
        return;
    }

    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(terminal_title_sequence(agent_name).as_bytes());
    let _ = stdout.flush();
}

fn terminal_title_sequence(agent_name: &str) -> String {
    format!("\x1b]0;{}\x07", terminal_title(agent_name))
}

fn terminal_title(agent_name: &str) -> String {
    let agent_name = agent_name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let agent_name = agent_name.trim();
    if agent_name.is_empty() {
        "varda + agent".to_owned()
    } else {
        format!("varda + {agent_name}")
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use crate::task::{TaskFrontmatter, TaskStatus};

    use super::*;

    /// #784: a `--add-dir <host varda path>` unreachable in the guest (empty
    /// `mount_targets`) is stripped from an argv-pair form arg list, leaving
    /// unrelated args intact.
    #[test]
    fn claude_project_slug_replaces_every_non_alphanumeric_character() {
        assert_eq!(
            claude_project_slug("/Users/me/dev/my_app.v2"),
            "-Users-me-dev-my-app-v2"
        );
    }

    #[test]
    fn drop_unreachable_varda_add_dirs_strips_argv_pairs_when_not_mounted() {
        let varda_project = env!("CARGO_MANIFEST_DIR").to_owned();
        let mut spec = CommandSpec {
            program: "claude".to_owned(),
            args: vec![
                "-p".to_owned(),
                "--add-dir".to_owned(),
                varda_project.clone(),
                "--permission-mode".to_owned(),
                "acceptEdits".to_owned(),
            ],
            env: BTreeMap::new(),
            cwd: None,
        };
        let dropped = drop_unreachable_varda_add_dirs(&mut spec, &[]);
        assert!(dropped.contains(&varda_project));
        assert_eq!(
            spec.args,
            vec!["-p".to_owned(), "--permission-mode".to_owned(), "acceptEdits".to_owned()]
        );
    }

    /// #784: when the varda project dir IS mounted into the guest (its path is
    /// a `mount_targets` entry), the flag must survive unchanged.
    #[test]
    fn drop_unreachable_varda_add_dirs_keeps_mounted_path() {
        let varda_project = env!("CARGO_MANIFEST_DIR").to_owned();
        let mut spec = CommandSpec {
            program: "claude".to_owned(),
            args: vec!["--add-dir".to_owned(), varda_project.clone()],
            env: BTreeMap::new(),
            cwd: None,
        };
        let dropped =
            drop_unreachable_varda_add_dirs(&mut spec, &[PathBuf::from(&varda_project)]);
        assert!(dropped.is_empty());
        assert_eq!(spec.args, vec!["--add-dir".to_owned(), varda_project]);
    }

    /// #784: the shell-embedded form (`sh -c "copilot ... --add-dir <path> ..."`,
    /// produced by `add_varda_dirs_to_shell_arg` in config.rs) must also be
    /// stripped when the path is not guest-reachable, leaving the rest of the
    /// shell command string intact.
    #[test]
    fn drop_unreachable_varda_add_dirs_strips_shell_embedded_form() {
        let varda_project = env!("CARGO_MANIFEST_DIR").to_owned();
        let varda_home = default_varda_home();
        let mut spec = CommandSpec {
            program: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                format!(
                    "copilot -p \"$(cat $VARDA_PROMPT_FILE)\" --allow-all-tools --add-dir {varda_project} --add-dir {varda_home}"
                ),
            ],
            env: BTreeMap::new(),
            cwd: None,
        };
        let dropped = drop_unreachable_varda_add_dirs(&mut spec, &[]);
        assert_eq!(dropped.len(), 2);
        assert_eq!(
            spec.args[1],
            "copilot -p \"$(cat $VARDA_PROMPT_FILE)\" --allow-all-tools"
        );
    }

    /// A stored resume command pinning another varda build's source dir (a
    /// worktree build) is stripped in a sandbox where that dir is not mounted;
    /// copilot otherwise exits 1 on the unknown `--add-dir` and the resume
    /// silently falls back to a fresh session.
    #[test]
    fn stale_varda_checkout_add_dir_is_dropped_in_sandbox() {
        let other_build =
            std::env::temp_dir().join(format!("varda-build-{}", std::process::id()));
        std::fs::create_dir_all(&other_build).unwrap();
        std::fs::write(
            other_build.join("Cargo.toml"),
            "[package]\nname = \"varda\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let other = other_build.display().to_string();
        let stored = format!(
            "exec copilot --resume='abc' --add-dir '/proj' --allow-all-tools --add-dir {other}"
        );
        let mut spec = CommandSpec {
            program: "sh".to_owned(),
            args: resume_args_for_command("sh", &stored),
            env: BTreeMap::new(),
            cwd: None,
        };
        let dropped = drop_unreachable_varda_add_dirs(&mut spec, &[PathBuf::from("/proj")]);
        std::fs::remove_dir_all(&other_build).unwrap();
        assert_eq!(dropped, vec![other]);
        assert_eq!(
            spec.args[1],
            "exec copilot --resume='abc' --add-dir '/proj' --allow-all-tools"
        );
    }

    #[test]
    fn expand_resume_template_keeps_varda_dir_placeholders() {
        let command = expand_resume_template(
            "copilot --resume={external_session_id} --add-dir {project} \
             --add-dir {varda_project} --add-dir {varda_home}",
            "abc",
            "/proj",
        );
        assert_eq!(
            command,
            "copilot --resume='abc' --add-dir '/proj' \
             --add-dir {varda_project} --add-dir {varda_home}"
        );
    }

    /// A resume command recorded with the config-injected placeholders still
    /// unexpanded (as every copilot/claude/codex resume was before the fix)
    /// must reach the guest with them expanded, so the drop pass strips them
    /// instead of copilot exiting on a literal `--add-dir {varda_project}`.
    #[test]
    fn stored_resume_command_placeholders_are_expanded_then_dropped_in_sandbox() {
        let stored = "exec copilot --resume='abc' --add-dir '/proj' --allow-all-tools \
                      --add-dir {varda_project} --add-dir {varda_home}";
        let mut spec = CommandSpec {
            program: "sh".to_owned(),
            args: resume_args_for_command("sh", stored),
            env: BTreeMap::new(),
            cwd: None,
        };
        assert!(!spec.args[1].contains("{varda_"));
        let dropped = drop_unreachable_varda_add_dirs(&mut spec, &[PathBuf::from("/proj")]);
        assert_eq!(dropped.len(), 2);
        assert_eq!(
            spec.args[1],
            "exec copilot --resume='abc' --add-dir '/proj' --allow-all-tools"
        );
    }

    /// #784 regression: an unreachable `--add-dir <varda_project>` must not be
    /// removed as a PREFIX match against a longer, unrelated
    /// `--add-dir <varda_project>/data` flag in the same shell string — only
    /// the complete, boundary-terminated occurrence is dropped, and the
    /// unrelated longer flag survives byte-for-byte.
    #[test]
    fn drop_unreachable_varda_add_dirs_does_not_corrupt_prefix_match() {
        let varda_project = env!("CARGO_MANIFEST_DIR").to_owned();
        let unrelated_longer_path = format!("{varda_project}/data");
        let mut spec = CommandSpec {
            program: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                format!(
                    "copilot -p \"$(cat $VARDA_PROMPT_FILE)\" --allow-all-tools --add-dir {varda_project} --add-dir {unrelated_longer_path}"
                ),
            ],
            env: BTreeMap::new(),
            cwd: None,
        };
        let dropped = drop_unreachable_varda_add_dirs(&mut spec, &[]);
        assert!(dropped.contains(&varda_project));
        assert_eq!(
            spec.args[1],
            format!(
                "copilot -p \"$(cat $VARDA_PROMPT_FILE)\" --allow-all-tools --add-dir {unrelated_longer_path}"
            )
        );
    }

    /// A sandbox session that records whether `teardown()` ran, so tests can
    /// assert the M10 leak fix fires on the cancel path without spinning docker.
    struct RecordingSession {
        torn_down: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait]
    impl SandboxSession for RecordingSession {
        fn wrap(&self, spec: CommandSpec, _mode: LaunchMode) -> Result<CommandSpec> {
            Ok(spec)
        }
        fn session_store_root(&self) -> Option<PathBuf> {
            None
        }
        async fn teardown(self: Box<Self>) -> Result<()> {
            self.torn_down
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// A completed run detaches teardown instead of waiting for provider cleanup.
    #[tokio::test]
    async fn teardown_guard_detaches_teardown_on_normal_exit() {
        let torn_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard = SessionTeardownGuard::new(Box::new(RecordingSession {
            torn_down: torn_down.clone(),
        }));
        guard.detach_teardown();
        drain_session_teardowns().await;
        assert!(
            torn_down.load(std::sync::atomic::Ordering::SeqCst),
            "normal exit must schedule sandbox teardown"
        );
    }

    /// LEAK FIX: when the future holding the guard is cancelled (dropped) before
    /// it can call `teardown()` inline — exactly what the idle/budget watchdog
    /// does — the guard's `Drop` still reclaims the sandbox. No `varda-sbx-*`
    /// container/volume is left behind on an idle-kill.
    #[tokio::test]
    async fn teardown_guard_runs_teardown_on_cancel() {
        let torn_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let torn_for_fut = torn_down.clone();
        let run = async move {
            let _guard = SessionTeardownGuard::new(Box::new(RecordingSession {
                torn_down: torn_for_fut,
            }));
            // Model an in-flight sandboxed run that never resolves; the watchdog
            // cancels it by dropping this future, so the inline teardown below is
            // never reached — only `Drop` can save us.
            std::future::pending::<()>().await;
            drop(_guard);
        };

        // Cancel the run the way `run_session_watched` does: the losing branch of
        // a `select!` is dropped in place.
        tokio::select! {
            _ = run => unreachable!("the pending run cannot complete"),
            _ = time::sleep(Duration::from_millis(20)) => {}
        }

        // The command-level drain guarantees a one-shot runtime cannot abort the
        // detached cleanup while exiting.
        drain_session_teardowns().await;
        assert!(
            torn_down.load(std::sync::atomic::Ordering::SeqCst),
            "a cancelled sandboxed run must still tear the session down (no varda-sbx-* leak)"
        );
    }

    #[tokio::test]
    async fn subprocess_client_sends_prompt_and_captures_recap() {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "cat".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("echo", &config);

        let result = client
            .run_task(AgentRunRequest {
                agent_name: "echo".to_owned(),
                role_instructions: None,
                task_path: "task.md".to_owned(),
                frontmatter: TaskFrontmatter {
                    bounds: crate::task::TaskBounds::default(),
                    id: None,
                    status: TaskStatus::Ready,
                    project: Some("/work/project".to_owned()),
                    mother_project: None,
                    assignee: Some("echo".to_owned()),
                    sandbox: None,
                    operator_secret_sandbox: None,
                    recap: None,
                    recaps: vec![],
                    plan: None,
                    agent_session_id: None,
                    agent_session_log: None,
                    agent_session_ids: vec![],
                    agent_session_logs: vec![],
                    agent_resume_commands: vec![],
                    allow_commands: vec![],
                    requires_user: false,
                    external: None,
                },
                body: "# Task\n\nDo it.".to_owned(),
                timeout: Duration::from_secs(600),
                session_id: "session-1".to_owned(),
                session_log_path: None,
                interactive: false,
                interpret: false,
                stream: false,
                resume_command: None,
                orchestration_socket_path: None,
                orchestration_addr: None,
                notification_outbox: None,
            })
            .await
            .expect("subprocess should echo prompt");

        assert!(result.recap.contains("You have at most 10 minutes"));
        assert!(result.recap.contains("Do it."));
        assert!(!result.requires_user);
    }

    #[tokio::test]
    async fn headless_continuation_executes_resume_command_not_fresh_agent() {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "false".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("resume-test", &config);
        let mut request = docker_request("/tmp", "resume-session");
        request.resume_command = Some(
            "printf '# Resumed\\n\\nresume command ran\\n\\nrequires_user: false\\n'".to_owned(),
        );

        let result = client
            .run_task(request)
            .await
            .expect("resume command should run instead of configured false command");
        assert!(result.recap.contains("resume command ran"));
    }

    #[tokio::test]
    async fn resume_hop_still_injects_allow_commands_settings() {
        // `command` is "claude" purely so the M12 `is_claude_backend` check fires;
        // the actual subprocess spawned is always "sh" on the resume path, so no
        // real `claude` binary is required for this test to run.
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("resume-settings-test", &config);
        let log_dir = std::env::temp_dir().join(format!(
            "varda-resume-settings-{}-{}",
            std::process::id(),
            line!()
        ));
        fs::create_dir_all(&log_dir).expect("log dir created");
        let log_path = log_dir.join("session.log");

        let mut request = docker_request("/tmp", "resume-settings-session");
        request.session_log_path = Some(log_path.display().to_string());
        request.frontmatter.allow_commands = vec!["msb".to_owned()];
        // `echo` prints every word on its command line, including any trailing
        // `--settings <path>` this test expects M12 to append to the resume string.
        request.resume_command = Some("echo requires_user: false".to_owned());

        let result = client
            .run_task(request)
            .await
            .expect("resume hop with allow_commands should still run");

        assert!(
            result.recap.contains("--settings"),
            "the resumed invocation must still receive the injected --settings flag: {}",
            result.recap
        );

        let log_contents = fs::read_to_string(&log_path).expect("session log readable");
        assert!(
            log_contents.contains("run_settings="),
            "settings injection must still be logged on a resume hop: {log_contents}"
        );
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resume_hop_settings_path_containing_a_space_stays_one_argument() {
        // The run-scoped settings file is derived from `session_log_path`, which is
        // ultimately rooted under VARDA_HOME or the project path — both of which can
        // legitimately contain spaces (e.g. a macOS home directory like
        // "/Users/John Doe/..."). If that path is spliced unquoted into the resume
        // string handed to `sh -c`, it gets word-split instead of reaching `claude`
        // as a single `--settings` argument.
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("resume-settings-space-test", &config);
        let log_dir = std::env::temp_dir().join(format!(
            "varda-resume-settings-space test-{}-{}",
            std::process::id(),
            line!()
        ));
        fs::create_dir_all(&log_dir).expect("log dir created");
        let log_path = log_dir.join("session.log");

        let mut request = docker_request("/tmp", "resume-settings-space-session");
        request.session_log_path = Some(log_path.display().to_string());
        request.frontmatter.allow_commands = vec!["msb".to_owned()];
        // `printf '[%s]'` echoes each word it receives wrapped in brackets, so a
        // settings path that got word-split (the bug) shows up as multiple bracketed
        // segments instead of one.
        request.resume_command = Some("printf '[%s]' requires_user: false".to_owned());

        let result = client
            .run_task(request)
            .await
            .expect("resume hop with a space-containing settings path should still run");

        let settings_path = crate::capability::run_settings_path(&log_path);
        let expected = format!("[{}]", settings_path.display());
        assert!(
            result.recap.contains(&expected),
            "the space-containing settings path must arrive as ONE argument: {}",
            result.recap
        );
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[tokio::test]
    async fn resume_hop_session_log_redacts_the_raw_resume_command() {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "false".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("resume-redact-test", &config);
        let log_dir = std::env::temp_dir().join(format!(
            "varda-resume-redact-{}-{}",
            std::process::id(),
            line!()
        ));
        fs::create_dir_all(&log_dir).expect("log dir created");
        let log_path = log_dir.join("session.log");

        let mut request = docker_request("/tmp", "resume-redact-session");
        request.session_log_path = Some(log_path.display().to_string());
        request.resume_command = Some(
            "printf 'requires_user: false\\n' # OPERATOR STEERING INPUT: secret inbox text"
                .to_owned(),
        );

        let _ = client
            .run_task(request)
            .await
            .expect("resume command should run");

        let log_contents = fs::read_to_string(&log_path).expect("session log readable");
        assert!(
            !log_contents.contains("OPERATOR STEERING INPUT"),
            "raw resume command (with operator inbox content) must not leak into the \
             session log: {log_contents}"
        );
        assert!(
            log_contents.contains("<redacted: resume command containing operator input>"),
            "session log should record that the resume args were redacted: {log_contents}"
        );
        let _ = fs::remove_dir_all(&log_dir);
    }

    fn docker_request(project: &str, session_id: &str) -> AgentRunRequest {
        AgentRunRequest {
            agent_name: "shell".to_owned(),
            role_instructions: None,
            task_path: "task.md".to_owned(),
            frontmatter: TaskFrontmatter {
                bounds: crate::task::TaskBounds::default(),
                id: None,
                status: TaskStatus::Ready,
                project: Some(project.to_owned()),
                mother_project: None,
                assignee: Some("shell".to_owned()),
                sandbox: None,
                operator_secret_sandbox: None,
                recap: None,
                recaps: vec![],
                plan: None,
                agent_session_id: None,
                agent_session_log: None,
                agent_session_ids: vec![],
                agent_session_logs: vec![],
                agent_resume_commands: vec![],
                allow_commands: vec![],
                requires_user: false,
                external: None,
            },
            body: "# Task\n\nDo it.".to_owned(),
            timeout: Duration::from_secs(600),
            session_id: session_id.to_owned(),
            session_log_path: None,
            interactive: false,
            interpret: false,
            stream: false,
            resume_command: None,
            orchestration_socket_path: None,
            orchestration_addr: None,
            notification_outbox: None,
        }
    }

    fn docker_client(command: &str, args: &[&str]) -> AcpSubprocessClient {
        docker_client_cfg(command, args, vec![], vec![])
    }

    fn docker_client_cfg(
        command: &str,
        args: &[&str],
        mounts: Vec<String>,
        egress: Vec<String>,
    ) -> AcpSubprocessClient {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: command.to_owned(),
            args: args.iter().map(|a| a.to_string()).collect(),
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let sandbox_config = crate::config::SandboxConfig {
            image: Some("busybox:latest".to_owned()),
            mounts,
            egress,
            ..Default::default()
        };
        let merged = crate::sandbox::merge_mount_origins(&sandbox_config.mounts, &[], &[]);
        let provider = std::sync::Arc::new(
            crate::sandbox::DockerProvider::from_config("docker", &sandbox_config, merged)
                .expect("docker provider"),
        );
        AcpSubprocessClient::with_sandbox("shell", &config, provider)
    }

    /// Like [`docker_client_cfg`] but runs the given `image` under PROXY egress mode
    /// (`egress_mode = "proxy"`): the box is confined to the internal network and
    /// reaches `egress` hosts only via the forward-proxy sidecar.
    fn docker_client_proxy(
        command: &str,
        args: &[&str],
        image: &str,
        egress: Vec<String>,
    ) -> AcpSubprocessClient {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: command.to_owned(),
            args: args.iter().map(|a| a.to_string()).collect(),
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let sandbox_config = crate::config::SandboxConfig {
            image: Some(image.to_owned()),
            egress,
            egress_mode: crate::config::EgressMode::Proxy,
            ..Default::default()
        };
        let provider = std::sync::Arc::new(
            crate::sandbox::DockerProvider::from_config("docker", &sandbox_config, Vec::new())
                .expect("docker provider"),
        );
        AcpSubprocessClient::with_sandbox("shell", &config, provider)
    }

    /// #536 exit criterion (msb-parity for docker): with the forward-proxy egress
    /// mode, an allow-listed host is REACHABLE through the proxy while any other host
    /// is genuinely UNROUTABLE (not merely DNS-broken) — and it works with a client
    /// that does its own DNS. `curl` exits 0 on any HTTP response (a 401 counts as
    /// reached); a denied host fails the CONNECT at the proxy (non-zero).
    ///
    /// Requires a docker daemon, outbound network, and an image with `sh` + `curl`
    /// (default `alpine/curl`) plus the tinyproxy proxy image to be pullable. Run
    /// with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a running docker daemon, outbound network, and pullable proxy/curl images"]
    async fn docker_agent_proxy_egress_enforces_allow_list() {
        let client = docker_client_proxy(
            "sh",
            &[
                "-c",
                "if curl -sS -o /dev/null -m 12 https://api.anthropic.com/; then echo ALLOWED_REACHED; else echo ALLOWED_UNREACHABLE; fi; \
                 if curl -sS -o /dev/null -m 12 https://github.com/; then echo BLOCKED_REACHED; else echo BLOCKED_DENIED; fi; \
                 echo; echo 'requires_user: false'",
            ],
            "alpine/curl:latest",
            vec!["api.anthropic.com".to_owned()],
        );
        let result = client
            .run_task(docker_request("/tmp", "docker-proxy-egress"))
            .await
            .expect("docker agent should run the proxy egress probe");
        assert!(
            result.recap.contains("ALLOWED_REACHED"),
            "allow-listed host must be reachable via the proxy; recap was: {}",
            result.recap
        );
        assert!(
            result.recap.contains("BLOCKED_DENIED") && !result.recap.contains("BLOCKED_REACHED"),
            "non-allow-listed host must be unroutable; recap was: {}",
            result.recap
        );
    }

    #[test]
    fn env_for_request_merges_static_env_after_agent_env_and_expands_values() {
        let mut agent_env = BTreeMap::new();
        agent_env.insert("SHARED".to_owned(), "agent".to_owned());
        agent_env.insert("AGENT_ONLY".to_owned(), "{project}/agent".to_owned());
        let mut static_env = BTreeMap::new();
        static_env.insert("SHARED".to_owned(), "static".to_owned());
        static_env.insert("GCLOUD_PROJECT".to_owned(), "healthy-silo-31898".to_owned());
        static_env.insert("PROJECT_PATH".to_owned(), "{project}".to_owned());
        static_env.insert("CACHE_DIR".to_owned(), "~/cache".to_owned());

        let env = env_for_request(
            &agent_env,
            &static_env,
            &docker_request("/srv/app", "env-unit"),
        );

        assert_eq!(env["SHARED"], "static");
        assert_eq!(env["AGENT_ONLY"], "/srv/app/agent");
        assert_eq!(env["GCLOUD_PROJECT"], "healthy-silo-31898");
        assert_eq!(env["PROJECT_PATH"], "/srv/app");
        if let Ok(home) = std::env::var("HOME") {
            assert_eq!(env["CACHE_DIR"], format!("{home}/cache"));
        }
    }

    #[test]
    fn env_for_request_exports_socket_for_interactive_and_omits_it_without_socket() {
        // 461d: the interactive resident is env-wired exactly like a batch orchestrated
        // run — an `orchestration_socket_path` (regardless of `interactive`) exports
        // `VARDA_MCP_SOCKET`; a request without one carries no such key (non-regression).
        let mut interactive = docker_request("/srv/app", "interactive-broker");
        interactive.interactive = true;
        interactive.orchestration_socket_path = Some("/srv/app/.varda-mcp/root.sock".to_owned());
        let with_socket = env_for_request(&BTreeMap::new(), &BTreeMap::new(), &interactive);
        assert_eq!(
            with_socket["VARDA_MCP_SOCKET"],
            "/srv/app/.varda-mcp/root.sock"
        );

        let mut plain = docker_request("/srv/app", "no-broker");
        plain.interactive = true;
        assert_eq!(plain.orchestration_socket_path, None);
        let without_socket = env_for_request(&BTreeMap::new(), &BTreeMap::new(), &plain);
        assert!(!without_socket.contains_key("VARDA_MCP_SOCKET"));
    }

    #[test]
    fn env_for_request_exports_tcp_addr_for_vm_backed_broker() {
        // #541: an own-kernel microVM guest gets the TCP broker address as
        // `VARDA_MCP_ADDR` (host:port) plus `VARDA_MCP_PORT` (the port alone), and
        // no `VARDA_MCP_SOCKET` (the two transports are mutually exclusive).
        let mut vm = docker_request("/srv/app", "vm-broker");
        vm.interactive = true;
        vm.orchestration_addr = Some("172.16.0.177:54321".to_owned());
        let env = env_for_request(&BTreeMap::new(), &BTreeMap::new(), &vm);
        assert_eq!(env["VARDA_MCP_ADDR"], "172.16.0.177:54321");
        assert_eq!(env["VARDA_MCP_PORT"], "54321");
        assert!(!env.contains_key("VARDA_MCP_SOCKET"));
    }

    #[test]
    fn env_for_request_advertises_host_microsandbox_internal_for_vm_broker() {
        // #546 last-mile: the guest connect HOST must be `host.microsandbox.internal`
        // (which resolves to the HOST from inside the guest), NOT a loopback host —
        // the broker binds host loopback, but the guest's own loopback is not the
        // host. The port stays the real bound ephemeral port from `VARDA_MCP_ADDR`.
        let mut vm = docker_request("/srv/app", "vm-broker-host");
        vm.orchestration_addr = Some("127.0.0.1:54321".to_owned());
        let env = env_for_request(&BTreeMap::new(), &BTreeMap::new(), &vm);
        assert_eq!(env["VARDA_MCP_HOST"], "host.microsandbox.internal");
        assert_eq!(env["VARDA_MCP_PORT"], "54321");
        assert_ne!(env["VARDA_MCP_HOST"], "127.0.0.1");

        // A `local`/`docker` guest (socket transport) gets no `VARDA_MCP_HOST`.
        let mut sock = docker_request("/srv/app", "sock-broker");
        sock.orchestration_socket_path = Some("/srv/app/.varda-mcp/root.sock".to_owned());
        let sock_env = env_for_request(&BTreeMap::new(), &BTreeMap::new(), &sock);
        assert!(!sock_env.contains_key("VARDA_MCP_HOST"));
    }

    /// M5: build a sandbox image from `testdata/Dockerfile.rust` (a trivial
    /// `FROM busybox` — installs nothing heavy) and run a shell agent under it,
    /// asserting the recap is parsed. Proves the `build` knob is honoured end to
    /// end. Requires a running docker daemon; run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a running docker daemon"]
    async fn docker_build_sandbox_returns_parsed_recap() {
        let dockerfile = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/Dockerfile.rust");
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "cat".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let provider = std::sync::Arc::new(
            crate::sandbox::DockerProvider::from_config(
                "built",
                &crate::config::SandboxConfig {
                    build: Some(dockerfile.to_owned()),
                    ..Default::default()
                },
                Vec::new(),
            )
            .expect("docker provider from build config"),
        );
        let client = AcpSubprocessClient::with_sandbox("shell", &config, provider);
        let result = client
            .run_task(docker_request("/tmp", "docker-build-recap"))
            .await
            .expect("built docker agent should return a recap");
        assert!(result.recap.contains("Do it."));
        assert!(!result.requires_user);
    }

    /// Integration: a trivial shell agent under `sandbox="docker"` returns a
    /// parsed recap. Requires a running docker daemon and network to pull
    /// `busybox`. Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a running docker daemon"]
    async fn docker_agent_returns_parsed_recap() {
        // `cat` echoes the prompt (delivered on stdin) straight back as the recap.
        let client = docker_client("cat", &[]);
        let result = client
            .run_task(docker_request("/tmp", "docker-recap"))
            .await
            .expect("docker agent should return a recap");
        assert!(result.recap.contains("Do it."));
        assert!(!result.requires_user);
    }

    /// Security assertion (the point of M1, preserved through M3): the agent
    /// container mounts only the project and a dedicated per-session HOME — never
    /// the host's real `$HOME` — so it CANNOT read the host's `~/.aws`. M3 sets
    /// the container `HOME` to the session store, so `$HOME/.aws` would only test
    /// that empty dir; probe the host's *absolute* `~/.aws` path instead to prove
    /// the real credential dir is not mounted. Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a running docker daemon"]
    async fn docker_agent_cannot_read_host_aws_credentials() {
        // Absolute host credential path; must not be visible from inside.
        let host_aws = host_session_root().join(".aws");
        let host_aws = host_aws.display();
        // Probe for the host ~/.aws inside the container; print a sentinel + recap.
        let probe = format!(
            "if [ -e \"{host_aws}\" ]; then echo AWS_VISIBLE; else echo AWS_HIDDEN; fi; \
             echo; echo 'requires_user: false'"
        );
        let client = docker_client("sh", &["-c", probe.as_str()]);
        let result = client
            .run_task(docker_request("/tmp", "docker-aws"))
            .await
            .expect("docker agent should run the probe");
        assert!(
            result.recap.contains("AWS_HIDDEN"),
            "host ~/.aws must not be visible inside the sandbox; recap was: {}",
            result.recap
        );
        assert!(!result.recap.contains("AWS_VISIBLE"));
    }

    /// M2 egress exit criterion: with no allow-list the container is fully
    /// offline, so a DNS lookup of any external host must fail. Run with
    /// `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a running docker daemon"]
    async fn docker_agent_default_deny_blocks_egress() {
        // busybox `nslookup` fails (non-zero / no answer) with --network none.
        let client = docker_client(
            "sh",
            &[
                "-c",
                "if nslookup example.com >/dev/null 2>&1; then echo NET_OPEN; else echo NET_BLOCKED; fi; \
                 echo; echo 'requires_user: false'",
            ],
        );
        let result = client
            .run_task(docker_request("/tmp", "docker-egress-deny"))
            .await
            .expect("docker agent should run the egress probe");
        assert!(
            result.recap.contains("NET_BLOCKED"),
            "default-deny must block egress; recap was: {}",
            result.recap
        );
        assert!(!result.recap.contains("NET_OPEN"));
    }

    /// M2 egress exit criterion: an allow-listed host resolves (pinned) while a
    /// non-allow-listed host does not. Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a running docker daemon and outbound DNS on the host"]
    async fn docker_agent_egress_allow_list_pins_only_listed_hosts() {
        let client = docker_client_cfg(
            "sh",
            &[
                "-c",
                // The allow-listed host is pinned into /etc/hosts via `--add-host`;
                // the other is absent because ambient DNS is disabled and it was
                // never pinned. We assert on the pin directly (grep is a busybox
                // builtin; `getent` is not, and `nslookup` bypasses /etc/hosts).
                "if grep -qw example.com /etc/hosts; then echo ALLOWED_OK; else echo ALLOWED_FAIL; fi; \
                 if grep -qw blocked.invalid /etc/hosts; then echo BLOCKED_OPEN; else echo BLOCKED_DENIED; fi; \
                 echo; echo 'requires_user: false'",
            ],
            vec![],
            vec!["example.com".to_owned()],
        );
        let result = client
            .run_task(docker_request("/tmp", "docker-egress-allow"))
            .await
            .expect("docker agent should run the allow-list probe");
        assert!(
            result.recap.contains("ALLOWED_OK"),
            "allow-listed host must be reachable; recap was: {}",
            result.recap
        );
        assert!(
            result.recap.contains("BLOCKED_DENIED"),
            "non-allow-listed host must be unreachable; recap was: {}",
            result.recap
        );
    }

    /// M15 static-env exit criterion: a static env map merged before wrapping is
    /// visible in the guest as a regular container env var. Run with
    /// `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a running docker daemon"]
    async fn docker_agent_static_env_visible_in_guest() {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf 'GCLOUD_PROJECT=%s\\n\\nrequires_user: false\\n' \"$GCLOUD_PROJECT\""
                    .to_owned(),
            ],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let sandbox_config = crate::config::SandboxConfig {
            image: Some("busybox:latest".to_owned()),
            ..Default::default()
        };
        let provider = std::sync::Arc::new(
            crate::sandbox::DockerProvider::from_config("docker", &sandbox_config, Vec::new())
                .expect("docker provider"),
        );
        let client = AcpSubprocessClient::with_sandbox_env(
            "shell",
            &config,
            provider,
            BTreeMap::from([("GCLOUD_PROJECT".to_owned(), "healthy-silo-31898".to_owned())]),
        );
        let result = client
            .run_task(docker_request("/tmp", "docker-static-env"))
            .await
            .expect("docker agent should receive static env");
        assert!(result.recap.contains("GCLOUD_PROJECT=healthy-silo-31898"));
    }

    /// Build a client whose interactive launch runs a REAL coding agent inside the
    /// sandbox, reading the task from the staged `VARDA_PROMPT_FILE` — exactly the
    /// M13b default-config shape (`sh -c '<agent> "$(cat $VARDA_PROMPT_FILE)" …'`).
    /// `command` stays the bare agent name so external-session capture (M13a) keys
    /// off the right transcript store. Caller supplies an image that has the agent
    /// installed + authenticated via injected identity.
    #[cfg(test)]
    fn interactive_agent_client(
        command: &str,
        interactive_shell: &str,
        image: &str,
    ) -> AcpSubprocessClient {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: command.to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: Some("sh".to_owned()),
            interactive_args: Some(vec!["-c".to_owned(), interactive_shell.to_owned()]),
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let sandbox_config = crate::config::SandboxConfig {
            image: Some(image.to_owned()),
            ..Default::default()
        };
        let merged = crate::sandbox::merge_mount_origins(&sandbox_config.mounts, &[], &[]);
        let provider = std::sync::Arc::new(
            crate::sandbox::DockerProvider::from_config("docker", &sandbox_config, merged)
                .expect("docker provider"),
        );
        AcpSubprocessClient::with_sandbox(command, &config, provider)
    }

    /// M13b live smoke — a REAL interactive agent session inside docker. These are
    /// `#[ignore]`d because they need (1) a real TTY on stdin — `cargo test`
    /// provides none, so run them from a terminal: `cargo test -- --ignored
    /// --nocapture`; (2) a running docker daemon; and (3) an image with the agent
    /// installed and authenticated via the injected identity (scoped token env /
    /// staged file), NOT a creds-dir mount. Each drives the sandboxed interactive
    /// launch through `run_task(interactive=true)`, attaches the user's TTY, and
    /// asserts the session completes and teardown leaves no `varda-sbx-*` container.
    async fn interactive_agent_smoke(command: &str, interactive_shell: &str, session: &str) {
        use std::io::IsTerminal as _;
        if !std::io::stdin().is_terminal() {
            eprintln!(
                "skipping {command} interactive smoke: no TTY on stdin (run from a terminal)"
            );
            return;
        }
        let client = interactive_agent_client(command, interactive_shell, "varda-agent:latest");
        let mut request = docker_request(".", session);
        request.interactive = true;
        let result = client
            .run_task(request)
            .await
            .unwrap_or_else(|e| panic!("{command} interactive session should complete: {e:#}"));
        assert!(!result.requires_user);
    }

    #[tokio::test]
    #[ignore = "live: real claude interactive under docker; needs a TTY + auth image"]
    async fn claude_interactive_under_sandbox_smoke() {
        interactive_agent_smoke(
            "claude",
            "claude \"$(cat $VARDA_PROMPT_FILE)\" --add-dir {project} --permission-mode acceptEdits",
            "m13b-claude-smoke",
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "live: real codex interactive under docker; needs a TTY + auth image"]
    async fn codex_interactive_under_sandbox_smoke() {
        interactive_agent_smoke(
            "codex",
            "codex \"$(cat $VARDA_PROMPT_FILE)\" -C {project} -s workspace-write",
            "m13b-codex-smoke",
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "live: real copilot interactive under docker; needs a TTY + auth image"]
    async fn copilot_interactive_under_sandbox_smoke() {
        interactive_agent_smoke(
            "copilot",
            "copilot \"$(cat $VARDA_PROMPT_FILE)\" --allow-all-tools --add-dir {project}",
            "m13b-copilot-smoke",
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interpreter_subprocess_uses_separate_process_group() {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf '%s' \"$(ps -o pgid= -p $$ | tr -d ' ')\"".to_owned(),
            ],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("shell", &config);

        let result = client
            .run_task(AgentRunRequest {
                agent_name: "shell".to_owned(),
                role_instructions: None,
                task_path: "task.md".to_owned(),
                frontmatter: TaskFrontmatter {
                    bounds: crate::task::TaskBounds::default(),
                    id: None,
                    status: TaskStatus::Ready,
                    project: Some("/work/project".to_owned()),
                    mother_project: None,
                    assignee: Some("shell".to_owned()),
                    sandbox: None,
                    operator_secret_sandbox: None,
                    recap: None,
                    recaps: vec![],
                    plan: None,
                    agent_session_id: None,
                    agent_session_log: None,
                    agent_session_ids: vec![],
                    agent_session_logs: vec![],
                    agent_resume_commands: vec![],
                    allow_commands: vec![],
                    requires_user: false,
                    external: None,
                },
                body: "# Task\n\nInterpret it.".to_owned(),
                timeout: Duration::from_secs(600),
                session_id: "session-1-interpret".to_owned(),
                session_log_path: None,
                interactive: false,
                interpret: true,
                stream: false,
                resume_command: None,
                orchestration_socket_path: None,
                orchestration_addr: None,
                notification_outbox: None,
            })
            .await
            .expect("interpreter subprocess should run");

        let child_process_group: libc::pid_t = result
            .recap
            .parse()
            .expect("subprocess should print its process group");
        let parent_process_group = unsafe { libc::getpgrp() };

        assert_ne!(
            child_process_group, parent_process_group,
            "interpreter subprocess should not share Varda's foreground process group"
        );
    }

    #[tokio::test]
    async fn subprocess_client_streams_stdout_and_stderr_to_session_log() {
        let root = std::env::temp_dir().join(format!("varda-acp-log-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temp directory should be created");
        let log_path = root.join("session.log");
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf 'recap line\\n'; printf 'diagnostic line\\n' >&2".to_owned(),
            ],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("shell", &config);

        let result = client
            .run_task(AgentRunRequest {
                agent_name: "shell".to_owned(),
                role_instructions: None,
                task_path: "task.md".to_owned(),
                frontmatter: TaskFrontmatter {
                    bounds: crate::task::TaskBounds::default(),
                    id: None,
                    status: TaskStatus::Ready,
                    project: Some("/work/project".to_owned()),
                    mother_project: None,
                    assignee: Some("shell".to_owned()),
                    sandbox: None,
                    operator_secret_sandbox: None,
                    recap: None,
                    recaps: vec![],
                    plan: None,
                    agent_session_id: None,
                    agent_session_log: None,
                    agent_session_ids: vec![],
                    agent_session_logs: vec![],
                    agent_resume_commands: vec![],
                    allow_commands: vec![],
                    requires_user: false,
                    external: None,
                },
                body: "# Task\n\nDo it.".to_owned(),
                timeout: Duration::from_secs(600),
                session_id: "session-1".to_owned(),
                session_log_path: Some(log_path.display().to_string()),
                interactive: false,
                interpret: false,
                stream: false,
                resume_command: None,
                orchestration_socket_path: None,
                orchestration_addr: None,
                notification_outbox: None,
            })
            .await
            .expect("subprocess should run");

        let log = std::fs::read_to_string(&log_path).expect("session log should be readable");
        assert_eq!(result.recap, "recap line");
        assert!(log.contains("stdout:\nrecap line"));
        assert!(log.contains("stderr:\ndiagnostic line"));
        assert!(log.contains("status=exit status: 0"));
    }

    #[tokio::test]
    async fn subprocess_client_failure_message_includes_stdout_when_stderr_is_empty() {
        // Regression test for #1017: some agent CLIs (e.g. Claude Code's
        // "Not logged in" failure) print their only diagnostic to stdout and
        // exit non-zero with an empty stderr. The failure `bail!` must surface
        // that stdout text, or a sandboxed caller has no way to see it.
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf 'Not logged in \\xc2\\xb7 Please run /login\\n'; exit 1".to_owned(),
            ],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("shell", &config);

        let error = client
            .run_task(AgentRunRequest {
                agent_name: "shell".to_owned(),
                role_instructions: None,
                task_path: "task.md".to_owned(),
                frontmatter: TaskFrontmatter {
                    bounds: crate::task::TaskBounds::default(),
                    id: None,
                    status: TaskStatus::Ready,
                    project: Some("/work/project".to_owned()),
                    mother_project: None,
                    assignee: Some("shell".to_owned()),
                    sandbox: None,
                    operator_secret_sandbox: None,
                    recap: None,
                    recaps: vec![],
                    plan: None,
                    agent_session_id: None,
                    agent_session_log: None,
                    agent_session_ids: vec![],
                    agent_session_logs: vec![],
                    agent_resume_commands: vec![],
                    allow_commands: vec![],
                    requires_user: false,
                    external: None,
                },
                body: "# Task\n\nDo it.".to_owned(),
                timeout: Duration::from_secs(600),
                session_id: "session-1".to_owned(),
                session_log_path: None,
                interactive: false,
                interpret: false,
                stream: false,
                resume_command: None,
                orchestration_socket_path: None,
                orchestration_addr: None,
                notification_outbox: None,
            })
            .await
            .expect_err("non-zero exit with empty stderr should still fail");

        let message = format!("{error:#}");
        assert!(
            message.contains("Not logged in"),
            "expected stdout diagnostic in failure message, got: {message}"
        );
        assert!(message.contains("stderr: "));
    }

    #[tokio::test]
    async fn subprocess_client_applies_agent_env_and_working_dir() {
        let root = std::env::temp_dir().join(format!("varda-acp-cwd-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temp directory should be created");
        let root = std::fs::canonicalize(root).expect("temp directory should canonicalize");
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf '%s\\n%s\\n' \"$VARDA_TEST_PROJECT\" \"$PWD\"".to_owned(),
            ],
            max_prompt_tokens: None,
            working_dir: Some("{project}".to_owned()),
            env: BTreeMap::from([("VARDA_TEST_PROJECT".to_owned(), "{project}".to_owned())]),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("shell", &config);

        let result = client
            .run_task(AgentRunRequest {
                agent_name: "shell".to_owned(),
                role_instructions: None,
                task_path: "task.md".to_owned(),
                frontmatter: TaskFrontmatter {
                    bounds: crate::task::TaskBounds::default(),
                    id: None,
                    status: TaskStatus::Ready,
                    project: Some(root.display().to_string()),
                    mother_project: None,
                    assignee: Some("shell".to_owned()),
                    sandbox: None,
                    operator_secret_sandbox: None,
                    recap: None,
                    recaps: vec![],
                    plan: None,
                    agent_session_id: None,
                    agent_session_log: None,
                    agent_session_ids: vec![],
                    agent_session_logs: vec![],
                    agent_resume_commands: vec![],
                    allow_commands: vec![],
                    requires_user: false,
                    external: None,
                },
                body: "# Task\n\nDo it.".to_owned(),
                timeout: Duration::from_secs(600),
                session_id: "session-1".to_owned(),
                session_log_path: None,
                interactive: false,
                interpret: false,
                stream: false,
                resume_command: None,
                orchestration_socket_path: None,
                orchestration_addr: None,
                notification_outbox: None,
            })
            .await
            .expect("subprocess should run");

        let expected_project = root.display().to_string();
        assert_eq!(
            result.recap,
            format!("{expected_project}\n{expected_project}")
        );
        std::fs::remove_dir_all(root).expect("temp directory should be removed");
    }

    #[test]
    fn replaces_dot_cd_with_task_project_path() {
        let request = AgentRunRequest {
            agent_name: "codex".to_owned(),
            role_instructions: None,
            task_path: "/home/user/.varda/operations/tasks/task.md".to_owned(),
            frontmatter: TaskFrontmatter {
                bounds: crate::task::TaskBounds::default(),
                id: None,
                status: TaskStatus::Ready,
                project: Some("/work/project".to_owned()),
                mother_project: None,
                assignee: Some("codex".to_owned()),
                sandbox: None,
                operator_secret_sandbox: None,
                recap: None,
                recaps: vec![],
                plan: None,
                agent_session_id: None,
                agent_session_log: None,
                agent_session_ids: vec![],
                agent_session_logs: vec![],
                agent_resume_commands: vec![],
                allow_commands: vec![],
                requires_user: false,
                external: None,
            },
            body: "# Task".to_owned(),
            timeout: Duration::from_secs(600),
            session_id: "session-1".to_owned(),
            session_log_path: None,
            interactive: false,
            interpret: false,
            stream: false,
            resume_command: None,
            orchestration_socket_path: None,
            orchestration_addr: None,
            notification_outbox: None,
        };

        let args = args_for_request(
            &[
                "exec".to_owned(),
                "--cd".to_owned(),
                ".".to_owned(),
                "--sandbox".to_owned(),
                "workspace-write".to_owned(),
                "-".to_owned(),
            ],
            &request,
        );

        assert_eq!(
            args,
            vec![
                "exec",
                "--cd",
                "/work/project",
                "--sandbox",
                "workspace-write",
                "-"
            ]
        );
    }

    #[test]
    fn expands_task_project_placeholders_in_args() {
        let request = AgentRunRequest {
            agent_name: "claude".to_owned(),
            role_instructions: None,
            task_path: "/home/user/.varda/operations/tasks/task.md".to_owned(),
            frontmatter: TaskFrontmatter {
                bounds: crate::task::TaskBounds::default(),
                id: None,
                status: TaskStatus::Ready,
                project: Some("/work/project".to_owned()),
                mother_project: None,
                assignee: Some("claude".to_owned()),
                sandbox: None,
                operator_secret_sandbox: None,
                recap: None,
                recaps: vec![],
                plan: None,
                agent_session_id: None,
                agent_session_log: None,
                agent_session_ids: vec![],
                agent_session_logs: vec![],
                agent_resume_commands: vec![],
                allow_commands: vec![],
                requires_user: false,
                external: None,
            },
            body: "# Task".to_owned(),
            timeout: Duration::from_secs(600),
            session_id: "session-1".to_owned(),
            session_log_path: None,
            interactive: false,
            interpret: false,
            stream: false,
            resume_command: None,
            orchestration_socket_path: None,
            orchestration_addr: None,
            notification_outbox: None,
        };

        let args = args_for_request(
            &[
                "-p".to_owned(),
                "--permission-mode".to_owned(),
                "acceptEdits".to_owned(),
                "--add-dir".to_owned(),
                "{project}".to_owned(),
            ],
            &request,
        );

        assert_eq!(
            args,
            vec![
                "-p",
                "--permission-mode",
                "acceptEdits",
                "--add-dir",
                "/work/project",
            ]
        );
    }

    #[test]
    fn expands_varda_project_placeholders_in_args() {
        let request = sample_request("codex", "/work/project");

        let args = args_for_request(
            &[
                "exec".to_owned(),
                "--cd".to_owned(),
                ".".to_owned(),
                "--add-dir".to_owned(),
                "{varda_project}".to_owned(),
                "--add-dir".to_owned(),
                "{varda_home}".to_owned(),
                "-".to_owned(),
            ],
            &request,
        );

        assert_eq!(
            args,
            vec![
                "exec".to_owned(),
                "--cd".to_owned(),
                "/work/project".to_owned(),
                "--add-dir".to_owned(),
                env!("CARGO_MANIFEST_DIR").to_owned(),
                "--add-dir".to_owned(),
                default_varda_home(),
                "-".to_owned()
            ]
        );
    }

    #[test]
    fn build_resume_command_substitutes_session_id_and_project() {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: Some(
                "claude --resume {external_session_id} --add-dir {project} \"{prompt}\"".to_owned(),
            ),
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("claude", &config);
        let request = sample_request("claude", "/work/project");

        let resume = client.build_resume_command(&request, Some("abc-123"));
        assert_eq!(
            resume.as_deref(),
            Some("claude --resume 'abc-123' --add-dir '/work/project' \"{prompt}\"")
        );

        assert!(client.build_resume_command(&request, None).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn build_resume_command_quotes_a_project_path_containing_a_space_so_sh_sees_one_argument() {
        // Legitimate on macOS: "/Users/John Doe/project". Unquoted, `sh -c` would
        // word-split this into two `--add-dir` arguments, silently corrupting the
        // headless auto-resume invocation this command now feeds directly into `sh`.
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: Some(
                "claude --resume {external_session_id} --add-dir {project}".to_owned(),
            ),
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("claude", &config);
        let request = sample_request("claude", "/Users/John Doe/project");

        let resume = client
            .build_resume_command(&request, Some("abc-123"))
            .expect("template and session id present");

        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '[%s]' {resume}"))
            .output()
            .expect("sh should run printf with the resume command");
        assert!(output.status.success(), "shell command failed: {output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).expect("shell output is utf8"),
            "[claude][--resume][abc-123][--add-dir][/Users/John Doe/project]",
            "the space-containing project path must arrive as ONE argument, not be word-split"
        );
    }

    #[cfg(unix)]
    #[test]
    fn build_resume_command_quotes_a_hostile_session_id_so_sh_cannot_execute_it() {
        // `external_session_id` is derived from on-disk session storage this process
        // doesn't fully control the naming of (a Claude transcript filename stem, the
        // trailing 36 chars of a Codex session filename, or the first token of Copilot
        // process log content) and is auto-executed via `sh -c` on the headless
        // auto-resume path. Prove a hostile value can't break out of its argument.
        let sentinel = std::env::temp_dir().join(format!(
            "varda-resume-session-id-injection-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_file(&sentinel);
        let hostile_session_id = format!("abc; touch {}", sentinel.display());

        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: Some(
                "claude --resume {external_session_id} --add-dir {project}".to_owned(),
            ),
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("claude", &config);
        let request = sample_request("claude", "/work/project");

        let resume = client
            .build_resume_command(&request, Some(&hostile_session_id))
            .expect("template and session id present");

        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '[%s]' {resume}"))
            .output()
            .expect("sh should run printf with the resume command");
        assert!(output.status.success(), "shell command failed: {output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).expect("shell output is utf8"),
            format!("[claude][--resume][{hostile_session_id}][--add-dir][/work/project]"),
            "the hostile session id must arrive as ONE inert argument, not be word-split or executed"
        );
        assert!(
            !sentinel.exists(),
            "session id metacharacters must not be executed by sh: sentinel file was created"
        );
        let _ = fs::remove_file(&sentinel);
    }

    #[test]
    fn build_resume_command_returns_none_without_template() {
        let config = AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: None,
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        };
        let client = AcpSubprocessClient::new("claude", &config);
        let request = sample_request("claude", "/work/project");

        assert!(
            client
                .build_resume_command(&request, Some("abc-123"))
                .is_none()
        );
    }

    #[test]
    fn resume_args_run_stored_command_through_shell_when_available() {
        assert_eq!(
            resume_args_for_command("sh", "codex resume abc-123"),
            vec!["-c".to_owned(), "codex resume abc-123".to_owned()]
        );
        assert_eq!(
            resume_args_for_command("/bin/sh", "claude --resume abc-123"),
            vec!["-c".to_owned(), "claude --resume abc-123".to_owned()]
        );
        assert_eq!(
            resume_args_for_command("agent", "opaque resume string"),
            vec!["opaque resume string".to_owned()]
        );
    }

    #[test]
    fn terminal_title_sequence_names_varda_and_agent() {
        assert_eq!(terminal_title_sequence("codex"), "\x1b]0;varda + codex\x07");
    }

    #[test]
    fn terminal_title_sanitizes_control_characters() {
        assert_eq!(terminal_title("co\x1bdex\x07"), "varda + co dex");
        assert_eq!(terminal_title("\n\t"), "varda + agent");
    }

    #[test]
    fn find_copilot_process_log_in_picks_earliest_after_start() {
        let dir = std::env::temp_dir().join(format!("varda-copilot-logs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // Create a file before started_at.
        std::fs::write(dir.join("process-11111.log"), b"old").unwrap();
        // Non-process file should always be ignored.
        std::fs::write(dir.join("other.log"), b"decoy").unwrap();
        std::thread::sleep(Duration::from_millis(15));

        let started_at = SystemTime::now();
        std::thread::sleep(Duration::from_millis(15));

        // First valid file after started_at — should be chosen.
        std::fs::write(dir.join("process-22222.log"), b"current").unwrap();
        std::thread::sleep(Duration::from_millis(15));

        // A later file — should not be chosen because 22222 has an earlier mtime.
        std::fs::write(dir.join("process-33333.log"), b"later").unwrap();

        let result = find_copilot_process_log_in(&dir, started_at);
        assert!(result.is_some(), "expected a match after started_at");
        let name = result
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(name, "process-22222.log");

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn find_copilot_process_log_in_ignores_a_still_running_foreign_session() {
        // Real copilot names are `process-<epoch_ms>-<pid>.log`. A long-running
        // FOREIGN session keeps appending, so its mtime is newer than ours even
        // though it started hours earlier — selecting on mtime handed the
        // interpreter that session's workspace id.
        let dir =
            std::env::temp_dir().join(format!("varda-copilot-logs-foreign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let started_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis();

        // Started an hour ago, still being written to right now.
        let foreign = dir.join(format!("process-{}-84086.log", started_ms - 3_600_000));
        std::fs::write(&foreign, b"foreign session, still appending").unwrap();
        // Ours: started just after the run began.
        let ours = dir.join(format!("process-{}-10241.log", started_ms + 5));
        std::fs::write(&ours, b"our session").unwrap();
        // Touch the foreign log LAST so it has the newest mtime.
        std::fs::write(&foreign, b"foreign session, still appending more").unwrap();

        let started_at = SystemTime::UNIX_EPOCH + Duration::from_millis(started_ms as u64);
        let result = find_copilot_process_log_in(&dir, started_at).unwrap();
        assert_eq!(
            result, ours,
            "picked the foreign still-running session's log"
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn extract_copilot_workspace_id_skips_the_resume_placeholder() {
        // Shape of a real copilot 1.0.x `--resume=2631…` process log (#1076):
        // a placeholder workspace is initialized and registered first, then the
        // resumed session takes over the foreground.
        let dir =
            std::env::temp_dir().join(format!("varda-copilot-extract-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("process-1790072262184-7.log");
        std::fs::write(
            &log,
            "\
2026-09-22T10:17:42.203Z [INFO] Workspace initialized: 9bf4e0c9-357d-4562-9157-cba9433cb709 (checkpoints: 0)
2026-09-22T10:17:42.209Z [INFO] Registering foreground session: 9bf4e0c9-357d-4562-9157-cba9433cb709
2026-09-22T10:17:42.442Z [INFO] Workspace initialized: 26314700-f440-4337-8b44-1bf0a324386a (checkpoints: 0)
2026-09-22T10:17:44.397Z [INFO] Unregistering foreground session: 9bf4e0c9-357d-4562-9157-cba9433cb709
2026-09-22T10:17:44.400Z [INFO] Registering foreground session: 26314700-f440-4337-8b44-1bf0a324386a
2026-09-23T05:20:22.241Z [INFO] Unregistering foreground session: 26314700-f440-4337-8b44-1bf0a324386a
",
        )
        .unwrap();
        assert_eq!(
            extract_copilot_workspace_id(&log).as_deref(),
            Some("26314700-f440-4337-8b44-1bf0a324386a")
        );

        // No foreground registration: fall back to the last initialized workspace.
        std::fs::write(
            &log,
            "[INFO] Workspace initialized: aaaa (checkpoints: 0)\n\
             [INFO] Workspace initialized: bbbb (checkpoints: 0)\n",
        )
        .unwrap();
        assert_eq!(extract_copilot_workspace_id(&log).as_deref(), Some("bbbb"));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn find_copilot_process_log_in_returns_none_when_no_log_after_start() {
        let dir =
            std::env::temp_dir().join(format!("varda-copilot-logs-none-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(dir.join("process-00000.log"), b"old").unwrap();
        std::thread::sleep(Duration::from_millis(15));

        let started_at = SystemTime::now();

        let result = find_copilot_process_log_in(&dir, started_at);
        assert!(
            result.is_none(),
            "expected no match when all logs predate started_at"
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    fn sample_request(agent: &str, project: &str) -> AgentRunRequest {
        AgentRunRequest {
            agent_name: agent.to_owned(),
            role_instructions: None,
            task_path: "task.md".to_owned(),
            frontmatter: TaskFrontmatter {
                bounds: crate::task::TaskBounds::default(),
                id: None,
                status: TaskStatus::Ready,
                project: Some(project.to_owned()),
                mother_project: None,
                assignee: Some(agent.to_owned()),
                sandbox: None,
                operator_secret_sandbox: None,
                recap: None,
                recaps: vec![],
                plan: None,
                agent_session_id: None,
                agent_session_log: None,
                agent_session_ids: vec![],
                agent_session_logs: vec![],
                agent_resume_commands: vec![],
                allow_commands: vec![],
                requires_user: false,
                external: None,
            },
            body: "# Task".to_owned(),
            timeout: Duration::from_secs(600),
            session_id: "session-1".to_owned(),
            session_log_path: None,
            interactive: false,
            interpret: false,
            stream: false,
            resume_command: None,
            orchestration_socket_path: None,
            orchestration_addr: None,
            notification_outbox: None,
        }
    }

    /// A non-`local` provider stub for the TTY-guard test. `prepare` is never
    /// reached — the guard fires first — so it just bails.
    struct FakeSandboxProvider;
    #[async_trait]
    impl SandboxProvider for FakeSandboxProvider {
        fn name(&self) -> &str {
            "docker"
        }
        async fn prepare(&self, _ctx: &SandboxContext<'_>) -> Result<Box<dyn SandboxSession>> {
            bail!("prepare should not be reached in the TTY-guard test")
        }
    }

    fn interactive_shell_config() -> AgentConfig {
        AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: crate::config::AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            interactive_command: Some("sh".to_owned()),
            interactive_args: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials: Vec::new(),
            streams_output: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        }
    }

    /// M13a §4 TTY guard: a sandboxed interactive launch requires a real terminal
    /// on stdin (`docker -it`/`msb -t` fail otherwise). Under `cargo test` stdin is
    /// not a TTY, so the guard must bail with a clear message BEFORE preparing the
    /// box (the stub provider's `prepare` would otherwise panic).
    #[tokio::test]
    async fn sandboxed_interactive_requires_a_tty() {
        // `cargo test` from an interactive shell inherits the terminal on stdin,
        // so the guard rightly lets the launch through; nothing to assert then.
        if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            return;
        }
        let config = interactive_shell_config();
        let client =
            AcpSubprocessClient::with_sandbox("sh", &config, Arc::new(FakeSandboxProvider));
        let request = sample_request("sh", "/work/project");
        let err = client
            .execute_interactive_sandboxed(&request, "sh", "prompt text", None, BTreeMap::new())
            .await
            .expect_err("must refuse to launch without a TTY");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("needs a terminal on stdin"),
            "unexpected error: {msg}"
        );
    }

    /// A resume-capable stub (`supports_interactive_resume` = true, mirroring
    /// `docker`) so tests can exercise the sandboxed resume dispatch path
    /// rather than the outright-refusal path.
    struct FakeResumableSandboxProvider;
    #[async_trait]
    impl SandboxProvider for FakeResumableSandboxProvider {
        fn name(&self) -> &str {
            "docker"
        }
        fn supports_interactive_resume(&self) -> bool {
            true
        }
        async fn prepare(&self, _ctx: &SandboxContext<'_>) -> Result<Box<dyn SandboxSession>> {
            bail!("prepare should not be reached in the TTY-guard test")
        }
    }

    /// Resuming under a non-`local` sandbox that cannot seed a prior session
    /// store into a fresh box (the default `supports_interactive_resume` =
    /// false, mirroring `microsandbox`) must refuse outright. Critically, it
    /// must NEVER fall back to running the resume command on the host — that
    /// would silently defeat the sandbox boundary the original `bail!` existed
    /// to protect.
    #[tokio::test]
    async fn interactive_resume_under_non_resumable_sandbox_refuses_without_touching_host() {
        let config = interactive_shell_config();
        let client = AcpSubprocessClient::with_sandbox("sh", &config, Arc::new(FakeSandboxProvider));
        let mut request = sample_request("sh", "/work/project");
        request.interactive = true;
        request.resume_command = Some("echo should-never-run-on-the-host".to_owned());
        let err = client
            .execute_interactive(String::new(), vec![], &request)
            .await
            .expect_err("must refuse rather than fall back to a host resume");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("is not supported") && msg.contains("docker"),
            "unexpected error: {msg}"
        );
    }

    /// A resume-capable sandbox (docker) still needs a real TTY before it
    /// prepares the box — same guard as a fresh sandboxed interactive launch.
    #[tokio::test]
    async fn interactive_resume_sandboxed_requires_a_tty() {
        // `cargo test` from an interactive shell inherits the terminal on stdin,
        // so the guard rightly lets the launch through; nothing to assert then.
        if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            return;
        }
        let config = interactive_shell_config();
        let client = AcpSubprocessClient::with_sandbox(
            "sh",
            &config,
            Arc::new(FakeResumableSandboxProvider),
        );
        let mut request = sample_request("sh", "/work/project");
        request.interactive = true;
        request.resume_command = Some("echo resume".to_owned());
        let err = client
            .execute_interactive(String::new(), vec![], &request)
            .await
            .expect_err("must refuse to launch without a TTY");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("needs a terminal on stdin"),
            "unexpected error: {msg}"
        );
    }
}
