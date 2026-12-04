//! Per-session host sidecars (`[[sandboxes.X.sidecars]]`).
//!
//! A sidecar is a host process varda starts for one session, before the
//! sandbox, and kills with it: e.g. `gcp-broker serve --git-only`, which lets
//! the box push branches and open PRs while the GitHub credential stays on the
//! host. Varda owns the lifecycle:
//!
//! 1. pick a free loopback port and mint a random bearer token;
//! 2. start the command in its own process group, with the token in the
//!    configured env var (never on argv) and output appended to
//!    `operations/runs/<session>.<name>.log`;
//! 3. wait (bounded) until the port accepts connections;
//! 4. hand the box `<NAME>_URL` and `<NAME>_TOKEN` (plus an MCP config when
//!    `mcp = true`);
//! 5. kill the process group when the session ends.
//!
//! The process half ([`RunningSidecar`]) does not depend on the sandbox and is
//! meant to be reused by other per-session host processes. [`SidecarProvider`]
//! wraps any [`SandboxProvider`] to tie sidecars to a sandbox session.
//!
//! Only trusted central config declares sidecars (see
//! [`crate::config::validate_sidecars`]); a sandbox selected by an untrusted
//! origin runs without them.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::config::SidecarConfig;
use crate::sandbox::{
    CommandSpec, LaunchMode, SandboxContext, SandboxProvider, SandboxSession, write_stage_temp,
};

/// Env var a microVM guest dials the host through when a sidecar is wired.
/// `MicrosandboxSession::wrap` keys `--net-rule allow@host` on its presence,
/// exactly like it does for the varda MCP broker.
pub const SIDECAR_HOST_ENV: &str = "VARDA_SIDECAR_HOST";
/// Guest path of the staged MCP config (only when a sidecar sets `mcp = true`).
pub const SIDECAR_MCP_CONFIG_ENV: &str = "VARDA_SIDECAR_MCP_CONFIG";

const GUEST_MSB_HOST: &str = "host.microsandbox.internal";
const LOOPBACK_HOST: &str = "127.0.0.1";
const GUEST_ENV_FILE: &str = "/opt/varda/.sidecar-env";
const GUEST_MCP_CONFIG: &str = "/opt/varda/sidecar-mcp.json";
const DEFAULT_READY_SECS: u64 = 20;
const STOP_GRACE: Duration = Duration::from_secs(3);

/// Values substituted into a sidecar's `command`.
#[derive(Debug, Clone)]
pub struct SidecarContext {
    pub project: PathBuf,
    pub mother_project: PathBuf,
    pub session_id: String,
    /// `operations/runs`; the log lands at `<runs_dir>/<session>.<name>.log`.
    pub runs_dir: PathBuf,
}

/// A started, ready sidecar. Killed (process group) on [`stop`](Self::stop) or,
/// as a backstop, on drop.
pub struct RunningSidecar {
    pub config: SidecarConfig,
    pub port: u16,
    pub token: Zeroizing<String>,
    pub log_path: PathBuf,
    child: Option<tokio::process::Child>,
    /// Process group id captured at spawn (the leader's pid, since the command
    /// is started with `process_group(0)`). `Child::id()` returns `None` once
    /// the leader is reaped — by `try_wait` in `wait_ready`, or by tokio's
    /// kill-on-drop orphan queue after a mid-session crash — but the group can
    /// still hold grandchildren (git, gh, …) that must be killed, so the group
    /// kill keys on this saved id, not on `child.id()`.
    pgid: Option<u32>,
}

impl std::fmt::Debug for RunningSidecar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the token.
        f.debug_struct("RunningSidecar")
            .field("name", &self.config.name)
            .field("port", &self.port)
            .field("log_path", &self.log_path)
            .finish_non_exhaustive()
    }
}

/// Ask the kernel for a free loopback port. The listener is dropped before the
/// sidecar binds it, so another process could race for it; the readiness wait
/// then fails loudly rather than talking to a stranger only if that stranger
/// does not answer — acceptable for a per-session loopback service, and the
/// bearer token still gates every call.
pub fn free_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("failed to reserve a loopback port for a sidecar")?;
    Ok(listener.local_addr()?.port())
}

/// 256 bits from the OS RNG (two v4 UUIDs), hex.
pub fn mint_token() -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    ))
}

/// Substitute `{port}`, `{project}`, `{mother_project}`, `{session}`.
pub fn expand_command(command: &[String], port: u16, ctx: &SidecarContext) -> Vec<String> {
    command
        .iter()
        .map(|arg| {
            arg.replace("{port}", &port.to_string())
                .replace(
                    "{mother_project}",
                    &ctx.mother_project.display().to_string(),
                )
                .replace("{project}", &ctx.project.display().to_string())
                .replace("{session}", &ctx.session_id)
        })
        .collect()
}

impl RunningSidecar {
    /// Start `config` and wait until its port accepts connections.
    pub async fn start(config: &SidecarConfig, ctx: &SidecarContext) -> Result<Self> {
        let port = free_loopback_port()?;
        let token = mint_token();
        let argv = expand_command(&config.command, port, ctx);
        std::fs::create_dir_all(&ctx.runs_dir)
            .with_context(|| format!("failed to create {}", ctx.runs_dir.display()))?;
        let log_path = ctx
            .runs_dir
            .join(format!("{}.{}.log", ctx.session_id, config.name));
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("failed to open sidecar log {}", log_path.display()))?;
        {
            use std::io::Write as _;
            // argv and port only: the token travels in the env and is never logged.
            let _ = writeln!(
                log,
                "sidecar={} port={port} token_env={} argv={argv:?}",
                config.name, config.token_env
            );
        }
        let stderr_log = log.try_clone().context("failed to clone sidecar log")?;

        let mut command = tokio::process::Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .env(&config.token_env, token.as_str())
            .current_dir(&ctx.project)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr_log))
            .kill_on_drop(true);
        // Own process group: `stop` kills the sidecar and anything it spawned
        // (gh, git), and a terminal Ctrl-C meant for an interactive agent does
        // not reach it.
        #[cfg(unix)]
        command.process_group(0);
        let child = command.spawn().with_context(|| {
            format!(
                "failed to start sidecar '{}' ({}); see {}",
                config.name,
                argv[0],
                log_path.display()
            )
        })?;
        let pgid = child.id();
        let mut sidecar = Self {
            config: config.clone(),
            port,
            token,
            log_path,
            child: Some(child),
            pgid,
        };
        let ready = Duration::from_secs(config.ready_timeout_secs.unwrap_or(DEFAULT_READY_SECS));
        if let Err(error) = sidecar.wait_ready(ready).await {
            sidecar.stop().await;
            return Err(error);
        }
        Ok(sidecar)
    }

    async fn wait_ready(&mut self, timeout: Duration) -> Result<()> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(child) = self.child.as_mut()
                && let Some(status) = child.try_wait()?
            {
                bail!(
                    "sidecar '{}' exited before it was ready ({status}); see {}",
                    self.config.name,
                    self.log_path.display()
                );
            }
            let attempt = tokio::time::timeout(
                Duration::from_millis(500),
                tokio::net::TcpStream::connect(addr),
            )
            .await;
            if matches!(attempt, Ok(Ok(_))) {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "sidecar '{}' did not accept connections on {addr} within {}s; see {}",
                    self.config.name,
                    timeout.as_secs(),
                    self.log_path.display()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Process id of the sidecar (and its process group on unix), while running.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(tokio::process::Child::id)
    }

    /// SIGTERM the process group, wait up to a short grace, then SIGKILL.
    pub async fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        // The saved pgid, NOT `child.id()`: the leader may already be reaped
        // (early exit, crash) while its group still holds grandchildren.
        let Some(pid) = self.pgid else {
            return;
        };
        signal_group(pid, Signal::Term, &mut child);
        if tokio::time::timeout(STOP_GRACE, child.wait())
            .await
            .is_err()
        {
            signal_group(pid, Signal::Kill, &mut child);
            let _ = tokio::time::timeout(STOP_GRACE, child.wait()).await;
        }
        // Children the sidecar left in its group after it exited.
        signal_group(pid, Signal::Kill, &mut child);
    }
}

impl Drop for RunningSidecar {
    fn drop(&mut self) {
        // Backstop for a cancelled session: no async here, so SIGKILL the group.
        // Saved pgid: the leader may be reaped already, its grandchildren not.
        if let Some(mut child) = self.child.take()
            && let Some(pid) = self.pgid
        {
            signal_group(pid, Signal::Kill, &mut child);
        }
    }
}

enum Signal {
    Term,
    Kill,
}

fn signal_group(pid: u32, signal: Signal, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    {
        let _ = child;
        let signal = match signal {
            Signal::Term => libc::SIGTERM,
            Signal::Kill => libc::SIGKILL,
        };
        // The sidecar was started with `process_group(0)`, so its pgid is its pid.
        // SAFETY: plain syscall on a pgid we created; errors (ESRCH) are ignored.
        unsafe {
            libc::killpg(pid as libc::pid_t, signal);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, signal);
        let _ = child.start_kill();
    }
}

/// Start every sidecar in order; on any failure, stop the ones already started.
pub async fn start_all(
    configs: &[SidecarConfig],
    ctx: &SidecarContext,
) -> Result<Vec<RunningSidecar>> {
    let mut running: Vec<RunningSidecar> = Vec::with_capacity(configs.len());
    for config in configs {
        match RunningSidecar::start(config, ctx).await {
            Ok(sidecar) => running.push(sidecar),
            Err(error) => {
                for sidecar in &mut running {
                    sidecar.stop().await;
                }
                return Err(error);
            }
        }
    }
    Ok(running)
}

/// What the box receives for a set of running sidecars.
#[derive(Default)]
pub struct GuestSidecarEnv {
    /// Non-secret env: `<NAME>_URL`, [`SIDECAR_HOST_ENV`].
    pub env: BTreeMap<String, String>,
    /// Secret env: `<NAME>_TOKEN`. Never put on an argv.
    pub secret_env: BTreeMap<String, String>,
    /// MCP config JSON (contains tokens) when any sidecar sets `mcp = true`.
    pub mcp_config: Option<Zeroizing<String>>,
}

/// Build the guest env for `sidecars`, reached at `host` from inside the box.
pub fn guest_env(sidecars: &[RunningSidecar], host: &str) -> GuestSidecarEnv {
    let mut out = GuestSidecarEnv::default();
    if sidecars.is_empty() {
        return out;
    }
    out.env.insert(SIDECAR_HOST_ENV.to_owned(), host.to_owned());
    let mut mcp_servers = serde_json::Map::new();
    for sidecar in sidecars {
        let prefix = sidecar.config.env_prefix();
        let url = format!("http://{host}:{}{}", sidecar.port, sidecar.config.url_path);
        out.env.insert(format!("{prefix}_URL"), url.clone());
        out.secret_env
            .insert(format!("{prefix}_TOKEN"), sidecar.token.to_string());
        if sidecar.config.mcp {
            mcp_servers.insert(
                sidecar.config.name.clone(),
                serde_json::json!({
                    "type": "http",
                    "url": url,
                    "headers": { "Authorization": format!("Bearer {}", sidecar.token.as_str()) },
                }),
            );
        }
    }
    if !mcp_servers.is_empty() {
        out.mcp_config = Some(Zeroizing::new(
            serde_json::json!({ "mcpServers": mcp_servers }).to_string(),
        ));
    }
    out
}

/// Render secret env as a shell fragment sourced in the guest.
fn env_script(env: &BTreeMap<String, String>) -> String {
    let mut script = String::new();
    for (key, value) in env {
        let quoted = value.replace('\'', "'\\''");
        script.push_str(&format!("export {key}='{quoted}'\n"));
    }
    script
}

/// Register `path` with a Claude agent's `--mcp-config <configs...>`. When the
/// agent args already pass one (e.g. the resident's `{project}/.mcp.json` for
/// the varda broker), append to that variadic list so both load; otherwise
/// prepend a new flag, so a trailing positional is never swallowed.
fn add_mcp_config_arg(args: &mut Vec<String>, path: &str) {
    if let Some(index) = args.iter().position(|arg| arg == "--mcp-config")
        && index + 1 < args.len()
    {
        args.insert(index + 2, path.to_owned());
    } else {
        args.splice(0..0, ["--mcp-config".to_owned(), path.to_owned()]);
    }
}

/// Wraps a provider so each session starts its sidecars before the sandbox and
/// stops them with it.
pub struct SidecarProvider {
    inner: Arc<dyn SandboxProvider>,
    sidecars: Vec<SidecarConfig>,
    primitive: String,
    runs_dir: PathBuf,
}

impl SidecarProvider {
    pub fn new(
        inner: Arc<dyn SandboxProvider>,
        sidecars: Vec<SidecarConfig>,
        primitive: impl Into<String>,
        runs_dir: PathBuf,
    ) -> Self {
        Self {
            inner,
            sidecars,
            primitive: primitive.into(),
            runs_dir,
        }
    }

    /// Wrap `inner` when `sidecars` is non-empty; otherwise return it unchanged.
    pub fn wrap_if_any(
        inner: Arc<dyn SandboxProvider>,
        sidecars: &[SidecarConfig],
        primitive: &str,
        runs_dir: PathBuf,
    ) -> Arc<dyn SandboxProvider> {
        if sidecars.is_empty() {
            inner
        } else {
            Arc::new(Self::new(inner, sidecars.to_vec(), primitive, runs_dir))
        }
    }
}

#[async_trait]
impl SandboxProvider for SidecarProvider {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn supports_interactive_resume(&self) -> bool {
        self.inner.supports_interactive_resume()
    }

    async fn prepare(&self, ctx: &SandboxContext<'_>) -> Result<Box<dyn SandboxSession>> {
        let host = match self.primitive.as_str() {
            "microsandbox" => GUEST_MSB_HOST,
            "local" => LOOPBACK_HOST,
            other => bail!(
                "sidecars are not supported on primitive '{other}' (supported: {})",
                crate::config::SIDECAR_PRIMITIVES.join(", ")
            ),
        };
        let sidecar_ctx = SidecarContext {
            project: ctx.project_root.to_path_buf(),
            mother_project: PathBuf::from(ctx.policy_project),
            session_id: ctx.session_id.to_owned(),
            runs_dir: self.runs_dir.clone(),
        };
        // Sidecars first: the box must find them listening when it boots.
        let mut running = start_all(&self.sidecars, &sidecar_ctx).await?;
        let inner = match self.inner.prepare(ctx).await {
            Ok(session) => session,
            Err(error) => {
                for sidecar in &mut running {
                    sidecar.stop().await;
                }
                return Err(error);
            }
        };
        let session = SidecarSession::attach(inner, running, host, &self.primitive).await?;
        Ok(Box::new(session))
    }
}

struct SidecarSession {
    inner: Option<Box<dyn SandboxSession>>,
    running: Mutex<Vec<RunningSidecar>>,
    env: BTreeMap<String, String>,
    direct_secret_env: BTreeMap<String, String>,
    /// Guest path of the staged secret env fragment (boundary-crossing only).
    env_file: Option<String>,
    /// Guest-visible path of the MCP config, when one was staged.
    mcp_config: Option<String>,
    /// Host files to remove at teardown (local only; msb cleans its own).
    host_temps: Vec<PathBuf>,
}

impl SidecarSession {
    /// Bind running sidecars to a prepared session: compute the guest env and
    /// stage the secrets. On failure everything is torn down.
    async fn attach(
        inner: Box<dyn SandboxSession>,
        running: Vec<RunningSidecar>,
        host: &str,
        primitive: &str,
    ) -> Result<Self> {
        let guest = guest_env(&running, host);
        let mut session = SidecarSession {
            inner: None,
            running: Mutex::new(running),
            env: guest.env,
            direct_secret_env: BTreeMap::new(),
            env_file: None,
            mcp_config: None,
            host_temps: Vec::new(),
        };
        let staged: Result<()> = (|| {
            if primitive == "local" {
                // No boundary: the process env is not on any argv, so set it directly.
                session.direct_secret_env = guest.secret_env;
                if let Some(json) = guest.mcp_config {
                    let path = write_stage_temp(&json, true)?;
                    session.mcp_config = Some(path.display().to_string());
                    session.host_temps.push(path);
                }
            } else {
                // Boundary-crossing: msb puts `--env` on its argv, so secrets travel
                // in a staged file (removed with the sandbox) sourced in the guest.
                session.env_file = Some(
                    inner.stage_credential_file(&env_script(&guest.secret_env), GUEST_ENV_FILE)?,
                );
                if let Some(json) = guest.mcp_config {
                    session.mcp_config =
                        Some(inner.stage_credential_file(&json, GUEST_MCP_CONFIG)?);
                }
            }
            Ok(())
        })();
        session.inner = Some(inner);
        if let Err(error) = staged {
            let _ = Box::new(session).teardown().await;
            return Err(error);
        }
        Ok(session)
    }

    fn inner(&self) -> &dyn SandboxSession {
        self.inner
            .as_deref()
            .expect("inner session is present until teardown")
    }

    /// The sidecar wiring applied to `spec` before the inner provider wraps it.
    fn decorate(&self, mut spec: CommandSpec) -> CommandSpec {
        spec.env.extend(self.env.clone());
        spec.env.extend(
            self.direct_secret_env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        if let Some(path) = &self.mcp_config {
            spec.env
                .insert(SIDECAR_MCP_CONFIG_ENV.to_owned(), path.clone());
            if crate::capability::is_claude_backend(&spec.program) {
                add_mcp_config_arg(&mut spec.args, path);
            }
        }
        if let Some(file) = &self.env_file {
            let mut args = vec![
                "-c".to_owned(),
                format!(". {file} && exec \"$0\" \"$@\""),
                spec.program,
            ];
            args.extend(spec.args);
            spec.program = "sh".to_owned();
            spec.args = args;
        }
        spec
    }
}

#[async_trait]
impl SandboxSession for SidecarSession {
    fn wrap(&self, spec: CommandSpec, mode: LaunchMode) -> Result<CommandSpec> {
        self.inner().wrap(self.decorate(spec), mode)
    }
    fn prompt_via_file(&self) -> bool {
        self.inner().prompt_via_file()
    }
    fn stage_file(&self, content: &str, guest_path: &str) -> Result<String> {
        self.inner().stage_file(content, guest_path)
    }
    fn stage_credential_file(&self, content: &str, guest_path: &str) -> Result<String> {
        self.inner().stage_credential_file(content, guest_path)
    }
    fn identity_files(&self) -> BTreeMap<String, String> {
        self.inner().identity_files()
    }
    async fn begin_batch(&self, wrapped: CommandSpec) -> Result<CommandSpec> {
        self.inner().begin_batch(wrapped).await
    }
    async fn begin_interactive(&self, wrapped: CommandSpec) -> Result<CommandSpec> {
        self.inner().begin_interactive(wrapped).await
    }
    fn session_store_root(&self) -> Option<PathBuf> {
        self.inner().session_store_root()
    }
    fn store_is_live(&self) -> bool {
        self.inner().store_is_live()
    }
    fn validate_mounts(&self) -> Result<()> {
        self.inner().validate_mounts()
    }
    fn mount_targets(&self) -> Option<Vec<PathBuf>> {
        self.inner().mount_targets()
    }
    async fn extract_session_store(&self) -> Result<()> {
        self.inner().extract_session_store().await
    }
    async fn inject_session_store(&self) -> Result<()> {
        self.inner().inject_session_store().await
    }
    async fn guest_relay_connected(&self) -> Option<bool> {
        self.inner().guest_relay_connected().await
    }
    async fn teardown(mut self: Box<Self>) -> Result<()> {
        let mut running = std::mem::take(&mut *self.running.lock().expect("sidecar lock poisoned"));
        for sidecar in &mut running {
            sidecar.stop().await;
        }
        for path in &self.host_temps {
            let _ = std::fs::remove_file(path);
        }
        match self.inner.take() {
            Some(inner) => inner.teardown().await,
            None => Ok(()),
        }
    }
}

/// `operations/runs` for `operations_dir`.
pub fn runs_dir(operations_dir: &str) -> PathBuf {
    Path::new(operations_dir).join(crate::config::RUNS_DIRNAME)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::LocalProvider;

    fn python3() -> Option<String> {
        std::process::Command::new("python3")
            .arg("-c")
            .arg("pass")
            .status()
            .ok()
            .filter(|s| s.success())
            .map(|_| "python3".to_owned())
    }

    /// A dummy sidecar: listens on `{port}`, answers each connection with the
    /// value of `$TOK` compared against nothing (it prints whether the token
    /// env is set), and spawns a grandchild `sleep` to prove group kill.
    fn dummy_sidecar(name: &str) -> SidecarConfig {
        let script = r#"
import os, socket, subprocess, sys
port = int(sys.argv[1])
subprocess.Popen(["sleep", "300"])
print("token_set=%s" % bool(os.environ.get("TOK")), flush=True)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(8)
while True:
    c, _ = s.accept()
    c.sendall(b"ok " + os.environ.get("TOK", "").encode() + b"\n"); c.close()
"#;
        SidecarConfig {
            name: name.to_owned(),
            command: vec![
                "python3".to_owned(),
                "-c".to_owned(),
                script.to_owned(),
                "{port}".to_owned(),
            ],
            token_env: "TOK".to_owned(),
            url_path: "/mcp".to_owned(),
            mcp: true,
            ready_timeout_secs: Some(15),
        }
    }

    fn ctx(dir: &Path) -> SidecarContext {
        SidecarContext {
            project: dir.to_path_buf(),
            mother_project: dir.join("mother"),
            session_id: "sess-1".to_owned(),
            runs_dir: dir.join("runs"),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "varda-sidecar-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn alive(pid: u32) -> bool {
        // SAFETY: signal 0 only checks existence.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    async fn read_banner(port: u16) -> String {
        use tokio::io::AsyncReadExt as _;
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let mut out = String::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut out))
            .await
            .unwrap()
            .unwrap();
        out
    }

    #[test]
    fn expand_command_substitutes_placeholders() {
        let ctx = SidecarContext {
            project: PathBuf::from("/w/p"),
            mother_project: PathBuf::from("/w/m"),
            session_id: "s".to_owned(),
            runs_dir: PathBuf::from("/r"),
        };
        let argv = expand_command(
            &[
                "b".to_owned(),
                "--repo".to_owned(),
                "{mother_project}".to_owned(),
                "--port={port}".to_owned(),
                "{project}/{session}".to_owned(),
            ],
            4242,
            &ctx,
        );
        assert_eq!(argv, ["b", "--repo", "/w/m", "--port=4242", "/w/p/s"]);
    }

    #[test]
    fn tokens_are_long_and_distinct() {
        let a = mint_token();
        let b = mint_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a.as_str(), b.as_str());
    }

    #[test]
    fn guest_env_names_urls_and_keeps_tokens_out_of_plain_env() {
        let sidecar = RunningSidecar {
            config: dummy_sidecar("git-hub"),
            port: 4100,
            token: Zeroizing::new("T0K".to_owned()),
            log_path: PathBuf::new(),
            child: None,
            pgid: None,
        };
        let env = guest_env(std::slice::from_ref(&sidecar), GUEST_MSB_HOST);
        assert_eq!(
            env.env["GIT_HUB_URL"],
            "http://host.microsandbox.internal:4100/mcp"
        );
        assert_eq!(env.env[SIDECAR_HOST_ENV], GUEST_MSB_HOST);
        assert!(env.env.values().all(|v| !v.contains("T0K")));
        assert_eq!(env.secret_env["GIT_HUB_TOKEN"], "T0K");
        let mcp: serde_json::Value =
            serde_json::from_str(env.mcp_config.as_deref().unwrap()).unwrap();
        assert_eq!(
            mcp["mcpServers"]["git-hub"]["headers"]["Authorization"],
            "Bearer T0K"
        );
        assert_eq!(mcp["mcpServers"]["git-hub"]["type"], "http");
    }

    #[test]
    fn decorate_sources_the_secret_file_and_adds_mcp_config_for_claude() {
        let session = SidecarSession {
            inner: Some(Box::new(crate::sandbox::LocalSession)),
            running: Mutex::new(Vec::new()),
            env: BTreeMap::from([("GIT_URL".to_owned(), "http://h:1/mcp".to_owned())]),
            direct_secret_env: BTreeMap::new(),
            env_file: Some(GUEST_ENV_FILE.to_owned()),
            mcp_config: Some(GUEST_MCP_CONFIG.to_owned()),
            host_temps: Vec::new(),
        };
        let spec = session.decorate(CommandSpec {
            program: "claude".to_owned(),
            args: vec!["-p".to_owned()],
            env: BTreeMap::new(),
            cwd: None,
        });
        assert_eq!(spec.program, "sh");
        assert_eq!(
            spec.args,
            [
                "-c",
                ". /opt/varda/.sidecar-env && exec \"$0\" \"$@\"",
                "claude",
                "--mcp-config",
                GUEST_MCP_CONFIG,
                "-p"
            ]
        );
        assert_eq!(spec.env["GIT_URL"], "http://h:1/mcp");
        assert_eq!(spec.env[SIDECAR_MCP_CONFIG_ENV], GUEST_MCP_CONFIG);
        assert!(!spec.args.iter().any(|a| a.contains("TOKEN")));

        // A non-claude program gets the env but no claude flag.
        let spec = session.decorate(CommandSpec {
            program: "codex".to_owned(),
            args: vec!["exec".to_owned()],
            env: BTreeMap::new(),
            cwd: None,
        });
        assert_eq!(&spec.args[2..], ["codex", "exec"]);
    }

    #[test]
    fn mcp_config_joins_an_existing_mcp_config_list() {
        let mut args: Vec<String> = ["-p", "--mcp-config", "/w/.mcp.json", "--add-dir", "/w"]
            .map(str::to_owned)
            .to_vec();
        add_mcp_config_arg(&mut args, "/opt/varda/sidecar-mcp.json");
        assert_eq!(
            args,
            [
                "-p",
                "--mcp-config",
                "/w/.mcp.json",
                "/opt/varda/sidecar-mcp.json",
                "--add-dir",
                "/w"
            ]
        );
        let mut args = vec!["-p".to_owned()];
        add_mcp_config_arg(&mut args, "/x.json");
        assert_eq!(args, ["--mcp-config", "/x.json", "-p"]);
    }

    #[tokio::test]
    async fn microsandbox_session_gets_host_rule_and_secrets_stay_off_the_argv() {
        let sidecar = RunningSidecar {
            config: dummy_sidecar("git"),
            port: 4200,
            token: mint_token(),
            log_path: PathBuf::new(),
            child: None,
            pgid: None,
        };
        let token = sidecar.token.to_string();
        // Offline box (no egress, no broker): the sidecar alone must open `host`.
        let inner = Box::new(crate::sandbox::test_microsandbox_session(Vec::new()));
        let session = SidecarSession::attach(inner, vec![sidecar], GUEST_MSB_HOST, "microsandbox")
            .await
            .unwrap();
        let wrapped = session
            .wrap(
                CommandSpec {
                    program: "claude".to_owned(),
                    args: vec!["-p".to_owned()],
                    env: BTreeMap::new(),
                    cwd: None,
                },
                LaunchMode::Batch,
            )
            .unwrap();
        let argv = wrapped.args.join(" ");
        assert!(
            wrapped
                .args
                .windows(2)
                .any(|w| w[0] == "--net-rule" && w[1] == "allow@host"),
            "{argv}"
        );
        assert!(
            wrapped
                .args
                .windows(2)
                .any(|w| w[0] == "--net-default-egress" && w[1] == "deny"),
            "{argv}"
        );
        assert!(
            argv.contains("GIT_URL=http://host.microsandbox.internal:4200/mcp"),
            "{argv}"
        );
        assert!(argv.contains(&format!(":{GUEST_ENV_FILE}")), "{argv}");
        assert!(argv.contains(&format!(":{GUEST_MCP_CONFIG}")), "{argv}");
        assert!(
            argv.contains("--mcp-config /opt/varda/sidecar-mcp.json"),
            "{argv}"
        );
        assert!(!argv.contains(&token), "token leaked onto the msb argv");
        // The staged env file carries the token; clean the host temps without
        // `teardown` (which would shell out to `msb`).
        let mut found = false;
        for pair in wrapped.args.windows(2).filter(|w| w[0] == "--copy-file") {
            let (host, guest) = pair[1].rsplit_once(':').unwrap();
            if guest == GUEST_ENV_FILE {
                let script = std::fs::read_to_string(host).unwrap();
                assert_eq!(script, format!("export GIT_TOKEN='{token}'\n"));
                found = true;
            }
            let _ = std::fs::remove_file(host);
        }
        assert!(found);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dummy_sidecar_starts_gets_token_logs_and_its_group_is_killed() {
        if python3().is_none() {
            eprintln!("skipping: python3 not available");
            return;
        }
        let dir = temp_dir("lifecycle");
        let ctx = ctx(&dir);
        let mut sidecar = tokio::time::timeout(
            Duration::from_secs(30),
            RunningSidecar::start(&dummy_sidecar("git"), &ctx),
        )
        .await
        .expect("start is bounded")
        .expect("dummy sidecar starts");
        let pid = sidecar.pid().unwrap();
        // The token reached the process through its env.
        let banner = read_banner(sidecar.port).await;
        assert_eq!(banner.trim(), format!("ok {}", sidecar.token.as_str()));
        // The log exists, names the argv, and never contains the token.
        let log_path = dir.join("runs").join("sess-1.git.log");
        assert_eq!(sidecar.log_path, log_path);
        let token = sidecar.token.to_string();
        tokio::time::timeout(Duration::from_secs(10), sidecar.stop())
            .await
            .expect("stop is bounded");
        let log = std::fs::read_to_string(&log_path).unwrap();
        assert!(log.contains("sidecar=git"), "{log}");
        assert!(log.contains("token_set=True"), "{log}");
        assert!(!log.contains(&token), "token leaked into the log");
        assert!(!alive(pid), "sidecar survived stop");
        // The grandchild `sleep` was in the same group and died with it.
        let out = std::process::Command::new("pgrep")
            .args(["-g", &pid.to_string()])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).trim().is_empty(),
            "process group not empty after stop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_sidecar_that_never_listens_times_out_and_is_killed() {
        let dir = temp_dir("timeout");
        let config = SidecarConfig {
            name: "mute".to_owned(),
            command: vec!["sleep".to_owned(), "300".to_owned()],
            token_env: "TOK".to_owned(),
            url_path: String::new(),
            mcp: false,
            ready_timeout_secs: Some(1),
        };
        let started = std::time::Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(15),
            RunningSidecar::start(&config, &ctx(&dir)),
        )
        .await
        .expect("bounded")
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(format!("{error:#}").contains("did not accept connections"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_sidecar_that_exits_early_fails_fast() {
        let dir = temp_dir("exit");
        let config = SidecarConfig {
            name: "dead".to_owned(),
            command: vec!["sh".to_owned(), "-c".to_owned(), "exit 3".to_owned()],
            token_env: "TOK".to_owned(),
            url_path: String::new(),
            mcp: false,
            ready_timeout_secs: Some(60),
        };
        let started = std::time::Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(15),
            RunningSidecar::start(&config, &ctx(&dir)),
        )
        .await
        .expect("bounded")
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(format!("{error:#}").contains("exited before it was ready"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sidecar that spawns a child and then exits (crash, or a daemonizing
    /// launcher) must still have its process group killed: `wait_ready` reaps
    /// the leader via `try_wait`, after which `Child::id()` is `None` — the
    /// group kill must not depend on it.
    #[cfg(unix)]
    #[tokio::test]
    async fn early_exit_with_a_grandchild_still_kills_the_group() {
        let dir = temp_dir("orphan");
        let pid_file = dir.join("grandchild.pid");
        let config = SidecarConfig {
            name: "crash".to_owned(),
            command: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("sleep 300 & echo $! > {}; exit 3", pid_file.display()),
            ],
            token_env: "TOK".to_owned(),
            url_path: String::new(),
            mcp: false,
            ready_timeout_secs: Some(1),
        };
        let error = tokio::time::timeout(
            Duration::from_secs(15),
            RunningSidecar::start(&config, &ctx(&dir)),
        )
        .await
        .expect("bounded")
        .unwrap_err();
        assert!(format!("{error:#}").contains("exited before it was ready"));
        // The leader is dead and reaped; the grandchild it left in the group
        // must not survive the failed start.
        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            // A killed orphan can linger as a zombie until init reaps it.
            let zombie = std::process::Command::new("ps")
                .args(["-o", "state=", "-p", &pid.to_string()])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().starts_with('Z'))
                .unwrap_or(false);
            if !alive(pid) || zombie {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "grandchild {pid} survived the sidecar's early exit"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn provider_starts_sidecars_before_the_session_and_stops_them_at_teardown() {
        if python3().is_none() {
            eprintln!("skipping: python3 not available");
            return;
        }
        let dir = temp_dir("provider");
        let provider = SidecarProvider::new(
            Arc::new(LocalProvider),
            vec![dummy_sidecar("git")],
            "local",
            dir.join("runs"),
        );
        let project = dir.display().to_string();
        let sandbox_ctx = SandboxContext {
            project_root: &dir,
            route_glob: "",
            agent_kind: crate::config::AgentKind::Acp,
            session_id: "sess-2",
            task_path: "t.md",
            task_id: Some(1),
            policy_project: &project,
            session_log_path: None,
            credentials: None,
        };
        let session = tokio::time::timeout(Duration::from_secs(30), provider.prepare(&sandbox_ctx))
            .await
            .expect("bounded")
            .expect("prepare");
        let spec = session
            .wrap(
                CommandSpec {
                    program: "true".to_owned(),
                    args: Vec::new(),
                    env: BTreeMap::new(),
                    cwd: None,
                },
                LaunchMode::Batch,
            )
            .unwrap();
        // local: plain env, token in the process env (not argv), loopback URL.
        let url = spec.env["GIT_URL"].clone();
        assert!(url.starts_with("http://127.0.0.1:") && url.ends_with("/mcp"));
        let token = spec.env["GIT_TOKEN"].clone();
        assert_eq!(token.len(), 64);
        assert!(spec.args.iter().all(|a| !a.contains(&token)));
        let mcp_path = PathBuf::from(&spec.env[SIDECAR_MCP_CONFIG_ENV]);
        assert!(std::fs::read_to_string(&mcp_path).unwrap().contains(&token));
        let port: u16 = url
            .trim_start_matches("http://127.0.0.1:")
            .trim_end_matches("/mcp")
            .parse()
            .unwrap();
        assert_eq!(read_banner(port).await.trim(), format!("ok {token}"));

        tokio::time::timeout(Duration::from_secs(15), session.teardown())
            .await
            .expect("bounded")
            .unwrap();
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err(),
            "sidecar still listening after teardown"
        );
        assert!(!mcp_path.exists(), "local MCP config left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_a_running_sidecar_kills_it() {
        if python3().is_none() {
            eprintln!("skipping: python3 not available");
            return;
        }
        let dir = temp_dir("drop");
        let sidecar = tokio::time::timeout(
            Duration::from_secs(30),
            RunningSidecar::start(&dummy_sidecar("git"), &ctx(&dir)),
        )
        .await
        .expect("bounded")
        .expect("start");
        let pid = sidecar.pid().unwrap();
        drop(sidecar);
        // SIGKILL is immediate; the group should be empty within moments.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let out = std::process::Command::new("pgrep")
                .args(["-g", &pid.to_string()])
                .output()
                .unwrap();
            if String::from_utf8_lossy(&out.stdout).trim().is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "process group survived drop"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
