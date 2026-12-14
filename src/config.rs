//! Varda configuration loading and initialization.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config_approval;

pub const VARDA_HOME_ENV: &str = "VARDA_HOME";
pub const CONFIG_FILENAME: &str = "config.toml";
pub const OPERATIONS_DIRNAME: &str = "operations";
pub const TASKS_DIRNAME: &str = "tasks";
pub const RECAPS_DIRNAME: &str = "recaps";
pub const RUNS_DIRNAME: &str = "runs";
pub const OPERATIONS_README: &str = "README.md";
/// Fallback sandbox provider when neither a route nor defaults specify one.
/// Wired into task execution in a later `SandboxProvider` milestone (M1).
#[allow(dead_code)]
pub const DEFAULT_SANDBOX_PROVIDER: &str = "local";

/// The ONLY hosts a Claude net-restricted sandboxed resident may reach.
///
/// The resident is a CLOUD LLM agent that cannot function without reaching its
/// provider API, so a fully net-denied box would be inert. Rather than open the
/// network, `enforce_resident_launch` permits egress ONLY to the selected agent's
/// fixed LLM-endpoint allowlist and denies everything else — crucially
/// `github.com` and any other host — so there is still NO `git push` and NO
/// arbitrary-host exfiltration.
///
/// Matching is a case-insensitive EXACT host comparison (see `enforce_resident_launch`):
/// no wildcard/suffix matching, so a look-alike like `api.openai.com.attacker.com`
/// stays denied.
///
/// `platform.claude.com` is required from Claude Code v2.x onward: startup runs a
/// hard connectivity/entitlement preflight against it and aborts (exit 1,
/// "Unable to connect to Anthropic services") if it is unreachable. It is
/// Anthropic-owned — the same trust surface as `api.anthropic.com`, NOT a
/// git-push/exfil vector like `github.com` — so allowing it keeps the resident's
/// "LLM-provider endpoints only" posture intact. (msb enforces egress by SNI, so
/// this host is denied even though it shares Anthropic's edge IP with the API host.)
pub const CLAUDE_RESIDENT_EGRESS_ALLOWLIST: &[&str] =
    &["api.anthropic.com", "platform.claude.com"];

/// The ONLY hosts a Codex/OpenAI net-restricted sandboxed resident may reach.
pub const CODEX_RESIDENT_EGRESS_ALLOWLIST: &[&str] =
    &["api.openai.com", "chatgpt.com", "auth.openai.com"];

/// The known-safe Copilot resident endpoint set.
///
/// Intentionally empty today: Copilot needs endpoints that overlap GitHub, and a
/// blanket `github.com` allow rule would create a resident push/exfiltration route.
/// Until exact non-push Copilot auth/API hosts are proven, Copilot resident mode
/// fails closed. Ordinary worker sandboxes can still opt into broader egress via
/// route/user policy; this resident inventory is deliberately stricter.
pub const COPILOT_RESIDENT_EGRESS_ALLOWLIST: &[&str] = &[];

pub(crate) const DEFAULT_CONFIG: &str = r#"[defaults]
timeout_seconds = 600
operations_dir = "operations"
# M10 cooperative execution bounds (replace the old hard wall-clock kill):
idle_timeout_seconds = 180  # cancel only after this many seconds of total silence
max_seconds = "none"        # soft total ceiling across all continuations; "none" = no ceiling
max_continuations = 0       # auto-resume hops; 0 = OFF (default). See note: only enable for agents that signal "done" by omitting a resume command
max_tool_calls = 0          # reserved; non-zero warns but is not enforced yet

[[routes]]
glob = "**"
agents = ["codex"]
# sandbox = "devcontainer"
# env = { GCLOUD_PROJECT = "example-project" }  # trusted, non-secret per-route env

# [routes.orchestration]  # optional per-route override; replaces [orchestration]
# enabled = false
# max_depth = 1
# max_fanout = 1
# global_child_budget = 2

# Sandboxed resident route (self-hosting orchestrator — `varda orchestrate`).
# The resident runs INSIDE an isolating sandbox with a DEDICATED workspace mounted
# rw; it drives workers and merges their branches IN-BOX against that mount. Blast
# radius = the local, un-pushed workspace + the capped worker budget. This supersedes
# the old un-sandboxed `local` resident example — the four load-bearing gates are
# asserted in code before launch and a violation FAILS LOUDLY:
#   G1  dedicated rw workspace mount (never $HOME / a home-ancestor / ~/dev /
#       anything overlapping ~/.varda or $VARDA_HOME)
#   G2  isolating sandbox (never `local`), net-restricted to the selected resident
#       agent's exact LLM-endpoint allowlist ONLY (github.com etc. stay denied — no
#       push, no exfil), and NO push credential
#       (nothing that lets the box authenticate `git push` to a remote)
#   G7  broker caps bound the worker fan-out (see [routes.orchestration] below)
# Pushing back out happens on the HOST: by hand, or through the optional `git`
# sidecar below (gcp-broker runs on the host with your git/gh credentials; the box
# only gets a per-session bearer token and the git_push / gh_pr_* MCP tools;
# protected branches are refused and merges are approved on the host).
#
# [sandboxes.orchestration]
# image = "your-dev-image:latest"
# primitive = "microsandbox"    # strict egress enforcement — NEVER "local"; docker may only be used with egress = []
# egress = ["api.anthropic.com", "platform.claude.com"]  # resident agent's exact LLM endpoints ONLY — no wildcard/github.com
#
# [[sandboxes.orchestration.sidecars]]   # optional: resident GitHub access (docs/orchestration.md)
# name = "git"
# command = ["gcp-broker", "serve", "--git-only", "--repo", "{mother_project}", "--port", "{port}"]
# token_env = "GCP_BROKER_BEARER_TOKEN"
# url_path = "/mcp"
# mcp = true                    # registered with a Claude resident via --mcp-config
# ready_timeout_secs = 30
#
# [[routes]]
# glob = "/path/to/orchestration/workspace/**"
# agents = ["claude"]           # Claude resident; Codex uses api.openai.com/chatgpt.com/auth.openai.com.
#                               # Copilot resident is unsupported until exact non-push endpoints are known.
# sandbox = "orchestration"
# mounts = ["/path/to/orchestration/workspace:/workspace:rw"]  # dedicated rw workspace
#
# [routes.orchestration]
# enabled = true
# max_depth = 1                 # resident depth0 -> workers depth1; worker spawns hit DepthExceeded
# max_fanout = 16               # one resident can launch a full worker/reviewer/resolver wave
# global_child_budget = 64      # multi-wave interactive sessions keep headroom
# deny_sandboxes = ["local"]    # spawned workers must never land un-sandboxed

[agents.codex]
kind = "acp"
command = "codex"
args = ["exec", "--cd", ".", "--add-dir", "{varda_project}", "--add-dir", "{varda_home}", "--sandbox", "workspace-write", "-"]
streams_output = true  # Codex streams live output; leave false/unset for buffered agents.
interactive_command = "sh"
interactive_args = ["-c", "codex \"$(cat $VARDA_PROMPT_FILE)\" -C {project} --add-dir {varda_project} --add-dir {varda_home} -s workspace-write"]
resume_command_template = "codex resume -C {project} --add-dir {varda_project} --add-dir {varda_home} -s workspace-write {external_session_id}"

[agents.claude]
kind = "acp"
command = "claude"
args = ["-p", "--permission-mode", "acceptEdits", "--add-dir", "{project}", "--add-dir", "{varda_project}", "--add-dir", "{varda_home}"]
interactive_command = "sh"
interactive_args = ["-c", "claude \"$(cat $VARDA_PROMPT_FILE)\" --add-dir {project} --add-dir {varda_project} --add-dir {varda_home} --permission-mode acceptEdits"]
resume_command_template = "claude --resume {external_session_id} --add-dir {project} --add-dir {varda_project} --add-dir {varda_home} --permission-mode acceptEdits \"{prompt}\""
# interpreter_agent = "codex"  # optional: agent for post-interactive recap interpretation

[agents.copilot]
kind = "acp"
command = "sh"
args = ["-c", "copilot -p \"$(cat)\" --allow-all-tools --add-dir {project} --add-dir {varda_project} --add-dir {varda_home} -s"]
interactive_command = "sh"
interactive_args = ["-c", "copilot \"$(cat $VARDA_PROMPT_FILE)\" --allow-all-tools --add-dir {project} --add-dir {varda_project} --add-dir {varda_home}"]
resume_command_template = "copilot --resume={external_session_id} --add-dir {project} --add-dir {varda_project} --add-dir {varda_home} --allow-all-tools"

[agents.opencode]
kind = "acp"
# opencode reads AGENTS.md natively as project instructions. `--auto` auto-approves
# permissions (headless/unsupervised) — the equivalent of claude bypassPermissions /
# copilot --allow-all-tools. The prompt is piped on stdin and passed as the positional
# message via "$(cat)" (mirrors the copilot launcher). opencode supports a single
# working dir via `--dir`; there is no `--add-dir` equivalent, so {varda_project} /
# {varda_home} are not mounted in this first pass.
command = "sh"
args = ["-c", "opencode run --auto --dir {project} \"$(cat)\""]
interactive_command = "sh"
interactive_args = ["-c", "opencode run -i \"$(cat $VARDA_PROMPT_FILE)\" --dir {project} --auto"]
# Resume is unwired in this first pass: opencode stores sessions in a SQLite database
# (~/.local/share/opencode/opencode.db), not per-session JSONL files, so Varda can't
# discover the session id by scanning the filesystem the way it does for claude/codex/
# copilot. Use `opencode run --continue` (last session) or `opencode session` to list
# and resume manually. Uncomment once FS-based (or JSON-output) session discovery lands:
# resume_command_template = "opencode run --session {external_session_id} --dir {project} --auto"

[agents.shell]
kind = "acp"
command = "sh"
args = ["-c", "cat"]
interactive_command = "sh"
interactive_args = ["-i"]
skip_recap = true  # bare interactive shell (vmsbsh/vdocksh): no Varda recap to produce, so skip the interpreter pass

# Scoped credential examples: sources are host env vars, named secrets, or
# host-minted command output; targets are in-box env vars or read-only files.
# Secret NAMES only here — never paste a resolved secret value into config.toml.
#
# Static env source -> in-box env target.
# [[agents.claude.credentials]]
# from_env = "CLAUDE_SANDBOX_TOKEN"
# env = "ANTHROPIC_API_KEY"
#
# Secret-store source -> read-only file target.
# [[agents.claude.credentials]]
# from_secret = "gcp-service-account-json"
# file = "/home/agent/.config/gcloud/application_default_credentials.json"
#
# GCP deploy with an impersonated, host-minted token; run
# `gcloud run deploy SERVICE --source . --project "$GCLOUD_PROJECT"` in the box.
# [[agents.claude.credentials]]
# command = "gcloud auth print-access-token --impersonate-service-account=deployer@example-project.iam.gserviceaccount.com"
# env = "CLOUDSDK_AUTH_ACCESS_TOKEN"
# [[agents.claude.credentials]]
# command = "gcloud auth print-access-token --impersonate-service-account=deployer@example-project.iam.gserviceaccount.com"
# env = "GOOGLE_OAUTH_ACCESS_TOKEN"
#
# Terraform Cloud API token from the host secret store.
# [[agents.claude.credentials]]
# from_secret = "tfc-token"
# env = "TF_TOKEN_app_terraform_io"
#
# Azure DevOps PAT from the host secret store.
# [[agents.claude.credentials]]
# from_secret = "azdo-pat"
# env = "AZURE_DEVOPS_EXT_PAT"
#
# Azure CLI service principal via env, or a host-minted access token.
# [[agents.claude.credentials]]
# from_secret = "azure-client-id"
# env = "AZURE_CLIENT_ID"
# [[agents.claude.credentials]]
# from_secret = "azure-client-secret"
# env = "AZURE_CLIENT_SECRET"
# [[agents.claude.credentials]]
# from_secret = "azure-tenant-id"
# env = "AZURE_TENANT_ID"
# [[agents.claude.credentials]]
# command = "az account get-access-token --query accessToken -o tsv"
# env = "AZURE_TOKEN"
#
# Command-minted credential with refresh hint.
# [[agents.claude.credentials]]
# command = "security find-generic-password -w -s varda-sandbox-token"
# env = "CUSTOM_SANDBOX_TOKEN"
# refresh_seconds = 1800

[roles.tester]
backend = "codex"
instructions = """
You are the tester agent. Your role is to verify an implementation after the implementation agent has finished.

Tester workflow:
- Read the task, any attached plan, existing recaps, and the current project state before deciding what to test.
- Define a concise test plan in your recap before or while executing it.
- Execute the practical checks needed to verify the implementation, using the project's existing verification commands when available.
- Decide explicitly whether the original task is complete.
- If verification succeeds, state that the implementation is verified and what evidence supports that decision.
- If verification fails, update the task with the failed checks and required follow-up when the task file is writable. In all cases, include the failed checks, exact follow-up work, and the suggested next agent to re-run the task.
- Only request user interaction when verification is blocked by missing information, credentials, environment access, or a decision that an agent cannot make."""

[git]
auto_commit = true

# [sandboxes.devcontainer]
# image_from = "devcontainer"          # use .devcontainer image/build only
# primitive = "docker"
# env = { GCLOUD_PROJECT = "example-project" }
#
# [sandboxes.custom]
# build = "./Dockerfile.varda"         # build at prepare time and run that image
# primitive = "docker"
#
# [orchestration]                      # safe defaults when omitted: disabled
# enabled = true                       # allow sandboxed masters to request subtasks
# max_depth = 2
# max_fanout = 4                       # sibling cap per parent
# global_child_budget = 16
# deny_sandboxes = ["local"]           # spawned children must remain isolated
#
# Repo-local task definitions live under `.varda/tasks/`; repo workflow rules can
# live in `.varda/config.toml`. Runtime state stays in the central Varda home.
"#;

const OPERATIONS_README_CONTENT: &str = r#"# Varda Operations

This folder contains task files, agent recaps, and run records managed by Varda.

- `tasks/`: markdown tasks with YAML frontmatter, grouped by project folder.
- `recaps/`: end-user recaps produced by agents.
- `runs/`: run metadata and notification records.
"#;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    pub defaults: Defaults,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentConfig>,
    #[serde(default)]
    pub roles: BTreeMap<String, RoleConfig>,
    #[serde(default)]
    pub git: GitConfig,
    #[serde(default, skip_serializing_if = "NotifyConfig::is_empty")]
    pub notify: NotifyConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sandboxes: BTreeMap<String, SandboxConfig>,
    /// Credential-injector secret catalog (`[secrets.NAME]`): host resolvers,
    /// hosts, headers and paths. Trusted central config only; a
    /// repo-committed `.varda` may narrow it, never add (see
    /// [`crate::secrets::narrow_secrets`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, crate::secrets::SecretConfig>,
    /// Nested-orchestration (M8) defaults: whether a sandboxed master may request
    /// sub-task spawns and the caps that bound them. Safe default: spawning
    /// disabled, `local` sandbox denied. A `[[routes]]` entry may override this
    /// wholesale for the code it matches (see [`Config::resolve_orchestration_for`]).
    #[serde(
        default,
        skip_serializing_if = "crate::orchestration::OrchestrationPolicy::is_default"
    )]
    pub orchestration: crate::orchestration::OrchestrationPolicy,
    /// Shareable config bundles: other TOML fragment files whose `[[routes]]` /
    /// `[sandboxes.*]` / `[agents.*]` get merged into this config at load time.
    /// See [`resolve_includes`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<IncludeEntry>,
    /// Host commands this config (plus everything it includes) requires to be
    /// present on `$PATH`. Validated at config-load time by [`validate_requirements`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_commands: Vec<String>,
    /// Secret names this config (plus everything it includes) requires to be
    /// resolvable via `fnox get NAME`. Validated at config-load time by
    /// [`validate_requirements`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_secrets: Vec<String>,
    /// Issue-tracker backends (`[[trackers]]`). CENTRAL config only: a repo-committed
    /// `.varda` is refused if it declares one (see [`reject_varda_central_fields`]).
    /// Validated at load by [`validate_trackers`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trackers: Vec<TrackerConfig>,
}

/// Host-only delivery settings for interactive notifications.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotifyConfig {
    #[serde(default)]
    pub command: Vec<String>,
}

impl NotifyConfig {
    fn is_empty(&self) -> bool {
        self.command.is_empty()
    }
}

/// One entry in `Config::include`: either a bare path string, or a
/// `{path, sha256}` table. When `sha256` is present, [`resolve_includes`]
/// hashes the fragment's bytes at load time and refuses (or, in a read-only
/// diagnostic, warns) on a mismatch — see [`VerifyMode`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum IncludeEntry {
    Path(String),
    Detailed {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
}

impl IncludeEntry {
    /// The include path exactly AS WRITTEN in config (never the
    /// expanded/resolved value) — safe to embed in error messages.
    pub fn path(&self) -> &str {
        match self {
            IncludeEntry::Path(path) => path,
            IncludeEntry::Detailed { path, .. } => path,
        }
    }

    /// The pinned digest, if this entry declared one.
    fn sha256_pin(&self) -> Option<&str> {
        match self {
            IncludeEntry::Path(_) => None,
            IncludeEntry::Detailed { sha256, .. } => sha256.as_deref(),
        }
    }
}

/// A `sha256` pin must be exactly 64 lowercase hex characters. Anything else
/// (wrong length, uppercase, non-hex) is a typo or a copy-paste mistake from
/// a tool that emits uppercase digests — reject it at parse time rather than
/// let it silently degrade into "no pin" (it would still parse as a `String`)
/// or into a permanent, unexplainable mismatch.
fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate every `include[].sha256` pin declared by the CENTRAL config at
/// parse time — before any fragment file is read. Runs on both Tier 1
/// (`load_config`) and Tier 2 (`resolve_config`) since it only inspects the
/// already-parsed central config, never a fragment.
fn validate_include_pin_formats(config: &Config) -> Result<()> {
    for entry in &config.include {
        if let Some(pin) = entry.sha256_pin()
            && !is_valid_sha256_hex(pin)
        {
            bail!(
                "config include entry {} has a malformed sha256 pin ('{pin}'): \
                 expected exactly 64 lowercase hex characters",
                entry.path()
            );
        }
    }
    Ok(())
}

/// Controls how [`resolve_includes`] reacts to a pinned include whose
/// fragment bytes don't match its `sha256`.
///
/// This is an explicit, named choice required at every Tier-2 call site — not
/// an ambient flag, thread-local, or env var — because the distinction is
/// security-relevant: a command that launches or dispatches work must never
/// silently inherit the degraded diagnostic behavior. [`Default`] is the
/// strict variant, so a future call site that forgets to choose gets the
/// safe behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerifyMode {
    /// Refuse to load on any pin mismatch. Required for anything that
    /// launches or dispatches work (task run, orchestrate, plan, resume, …).
    #[default]
    Strict,
    /// Warn loudly and continue with the unverified fragment content.
    /// Reserved for read-only diagnostics (`inspect`, `doctor`) that must
    /// keep reporting the true route/agent/sandbox even when a bundle has
    /// drifted — a diagnostic that refuses is worse than one that reports
    /// clearly-labeled unverified content.
    DiagnosticDegraded,
}

/// The subset of [`Config`] an included TOML fragment file may declare.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConfigFragment {
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub sandboxes: BTreeMap<String, SandboxConfig>,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentConfig>,
    #[serde(default)]
    pub requires_commands: Vec<String>,
    #[serde(default)]
    pub requires_secrets: Vec<String>,
    /// Trackers declared by an included fragment (the include list is itself
    /// central config, so these are accepted). A central tracker of the same
    /// name wins.
    #[serde(default)]
    pub trackers: Vec<TrackerConfig>,
    /// Captured ONLY so [`parse_and_process_fragment`] can refuse it: the
    /// `[secrets.*]` catalog is trusted central config, never a fragment.
    #[serde(default)]
    pub secrets: BTreeMap<String, crate::secrets::SecretConfig>,
    /// A fragment may NOT itself declare further includes — see the nested-include
    /// rejection in [`resolve_includes`]. Captured here (rather than left to be
    /// silently dropped as an unknown field) purely so that rejection can fire.
    #[serde(default)]
    pub include: Vec<IncludeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleConfig {
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Defaults {
    /// DEPRECATED single-session wall-clock ceiling. Retained as a back-compat
    /// alias: when `max_seconds` is unset, this feeds [`Defaults::effective_max_seconds`].
    /// The M10 cooperative-bounds model replaces the old hard-kill with an idle
    /// watchdog + auto-resume loop + soft budget, so this value no longer hard-kills
    /// a productive session mid-work.
    pub timeout_seconds: u64,
    pub operations_dir: String,
    /// M10 idle watchdog: cancel a session only after this many seconds of total
    /// silence (no stdout/stderr activity). Productive long runs never trip it; a
    /// wedged/hung child does. Default 180.
    #[serde(default = "default_idle_timeout_seconds")]
    pub idle_timeout_seconds: u64,
    /// M10 soft total ceiling across the WHOLE task (all auto-resume continuations).
    /// Accepts an integer number of seconds or the string `"none"` (no ceiling).
    /// Unset ⇒ fall back to the deprecated `timeout_seconds` alias. On exceed, the
    /// loop STOPS and the task is marked `needs_user` with the accumulated recap —
    /// never a mid-work kill.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_seconds: Option<MaxSeconds>,
    /// M10 max auto-resume hops (fresh continuation sessions) for one task.
    /// Default 0 = auto-resume OFF: `resume_command.is_some()` is not a reliable
    /// "more work" signal (a real agent's session is always resumable), so it is an
    /// explicit opt-in for workflows whose agent signals "done" by omitting a resume
    /// command.
    #[serde(default = "default_max_continuations")]
    pub max_continuations: u32,
    /// Reserved M10 tool-call budget across the whole task. `0` = unlimited.
    /// Non-zero values warn at run time but are not enforced yet because the
    /// current agent stream does not expose a reliable tool-call count.
    #[serde(default)]
    pub max_tool_calls: u64,
    /// Default sandbox provider applied to routes that do not set their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// M6b hardening floor knobs — all clamp the UNTRUSTED `.varda` origin only;
    /// the central `config.toml` (routes/sandboxes) stays trusted.
    ///
    /// Allow a `.varda` to select `primitive = "local"` (escape the box). Default
    /// false: an attacker-influenceable `.varda` must never opt out of isolation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_local_varda: bool,
    /// Allow a `.varda` mount to be writable. Default false: `.varda` mounts are
    /// forced `:ro`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_varda_writable_mounts: bool,
    /// Egress ceiling: if set, a `.varda` may not widen egress beyond this host
    /// allow-list. `None` ⇒ no ceiling clamp (still bounded by the trusted route).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ceiling: Option<Vec<String>>,
    /// Curated, READ-ONLY identity/context mounts — the sanctioned way to tell the
    /// agent "who the user is" WITHOUT mounting credential dirs. Each entry is a
    /// specific FILE (never a dir) following the `source[:target][:mode]` grammar,
    /// e.g. `"~/.claude/CLAUDE.md:/root/CLAUDE.md:ro"`. The credential-file denylist
    /// still applies so a `.credentials.json` can never sneak in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_context: Vec<String>,
    /// M11 git-identity forwarding. When true, forward the host SSH agent SOCKET
    /// (`$SSH_AUTH_SOCK`) into the box so `git push` signs/authenticates on the
    /// host and private keys never enter it. Off by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub forward_ssh_agent: bool,
    /// M11 git-identity forwarding: read-only `user.name` / `user.email` handed to
    /// the box as `GIT_AUTHOR_*`/`GIT_COMMITTER_*` env so commits are attributed
    /// correctly without mounting `~/.gitconfig`. Unset ⇒ not forwarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_user_email: Option<String>,
    /// Host directory under which each spawned worker's isolated checkout
    /// (`wip-<slug>/`) is created. Supports `~` and `${env:NAME}`; must be
    /// absolute. Unset ⇒ [`default_worktree_root`]
    /// (`$XDG_STATE_HOME/varda/worktrees`, else `~/.local/state/varda/worktrees`).
    /// Refused at load when it overlaps the control plane (`~/.varda`,
    /// `$VARDA_HOME`) or a credential store: the checkout is mounted rw into
    /// the worker's sandbox, and the mount denylist would refuse it anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<String>,
}

/// serde `skip_serializing_if` helper: omit `false` booleans so the default
/// config round-trips without emitting the new hardening keys.
fn is_false(value: &bool) -> bool {
    !*value
}

/// The two forms the M10 `max_seconds` soft ceiling may take in config/frontmatter:
/// an explicit integer number of seconds, or the keyword `"none"` (no ceiling).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MaxSeconds {
    /// `max_seconds = 1200`
    Seconds(u64),
    /// `max_seconds = "none"` — no soft total ceiling (loop until other bounds hit).
    Keyword(String),
}

fn default_idle_timeout_seconds() -> u64 {
    180
}

fn default_max_continuations() -> u32 {
    // Auto-resume is OFF by default. The loop's "more work" trigger is
    // `resume_command.is_some()`, but real headless agents (codex/copilot with a
    // resume template) produce a resume command on EVERY natural completion — a
    // session is always resumable — so a non-zero default would loop every task up
    // to the cap. It is an explicit opt-in for workflows whose agent signals "done"
    // by OMITTING a resume command.
    0
}

impl Defaults {
    /// Resolve the M10 soft total ceiling in seconds. `None` means "no ceiling"
    /// (the loop is bounded only by `max_continuations` / `max_tool_calls`).
    ///
    /// Precedence: an explicit `max_seconds` wins; when unset, fall back to the
    /// deprecated `timeout_seconds` alias (treating `0` as "no ceiling").
    ///
    /// Consumed by the M10 runner auto-resume loop (landing as the next increment)
    /// and by the config tests; `allow(dead_code)` until the runner side is wired.
    #[allow(dead_code)]
    pub fn effective_max_seconds(&self) -> Option<u64> {
        match &self.max_seconds {
            Some(over) => effective_max_seconds(over, self.timeout_seconds),
            // No explicit ceiling ⇒ fall back to the deprecated alias (0 ⇒ none).
            None => match self.timeout_seconds {
                0 => None,
                secs => Some(secs),
            },
        }
    }
}

/// Resolve a [`MaxSeconds`] soft ceiling into seconds, given the deprecated
/// `timeout_seconds` alias to fall back on. `None` means "no ceiling".
///
/// Shared by [`Defaults::effective_max_seconds`] and the per-task frontmatter
/// override path so both interpret the keyword/typo/`0` rules identically.
pub fn effective_max_seconds(max_seconds: &MaxSeconds, timeout_seconds: u64) -> Option<u64> {
    match max_seconds {
        MaxSeconds::Seconds(secs) => Some(*secs),
        MaxSeconds::Keyword(word) if word.eq_ignore_ascii_case("none") => None,
        // Any other keyword is treated as "no explicit ceiling" → fall through
        // to the deprecated alias so a typo never silently zeroes the budget.
        MaxSeconds::Keyword(_) => match timeout_seconds {
            0 => None,
            secs => Some(secs),
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Route {
    pub glob: String,
    #[serde(default)]
    pub agents: Vec<String>,
    /// Sandbox provider for this route; overrides the default when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// Project-context mounts tied to the code↔context mapping (M6a). These
    /// compose with the image-intrinsic `[sandboxes.X].mounts` (effective set =
    /// their union). Each entry follows the `source[:target][:mode]` grammar
    /// parsed by [`crate::sandbox::parse_mount`]; both are trusted origins in
    /// M6a, so no hardening floor applies yet (that arrives with the untrusted
    /// `.varda` origin in M6b).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<String>,
    /// Trusted per-route static, non-secret environment variables. These are
    /// injected into sandboxed runs after expansion; more-specific origins win.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Per-route nested-orchestration policy. When set, it REPLACES the top-level
    /// `[orchestration]` defaults for tasks this route matches (so untrusted code
    /// can be pinned to a stricter — or, deliberately, a looser — spawn policy than
    /// the global default). Unset ⇒ inherit `Config::orchestration`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestration: Option<crate::orchestration::OrchestrationPolicy>,
    /// Host-side verification commands (#674) run before a worker's
    /// `files_touched` is committed. Each entry is a full shell line executed
    /// via `sh -c` in the project directory, in order; the first non-zero exit
    /// gates the commit. Empty (the default) means no gate — the caller must
    /// say so explicitly in the recap rather than implying verification ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify: Vec<String>,
    /// Provenance, NOT a TOML field (never (de)serialized — set only by
    /// [`resolve_includes`] after merge). `true` when this route was declared by an
    /// included, less-trusted fragment rather than the central config. Mirrors
    /// [`AgentConfig::untrusted`]: `resolve_sandbox_for` unions this route's own
    /// `env` keys into `varda_env_keys` when set, so a fragment-sourced route
    /// cannot bind a fnox secret through its own `env` map.
    #[serde(skip)]
    pub untrusted: bool,
}

/// How a sandbox's `egress` allow-list is ENFORCED — an explicit, honest name for
/// the difference between a name-resolution allow-list and a real network firewall.
///
/// The distinction matters because the two look identical in config (`egress =
/// [...]`) but give VERY different guarantees. The docker provider's allow-list is
/// DNS-only: it breaks ambient name resolution (`--dns 0.0.0.0`) and re-pins the
/// allow-listed hostnames (`--add-host`), so a *hostname* not on the list cannot
/// resolve — but an agent that already knows an IP can still open a raw connection
/// to ANY address. That is NOT a firewall, and must never be claimed as
/// microsandbox-equivalent.
///
/// `Strict` is the conservative DEFAULT: a non-empty allow-list is honored only when
/// the provider can actually firewall egress. microsandbox firewalls at the IP
/// level in-guest; the docker provider routes a non-empty strict allow-list through
/// the allow-listing forward-proxy sidecar (see [`EgressMode::Proxy`]) so it is
/// enforced rather than refused — never a silent downgrade to DNS-pin.
/// `DnsPin` is an explicit opt-in acknowledging the name-only, direct-IP-bypassable
/// guarantee. An EMPTY `egress` is fully offline (`--network none`) and is strict in
/// every mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EgressMode {
    /// Real IP-level egress firewalling, or a hard refusal before launch. Conservative
    /// default: no silent downgrade to a weaker guarantee.
    #[default]
    Strict,
    /// Name-resolution allow-list only (docker `--dns 0.0.0.0` + `--add-host`). Blocks
    /// non-allow-listed HOSTNAMES but NOT direct-IP egress. Must be opted into explicitly.
    DnsPin,
    /// Allow-listing forward-proxy sidecar (docker only). The sandbox is confined to
    /// an INTERNAL docker network with no route to the internet; its only reachable
    /// peer is a dual-homed forward proxy that forwards HTTP(S) CONNECT to the
    /// allow-listed hosts ONLY. Real enforcement (a denied host is genuinely
    /// unroutable, not just DNS-broken) and works with apps that do their own DNS
    /// (claude-code, codex). Covers proxy-aware HTTP(S) traffic only — raw non-proxy
    /// TCP is not forwarded. Needs no `NET_ADMIN`. For docker, `Strict` also resolves
    /// to this mode (see [`egress_is_enforced`]).
    Proxy,
}

/// Whether `(primitive, mode)` provides REAL egress enforcement — a non-allow-listed
/// host is genuinely unreachable, not merely unresolvable by name.
///
/// - `microsandbox` firewalls egress in-guest/natively at the IP level under
///   any strict mode.
/// - `docker` enforces via an allow-listing forward-proxy sidecar (see
///   [`EgressMode::Proxy`]) under `Strict` or `Proxy`: the sandbox is confined to an
///   internal network whose only route out is the proxy. `Strict` maps to the proxy
///   sidecar so a docker strict allow-list is enforced rather than refused.
/// - `DnsPin` is name-pin only (direct-IP bypassable) and never counts as enforced.
/// - `processcontainer` (Windows MXC) confines the container to one loopback
///   endpoint, the relay's allow-listing proxy, under `Strict` or `Proxy`.
/// - `local` has no network isolation at all.
pub fn egress_is_enforced(primitive: &str, mode: EgressMode) -> bool {
    match mode {
        EgressMode::DnsPin => false,
        EgressMode::Strict | EgressMode::Proxy => {
            matches!(primitive, "microsandbox" | "docker" | "processcontainer")
        }
    }
}

/// Whether `(primitive, mode)` selects the docker allow-listing forward-proxy
/// sidecar for a NON-EMPTY egress allow-list. Only `docker` under `Strict`/`Proxy`
/// uses the proxy; `DnsPin` keeps the legacy `--add-host` pins.
pub fn docker_uses_egress_proxy(primitive: &str, mode: EgressMode) -> bool {
    primitive == "docker" && matches!(mode, EgressMode::Strict | EgressMode::Proxy)
}

/// Whether the spawn broker must be served over TCP (rather than a project-mounted
/// Unix socket) for this `primitive`.
///
/// Own-kernel microVM primitives (`microsandbox`) share the project tree
/// over virtio-fs, which exposes the socket *file* but not its AF_UNIX endpoint —
/// an in-guest `connect()` is refused. Those guests reach the host over TCP (their
/// default gateway) instead. `local` and shared-kernel `docker` see the real
/// socket through the bind mount, so they keep the Unix-socket transport.
///
/// NB: docker-on-a-VM (Colima / Docker Desktop) has the same virtio-fs limitation
/// as a microVM, but varda cannot portably tell a VM-backed docker host from a
/// native-Linux one, so `docker` stays on the unix socket here; a VM-backed docker
/// host that needs the broker should use `microsandbox`.
pub fn primitive_needs_tcp_broker(primitive: &str) -> bool {
    primitive == "microsandbox"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxConfig {
    /// Before a docker/microsandbox launch for a project with a `Cargo.lock`,
    /// vendor its crates on the host (cached per lockfile hash) and mount them
    /// read-only with a source replacement so offline `cargo` builds work
    /// (docs/sandboxing.md, "Offline cargo builds"). Central config only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cargo_vendor: bool,
    /// Let `cargo_vendor` vendor git dependencies. Off by default: the host
    /// fetches them with the host user's git credentials (#1600), so a project
    /// with git deps is refused unless the operator opts in. Central config only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cargo_vendor_git: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Path to a Dockerfile to build the sandbox image from. When set, the
    /// docker provider builds it at `prepare()` and uses the resulting tag.
    /// Mutually exclusive-ish with `image` (build wins when both are set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// External image source. Currently only `"devcontainer"`: the docker
    /// provider discovers the project's `.devcontainer/devcontainer.json` (or
    /// `.devcontainer.json`) at `prepare()` and derives the run image from its
    /// `image` field (used verbatim) or its `build.dockerfile` + `build.context`
    /// (`docker build`-ed). This is an IMAGE SOURCE only — varda takes the
    /// image/build and NOTHING else: a devcontainer's `mounts`, `runArgs`,
    /// docker-socket forwarding, and lifecycle hooks (`postCreateCommand`, …) are
    /// deliberately ignored so varda keeps sole control of mounts, egress, and
    /// creds (the M2/M3 isolation invariant). `image_from` wins over an explicit
    /// `image`/`build` when both are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_from: Option<String>,
    /// Isolation primitive: `"docker"` | `"microsandbox"` | `"processcontainer"`
    /// (Windows MXC, no admin) | `"local"`.
    /// Orthogonal to the image/rootfs: the same OCI image can run under docker
    /// (shared kernel) or an own-kernel microVM.
    #[serde(default = "default_primitive")]
    pub primitive: String,
    /// Container engine CLI for the `docker` primitive: `"docker"` (default) or
    /// `"podman"`. Podman's CLI is docker-compatible for everything varda runs
    /// (create/cp/start/network/volume); ignored for other primitives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<String>,
    /// Host directories a task may pick extra READ-ONLY mounts from
    /// (`varda task add --mount DIR:ro`). Each `--mount` must canonicalise
    /// (symlinks/junctions resolved) to a path under one of these roots; empty ⇒
    /// `--mount` is refused. Trusted central config only: an inline `.varda`
    /// sandbox may not declare it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_mounts: Vec<String>,
    /// Trusted image-intrinsic static, non-secret environment variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Per-sandbox credential-injector secrets (`[sandboxes.X.secrets.NAME]`),
    /// merged over the central `[secrets.*]` catalog. Trusted origins only: a
    /// fragment-sourced sandbox or an inline `.varda` may not ADD secrets (the
    /// `.varda` table narrows the trusted catalog instead).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, crate::secrets::SecretConfig>,
    /// Per-sandbox default fnox scope (`[sandboxes.X.secrets_scope]`): manifest
    /// path + session/PAT env applied to every secret resolved for this sandbox
    /// unless the secret's own `scope` overrides it. Trusted central config only.
    #[serde(default, skip_serializing_if = "crate::secrets::SecretScope::is_empty")]
    pub secrets_scope: crate::secrets::SecretScope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<String>,
    /// How `egress` is ENFORCED. Defaults to [`EgressMode::Strict`]: for docker a
    /// non-empty strict allow-list is enforced by an allow-listing forward-proxy
    /// sidecar (see [`EgressMode::Proxy`]). Set `egress_mode = "dns-pin"` to opt into
    /// the legacy name-only (direct-IP-bypassable) guarantee.
    #[serde(default)]
    pub egress_mode: EgressMode,
    /// Docker forward-proxy image for [`EgressMode::Proxy`]/`Strict` egress. The
    /// image must run an allow-listing HTTP(S) forward proxy; varda passes it a
    /// generated tinyproxy config (default image is tinyproxy-compatible). Ignored
    /// for non-docker primitives and for `dns-pin`/empty egress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy_image: Option<String>,
    /// Opt-in memory ceiling, docker `--memory` grammar (e.g. `"4g"`, `"512m"`).
    /// Absent ⇒ unbounded, today's behavior. Docker emits it verbatim (plus a
    /// matching `--memory-swap` so swap does not silently double the ceiling);
    /// microsandbox converts it to `msb run`'s own `--memory` (MB integer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    /// Opt-in CPU ceiling, docker `--cpus` grammar (e.g. `"2"`, `"1.5"`). Absent
    /// ⇒ unbounded. Docker emits it verbatim; microsandbox rounds it to `msb
    /// run`'s integer `--cpus` core count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<String>,
    /// Opt-in in-memory scratch filesystems, `msb run --tmpfs` grammar
    /// (`PATH`, `PATH:SIZE`, or `PATH:SIZE:OPTIONS` — e.g. `"/tmp:4G"`). One
    /// `--tmpfs` argv pair is emitted per entry; empty ⇒ argv unchanged, exactly
    /// like `memory`/`cpus`.
    ///
    /// MICROSANDBOX ONLY. The guest mounts a fresh 512 MiB tmpfs over `/tmp` at
    /// boot, and a build or a chatty tool then fills it: every scratch write dies
    /// with ENOSPC while the agent itself stays alive, so the agent reports "my
    /// shell is broken" rather than "the disk is full" (resident incident,
    /// 2026-09-07). Docker's `--tmpfs` takes a DIFFERENT option grammar
    /// (`/tmp:size=4g`), so the docker provider deliberately refuses to
    /// reinterpret these specs and warns instead of silently mis-applying them.
    ///
    /// tmpfs is RAM-backed: a size here is a CEILING carved out of the sandbox's
    /// memory, not a reservation. Keep it well under `memory`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tmpfs: Vec<String>,
    /// Per-session HOST processes (`[[sandboxes.X.sidecars]]`) varda starts
    /// before the sandbox and kills with it — e.g. a git/GitHub broker the box
    /// reaches over loopback without holding the credential. Trusted central
    /// config only: an inline `.varda` or an included fragment may not declare
    /// one, and a sandbox selected by an untrusted origin runs without them.
    /// See [`crate::sidecar`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sidecars: Vec<SidecarConfig>,
    /// Provenance, NOT a TOML field (never (de)serialized — set only by
    /// [`resolve_includes`] after merge). `true` when this sandbox was declared by
    /// an included, less-trusted fragment rather than the central config. Mirrors
    /// [`AgentConfig::untrusted`]: `resolve_sandbox_for` unions this sandbox's own
    /// `env` keys into `varda_env_keys` when set, so a fragment-sourced sandbox
    /// cannot bind a fnox secret through its own `env` map.
    #[serde(skip)]
    pub untrusted: bool,
}

/// One `[[sandboxes.X.sidecars]]` entry: a host process started per session.
///
/// Varda picks a free loopback port and mints a random bearer token, starts
/// `command` (placeholders `{port}`, `{project}`, `{mother_project}`,
/// `{session}`) with the token in the `token_env` environment variable (never
/// on argv), waits until the port accepts connections, and hands the box
/// `<NAME>_URL` / `<NAME>_TOKEN`. The process group is killed when the session
/// ends; its output goes to `operations/runs/<session>.<name>.log`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SidecarConfig {
    /// `[a-z_][a-z0-9_-]*`, unique per sandbox. Upper-cased (`-` → `_`) for the
    /// guest env names and used as the MCP server name. The first character is
    /// restricted so the env prefix is always a valid shell identifier (the
    /// guest sources `export <PREFIX>_URL=…` from a staged file).
    pub name: String,
    /// Host argv. The first element is the program.
    pub command: Vec<String>,
    /// Environment variable the sidecar reads its bearer token from.
    pub token_env: String,
    /// Path appended to `<NAME>_URL` (e.g. `"/mcp"`). Empty by default.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url_path: String,
    /// Also register the sidecar as an HTTP MCP server for the agent: varda
    /// stages an MCP config (token included) in the box, exports its path as
    /// `VARDA_SIDECAR_MCP_CONFIG`, and passes it to a Claude agent via
    /// `--mcp-config`.
    #[serde(default)]
    pub mcp: bool,
    /// How long to wait for the port to accept connections. Default 20s, max 120s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_timeout_secs: Option<u64>,
}

impl SidecarConfig {
    /// Guest env prefix: the name upper-cased with `-` mapped to `_`.
    pub fn env_prefix(&self) -> String {
        self.name.to_ascii_uppercase().replace('-', "_")
    }
}

/// Primitives a sidecar can be reached from. docker needs a sidecar network
/// and processcontainer a loopback grant; neither is wired yet.
pub const SIDECAR_PRIMITIVES: &[&str] = &["local", "microsandbox"];

/// Upper bound on `ready_timeout_secs`.
pub const SIDECAR_MAX_READY_SECS: u64 = 120;

/// Validate one sandbox's sidecars: names, argv, token env, origin, primitive.
pub fn validate_sidecars(sandbox_name: &str, sandbox: &SandboxConfig) -> Result<()> {
    if sandbox.sidecars.is_empty() {
        return Ok(());
    }
    if sandbox.untrusted {
        bail!(
            "sandbox '{sandbox_name}' comes from an included fragment and declares sidecars; \
             sidecars start host processes and are central-config only"
        );
    }
    if !SIDECAR_PRIMITIVES.contains(&sandbox.primitive.as_str()) {
        bail!(
            "sandbox '{sandbox_name}' declares sidecars but uses primitive '{}'; \
             sidecars are supported on {} only",
            sandbox.primitive,
            SIDECAR_PRIMITIVES.join(", ")
        );
    }
    let mut seen = std::collections::HashSet::new();
    for sidecar in &sandbox.sidecars {
        let name = &sidecar.name;
        // First char `[a-z_]`: a leading digit or `-` would upper-case into an
        // invalid shell identifier (`export 1GIT_URL=…` / `export -GIT_URL=…`),
        // which the guest's sourced env file cannot carry — refuse at load.
        let mut name_bytes = name.bytes();
        let name_valid = name_bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
            && name_bytes
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !name_valid {
            bail!(
                "sandbox '{sandbox_name}' sidecar name '{name}' must match [a-z_][a-z0-9_-]*"
            );
        }
        if !seen.insert(sidecar.env_prefix()) {
            bail!("sandbox '{sandbox_name}' declares sidecar '{name}' twice");
        }
        if sidecar.command.first().is_none_or(|program| program.trim().is_empty()) {
            bail!("sandbox '{sandbox_name}' sidecar '{name}' has an empty `command`");
        }
        let token_env = &sidecar.token_env;
        let mut chars = token_env.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
            && chars.all(|c| c == '_' || c.is_ascii_alphanumeric());
        if !valid {
            bail!(
                "sandbox '{sandbox_name}' sidecar '{name}' `token_env` '{token_env}' is not a \
                 valid environment variable name"
            );
        }
        if !sidecar.url_path.is_empty() && !sidecar.url_path.starts_with('/') {
            bail!("sandbox '{sandbox_name}' sidecar '{name}' `url_path` must start with '/'");
        }
        if sidecar
            .ready_timeout_secs
            .is_some_and(|secs| secs == 0 || secs > SIDECAR_MAX_READY_SECS)
        {
            bail!(
                "sandbox '{sandbox_name}' sidecar '{name}' `ready_timeout_secs` must be \
                 between 1 and {SIDECAR_MAX_READY_SECS}"
            );
        }
    }
    Ok(())
}

/// Default isolation primitive when a `[sandboxes.<name>]` entry omits one.
pub fn default_primitive() -> String {
    "docker".to_owned()
}

/// Backend kind of a `[[trackers]]` entry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrackerKind {
    Azdo,
    Github,
    Jira,
}

/// Which remote work items a tracker picks up. All fields optional; `wiql`
/// (azdo) / `jql` (Jira) replaces the simple filter when set.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackerFilter {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub states: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wiql: Option<String>,
    /// Jira: a JQL query that replaces the simple filter when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jql: Option<String>,
}

/// Recorded data-handling acknowledgement written by `tracker setup`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackerAck {
    pub by: String,
    pub at: String,
    #[serde(default)]
    pub agents: Vec<String>,
}

/// One `[[trackers]]` entry. Kind-specific settings (azdo `organization` /
/// `project`, GitHub `repo`, Jira `site`, ...) are collected, unvalidated, in
/// `extra` (string values only) via `#[serde(flatten)]` so later milestones add backends without
/// touching this struct; each backend validates the keys it needs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackerConfig {
    pub name: String,
    pub kind: TrackerKind,
    /// Where the code lives; feeds the normal route/sandbox resolution.
    pub project_path: String,
    pub credential: CredentialConfig,
    #[serde(default)]
    pub filter: TrackerFilter,
    /// Keyed by `TaskStatus::as_str()`; value is the remote state name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub status_map: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<TrackerAck>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

impl TrackerConfig {
    /// Kind-specific string setting from `extra` (e.g. `organization`).
    pub fn extra_str(&self, key: &str) -> Option<&str> {
        self.extra.get(key).map(String::as_str)
    }
}

/// Validate `[[trackers]]`: unique names, non-empty `project_path`, exactly one
/// credential source, and `status_map` keys that are real task statuses.
pub fn validate_trackers(trackers: &[TrackerConfig]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for tracker in trackers {
        if tracker.name.trim().is_empty() {
            bail!("tracker has an empty `name`");
        }
        if !seen.insert(tracker.name.as_str()) {
            bail!("duplicate tracker name '{}'", tracker.name);
        }
        if tracker.project_path.trim().is_empty() {
            bail!("tracker '{}' has an empty `project_path`", tracker.name);
        }
        tracker
            .credential
            .source()
            .with_context(|| format!("tracker '{}' has an invalid credential", tracker.name))?;
        for key in tracker.status_map.keys() {
            if key.parse::<crate::task::TaskStatus>().is_err() || key == "pending" {
                bail!(
                    "tracker '{}' status_map key '{key}' is not a task status \
                     (expected backlog, ready, running, review, needs_user, failed, done)",
                    tracker.name
                );
            }
        }
    }
    Ok(())
}

/// A glob inside an egress host's first label (`*vsblobprodsea*.blob.core.windows.net`)
/// compiles to a regex only in docker's forward proxy: msb, processcontainer and
/// DNS-pin take hostnames, so there it is refused instead of silently mismatching.
fn validate_label_globs(name: &str, sandbox: &SandboxConfig) -> Result<()> {
    let globs: Vec<&String> = sandbox
        .egress
        .iter()
        .filter(|entry| entry.split(':').next().is_some_and(|host| !host.starts_with("*.") && host.contains('*')))
        .collect();
    if globs.is_empty() {
        return Ok(());
    }
    for entry in &globs {
        let host = entry.split(':').next().unwrap_or(entry);
        if crate::sandbox::label_glob(host).is_none() {
            bail!(
                "sandbox '{name}': egress '{entry}' has a `*` outside the first label or too few \
                 literal characters (at least 4); use `*.domain` or an exact host"
            );
        }
    }
    if sandbox.primitive != "docker" || sandbox.egress_mode == EgressMode::DnsPin {
        bail!(
            "sandbox '{name}': egress pattern(s) {} need `primitive = \"docker\"` with its forward \
             proxy (not dns-pin)",
            globs.iter().map(|entry| entry.as_str()).collect::<Vec<_>>().join(", ")
        );
    }
    Ok(())
}

/// `always` selects a secret without `--secret`: only an agent's own login may do that.
fn refuse_always_secrets(
    secrets: &BTreeMap<String, crate::secrets::SecretConfig>,
    origin: &str,
) -> Result<()> {
    if let Some((name, _)) = secrets.iter().find(|(_, secret)| secret.always) {
        bail!("{origin} secret '{name}' sets `always`, which only `[agents.X.secrets.*]` may set");
    }
    Ok(())
}

/// Validate every `[secrets.*]` table (central catalog, per-sandbox, per-agent)
/// at config-load time. Errors name the secret and the offending field, never a
/// value — the config surface carries only fnox entry NAMES.
fn validate_config_secrets(config: &mut Config) -> Result<()> {
    for (name, sandbox) in &config.sandboxes {
        validate_label_globs(name, sandbox)?;
    }
    crate::secrets::validate_secrets(&mut config.secrets)?;
    refuse_always_secrets(&config.secrets, "[secrets]")?;
    for (name, sandbox) in &config.sandboxes {
        validate_sidecars(name, sandbox)?;
        refuse_always_secrets(&sandbox.secrets, &format!("[sandboxes.{name}.secrets]"))?;
    }
    for sandbox in config.sandboxes.values_mut() {
        crate::secrets::validate_secrets(&mut sandbox.secrets)?;
    }
    for agent in config.agents.values_mut() {
        crate::secrets::validate_secrets(&mut agent.secrets)?;
    }
    Ok(())
}

impl SandboxConfig {
    fn check_secret_scope_origin(&self) -> Result<()> {
        if self.untrusted && !self.secrets_scope.is_empty() {
            bail!(
                "fragment-sourced sandbox declares `secrets_scope`; set it in the trusted central config"
            );
        }
        Ok(())
    }

    /// Drop the sidecars of a sandbox selected by an origin the operator did
    /// not authorize (a repo pin, a `.varda` reference to another sandbox, a
    /// fragment route): an untrusted selection must not start host processes.
    pub(crate) fn restrict_sandbox_sidecars(&mut self, name: &str) {
        if !self.sidecars.is_empty() {
            eprintln!(
                "sandbox: '{name}' sidecars not started: the sandbox was selected by an \
                 untrusted origin (pin it from the operator or the central route)"
            );
            self.sidecars.clear();
        }
    }

    pub(crate) fn restrict_sandbox_secrets(&mut self) -> Result<()> {
        self.check_secret_scope_origin()?;
        if self.untrusted && !self.secrets.is_empty() {
            bail!(
                "fragment-sourced sandbox declares secrets; set them in the trusted central config"
            );
        }
        self.secrets.clear();
        self.secrets_scope = Default::default();
        Ok(())
    }
}

/// Refuse central-only fields in repo-committed sandbox policy.
fn reject_varda_central_fields(text: &str, varda_path: &Path) -> Result<()> {
    if let Ok(value) = toml::from_str::<toml::Value>(text)
        && let Some(table) = value.as_table()
    {
        if table.contains_key("trackers") || table.contains_key("tracker") {
            bail!(
                "`.varda` at {} declares a tracker; trackers are central-config only \
                 (~/.varda/config.toml) and a repo-committed `.varda` may not declare, \
                 override or redirect one",
                varda_path.display()
            );
        }
        if table
            .get("sandbox")
            .is_some_and(|sandbox| sandbox.get("sidecars").is_some())
        {
            bail!(
                "`.varda` at {} declares sidecars; sidecars start host processes and are \
                 central-config only (~/.varda/config.toml)",
                varda_path.display()
            );
        }
        if table.contains_key("secrets_scope")
            || table
                .get("sandbox")
                .is_some_and(|sandbox| sandbox.get("secrets_scope").is_some())
        {
            bail!(
                "`.varda` at {} declares `secrets_scope`, which only the trusted \
                 central config may set (it selects the fnox account a resolve uses)",
                varda_path.display()
            );
        }
        // `cargo_vendor` runs `cargo vendor` on the HOST against the project's
        // manifest. A repo-committed `.varda` must not opt into it: the inline
        // origin never sets `untrusted`, so the provider gate (which keys on
        // `untrusted`) would let it through. Refuse it here, like `secrets_scope`.
        if table
            .get("sandbox")
            .is_some_and(|sandbox| {
                sandbox.get("cargo_vendor").is_some() || sandbox.get("cargo_vendor_git").is_some()
            })
        {
            bail!(
                "`.varda` at {} declares `cargo_vendor`/`cargo_vendor_git`, which only the \
                 trusted central config may set (it runs `cargo vendor` on the host)",
                varda_path.display()
            );
        }
    }
    Ok(())
}

/// Filename of the folder-local, repo-committed (UNTRUSTED) sandbox config.
/// Resolved into the live run path by [`Config::resolve_sandbox_for`], which is
/// invoked from `build_client` when a task carries a project path.
pub const VARDA_FILE: &str = ".varda";

/// A parsed `.varda` file. It carries a single `sandbox` key that is EITHER a
/// reference to a central `[sandboxes.X]` (string) OR an inline, self-contained
/// `[sandbox]` block (table). UNTRUSTED — always clamped by the M6b hardening
/// floor via [`resolve_sandbox_for`] before use.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct VardaFile {
    pub sandbox: VardaSandbox,
    /// Optional top-level `[secrets.NAME]` narrowing table (reference form:
    /// `sandbox = "name"`). UNTRUSTED: may only select configured secrets and
    /// restrict their hosts — see [`crate::secrets::narrow_secrets`]. An inline
    /// `[sandbox]` narrows via its own `secrets` table instead.
    #[serde(default)]
    pub secrets: BTreeMap<String, crate::secrets::SecretConfig>,
}

fn read_varda_policy(path: &Path) -> Result<VardaFile> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read `.varda` at {}", path.display()))?;
    reject_varda_central_fields(&text, path)?;
    toml::from_str(&text).with_context(|| format!("failed to parse `.varda` at {}", path.display()))
}

fn narrow_varda_secrets(
    baseline: &BTreeMap<String, crate::secrets::SecretConfig>,
    policy: &VardaFile,
    path: &Path,
) -> Result<BTreeMap<String, crate::secrets::SecretConfig>> {
    let mut narrowing = policy.secrets.clone();
    if let VardaSandbox::Inline(config) = &policy.sandbox {
        for (name, entry) in &config.secrets {
            if narrowing.insert(name.clone(), entry.clone()).is_some() {
                bail!(
                    "`.varda` at {} declares secret '{name}' twice",
                    path.display()
                );
            }
        }
    }
    if narrowing.is_empty() {
        Ok(baseline.clone())
    } else {
        crate::secrets::narrow_secrets(
            baseline,
            &narrowing,
            &format!("`.varda` at {}", path.display()),
        )
    }
}

/// The two forms a `.varda` `sandbox` value may take.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum VardaSandbox {
    /// `sandbox = "rust"` — select a central `[sandboxes.rust]`.
    Reference(String),
    /// `[sandbox]` block — a self-contained sandbox definition.
    Inline(SandboxConfig),
}

/// The fully-resolved sandbox for a task path, after walk-up + precedence +
/// (for the untrusted `.varda` origin) the hardening floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSandbox {
    /// Effective sandbox name: a central name, `"inline"` for an inline `.varda`,
    /// or `"local"`.
    pub name: String,
    /// Effective sandbox config (central table entry, inline `.varda`, or a
    /// synthetic `local`).
    pub config: SandboxConfig,
    /// Trusted project-context route mounts (origin `Route`).
    pub route_mounts: Vec<String>,
    /// UNTRUSTED, already-hardened `.varda` inline mounts (origin `Varda`), each a
    /// `source:target:mode` string ready to apply (source made absolute, forced
    /// `:ro` unless allowed).
    pub varda_mounts: Vec<String>,
    /// Merged static env from trusted sandbox/route origins plus the hardened
    /// `.varda` origin. Agent env is merged later by `AcpSubprocessClient`.
    pub env: BTreeMap<String, String>,
    /// Keys supplied by the untrusted `.varda` origin, retained so the run path
    /// can reject collisions with agent-specific credential injection targets.
    pub varda_env_keys: Vec<String>,
    /// Path of the `.varda` that supplied the config, when one was used.
    pub varda_file: Option<PathBuf>,
    /// Effective secret catalog after merging trusted central, agent and
    /// authorized sandbox secrets, then applying any repo restrictions.
    pub secrets: BTreeMap<String, crate::secrets::SecretConfig>,
}

/// Walk UP from `start` (inclusive) to `routing_root` (inclusive) and return the
/// nearest existing `.varda` file. `None` when none is found in range.
pub fn find_nearest_varda(start: &Path, routing_root: &Path) -> Option<PathBuf> {
    let mut dir = if start.is_file() {
        start.parent()?
    } else {
        start
    };
    loop {
        let candidate = dir.join(VARDA_FILE);
        if candidate.is_file() {
            return Some(candidate);
        }
        if dir == routing_root {
            return None;
        }
        match dir.parent() {
            Some(parent) => dir = parent,
            None => return None,
        }
    }
}

impl Config {
    /// Resolve the effective sandbox for a task at `project_path`, honoring the
    /// precedence `task-pinned → nearest .varda → central route (glob) →
    /// defaults.sandbox → "local"` and clamping the untrusted `.varda` origin with
    /// the M6b hardening floor. `routing_root` bounds the upward `.varda` walk.
    ///
    /// `pinned` carries the task-frontmatter `sandbox` override (`varda task add
    /// --sandbox <NAME>`). When set it wins over EVERY other origin: the named
    /// central `[sandboxes.<NAME>]` (or `"local"`) is used directly, the `.varda`
    /// walk is skipped, and the route's project-context mounts/env are still
    /// applied. The name must resolve to a configured sandbox (or `"local"`),
    /// otherwise a clear error is returned.
    pub fn resolve_sandbox_for(
        &self,
        project_path: &Path,
        routing_root: &Path,
        pinned: Option<&str>,
    ) -> Result<ResolvedSandbox> {
        self.resolve_sandbox_for_agent(project_path, routing_root, pinned, None)
    }

    /// Merge the routed agent's trusted catalog before applying repo narrowing.
    pub fn resolve_sandbox_for_agent(
        &self,
        project_path: &Path,
        routing_root: &Path,
        pinned: Option<&str>,
        agent: Option<&AgentConfig>,
    ) -> Result<ResolvedSandbox> {
        self.resolve_sandbox_for_task(
            project_path,
            routing_root,
            pinned.map(|name| (name, true)),
            agent,
        )
    }

    /// The boolean on a pin records whether the operator authorized its secrets.
    pub fn resolve_sandbox_for_task(
        &self,
        project_path: &Path,
        routing_root: &Path,
        pinned: Option<(&str, bool)>,
        agent: Option<&AgentConfig>,
    ) -> Result<ResolvedSandbox> {
        // Trusted baseline from the central route: its glob-selected sandbox name
        // and project-context mounts. Used directly when no `.varda` applies.
        let route = crate::routing::find_route_public(self, project_path).ok();
        let route_mounts = route.map(|r| r.mounts.clone()).unwrap_or_default();
        let route_env = route.map(|r| r.env.clone()).unwrap_or_default();
        // Fragment-sourced route env keys (origin: `resolve_includes`) are UNTRUSTED
        // just like the repo-local `.varda` origin below — union both into
        // `varda_env_keys` rather than letting one shadow the other.
        let route_untrusted_keys = route
            .map(|r| untrusted_env_keys_if(&r.env, r.untrusted))
            .unwrap_or_default();
        let central_name = route
            .and_then(|r| r.sandbox.clone())
            .or_else(|| self.defaults.sandbox.clone())
            .unwrap_or_else(|| DEFAULT_SANDBOX_PROVIDER.to_owned());

        let central_sandbox_authorized =
            !route.is_some_and(|route| route.untrusted && route.sandbox.is_some());

        // A task pin controls placement. Sandbox secret grants require an
        // operator pin, and repo restrictions still apply to a repo pin.
        if let Some((name, operator_selected)) = pinned {
            if name != DEFAULT_SANDBOX_PROVIDER && !self.sandboxes.contains_key(name) {
                bail!(
                    "task-pinned sandbox '{name}' is not configured; \
                     add a `[sandboxes.{name}]` entry or use `local`"
                );
            }
            let mut config = self.sandbox_config_by_name(name);
            if !operator_selected {
                config.restrict_sandbox_secrets()?;
                config.restrict_sandbox_sidecars(name);
            }
            let mut secrets = self.trusted_secrets_for(&config, agent)?;
            if !operator_selected && let Some(path) = find_nearest_varda(project_path, routing_root)
            {
                let varda = read_varda_policy(&path)?;
                secrets = narrow_varda_secrets(&secrets, &varda, &path)?;
            }
            let env = merge_static_env(&config.env, &route_env, &BTreeMap::new());
            let varda_env_keys = union_keys(
                untrusted_env_keys_if(&config.env, config.untrusted),
                route_untrusted_keys.clone(),
            );
            return Ok(ResolvedSandbox {
                name: name.to_owned(),
                config,
                route_mounts,
                varda_mounts: Vec::new(),
                env,
                varda_env_keys,
                varda_file: None,
                secrets,
            });
        }

        let Some(varda_path) = find_nearest_varda(project_path, routing_root) else {
            let mut config = self.sandbox_config_by_name(&central_name);
            if !central_sandbox_authorized {
                config.restrict_sandbox_secrets()?;
                config.restrict_sandbox_sidecars(&central_name);
            }
            let secrets = self.trusted_secrets_for(&config, agent)?;
            let env = merge_static_env(&config.env, &route_env, &BTreeMap::new());
            let varda_env_keys = union_keys(
                untrusted_env_keys_if(&config.env, config.untrusted),
                route_untrusted_keys.clone(),
            );
            return Ok(ResolvedSandbox {
                name: central_name,
                config,
                route_mounts,
                varda_mounts: Vec::new(),
                env,
                varda_env_keys,
                varda_file: None,
                secrets,
            });
        };

        let parsed = read_varda_policy(&varda_path)?;
        let varda_dir = varda_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        match &parsed.sandbox {
            VardaSandbox::Reference(name) => {
                let mut config = self.sandbox_config_by_name(name);
                self.enforce_varda_primitive_floor(&config.primitive, &varda_path)?;
                if name != &central_name || !central_sandbox_authorized {
                    config.restrict_sandbox_secrets()?;
                    config.restrict_sandbox_sidecars(name);
                }
                let baseline = self.trusted_secrets_for(&config, agent)?;
                let secrets = narrow_varda_secrets(&baseline, &parsed, &varda_path)?;
                let env = merge_static_env(&config.env, &route_env, &BTreeMap::new());
                let varda_env_keys = union_keys(
                    untrusted_env_keys_if(&config.env, config.untrusted),
                    route_untrusted_keys.clone(),
                );
                Ok(ResolvedSandbox {
                    name: name.clone(),
                    config,
                    route_mounts,
                    varda_mounts: Vec::new(),
                    env,
                    varda_env_keys,
                    varda_file: Some(varda_path),
                    secrets,
                })
            }
            VardaSandbox::Inline(config) => {
                let baseline = self.trusted_secrets_for(&SandboxConfig::default(), agent)?;
                let secrets = narrow_varda_secrets(&baseline, &parsed, &varda_path)?;
                self.enforce_varda_primitive_floor(&config.primitive, &varda_path)?;
                if !config.task_mounts.is_empty() {
                    bail!(
                        "`.varda` at {} declares `task_mounts`, which only the central config may \
                         grant (it widens what a task may mount from the host)",
                        varda_path.display()
                    );
                }
                self.enforce_egress_ceiling(&config.egress, &varda_path)?;
                self.enforce_varda_env_floor(&config.env, &route_env, &varda_path)?;
                let varda_mounts = self.harden_inline_varda_mounts(
                    &config.mounts,
                    project_path,
                    &varda_dir,
                    &varda_path,
                )?;
                let env = merge_static_env(&BTreeMap::new(), &route_env, &config.env);
                let varda_env_keys = union_keys(
                    config.env.keys().cloned().collect(),
                    route_untrusted_keys.clone(),
                );
                let config = SandboxConfig {
                    mounts: Vec::new(),
                    env: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    ..config.clone()
                };
                Ok(ResolvedSandbox {
                    name: "inline".to_owned(),
                    config,
                    route_mounts,
                    varda_mounts,
                    env,
                    varda_env_keys,
                    varda_file: Some(varda_path),
                    secrets,
                })
            }
        }
    }

    /// Resolve the effective nested-orchestration policy for a task at
    /// `project_path`: the glob-matched route's `orchestration` override when it
    /// sets one, otherwise the top-level `[orchestration]` defaults. Consulted by
    /// the run path when standing up the spawn broker for a sandboxed
    /// master, so every live spawn is gated by exactly the policy that governs the
    /// code being worked on.
    ///
    pub fn resolve_orchestration_for(
        &self,
        project_path: &Path,
    ) -> crate::orchestration::OrchestrationPolicy {
        crate::routing::find_route_public(self, project_path)
            .ok()
            .and_then(|route| route.orchestration.clone())
            .unwrap_or_else(|| self.orchestration.clone())
    }

    pub fn sandbox_config_by_name(&self, name: &str) -> SandboxConfig {
        if name == DEFAULT_SANDBOX_PROVIDER {
            return SandboxConfig {
                primitive: DEFAULT_SANDBOX_PROVIDER.to_owned(),
                ..SandboxConfig::default()
            };
        }
        self.sandboxes.get(name).cloned().unwrap_or_default()
    }

    /// Trusted secret catalog for a resolved sandbox: the central `[secrets.*]`
    /// merged with the sandbox's own. A fragment-sourced sandbox may not ADD
    /// secrets (mirrors the fragment credential refusal in the run path).
    pub(crate) fn trusted_secrets_for(
        &self,
        sandbox: &SandboxConfig,
        agent: Option<&AgentConfig>,
    ) -> Result<BTreeMap<String, crate::secrets::SecretConfig>> {
        sandbox.check_secret_scope_origin()?;
        let mut secrets = self.secrets.clone();
        crate::secrets::merge_trusted_secrets(
            &mut secrets,
            &sandbox.secrets,
            sandbox.untrusted,
            "fragment-sourced sandbox",
        )?;
        if let Some(agent) = agent {
            crate::secrets::merge_trusted_secrets(
                &mut secrets,
                &agent.secrets,
                agent.untrusted,
                "fragment-sourced agent",
            )?;
        }
        Ok(secrets)
    }

    /// Floor: an untrusted `.varda` may not select `primitive = "local"` (escape
    /// the box) unless `defaults.allow_local_varda`.
    fn enforce_varda_primitive_floor(&self, primitive: &str, varda_file: &Path) -> Result<()> {
        if primitive == "local" && !self.defaults.allow_local_varda {
            bail!(
                "`.varda` at {} selects `primitive = \"local\"` (escapes the sandbox); \
                 refused unless `defaults.allow_local_varda = true`",
                varda_file.display()
            );
        }
        Ok(())
    }

    /// Floor: an untrusted `.varda` may not widen egress beyond
    /// `defaults.egress_ceiling` (when set).
    fn enforce_egress_ceiling(&self, egress: &[String], varda_file: &Path) -> Result<()> {
        if let Some(ceiling) = &self.defaults.egress_ceiling {
            for host in egress {
                if !ceiling.iter().any(|allowed| allowed == host) {
                    bail!(
                        "`.varda` at {} requests egress host '{host}' beyond `defaults.egress_ceiling`",
                        varda_file.display()
                    );
                }
            }
        }
        Ok(())
    }

    /// Floor: an untrusted `.varda` env map may not set reserved process-control
    /// keys or override any trusted central route key. Agent-specific credential
    /// targets are checked later in the run path, where the selected agent is known.
    fn enforce_varda_env_floor(
        &self,
        env: &BTreeMap<String, String>,
        route_env: &BTreeMap<String, String>,
        varda_file: &Path,
    ) -> Result<()> {
        for key in env.keys() {
            if is_reserved_varda_env_key(key) {
                bail!(
                    "`.varda` at {} declares env key '{key}', which is reserved and may not be set by `.varda`",
                    varda_file.display()
                );
            }
            if route_env.contains_key(key) {
                bail!(
                    "`.varda` at {} declares env key '{key}', which would override trusted route env",
                    varda_file.display()
                );
            }
        }
        Ok(())
    }

    /// Floor: harden each inline `.varda` mount (in-tree SOURCE, credential
    /// denylist, forced `:ro` unless allowed, safe TARGET) and return them as
    /// ready-to-apply `source:target:mode` strings.
    fn harden_inline_varda_mounts(
        &self,
        mounts: &[String],
        project_root: &Path,
        varda_dir: &Path,
        varda_file: &Path,
    ) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(mounts.len());
        for raw in mounts {
            let spec = crate::sandbox::parse_mount(raw).with_context(|| {
                format!("invalid `.varda` mount '{raw}' in {}", varda_file.display())
            })?;
            // `.varda` mount paths are relative to the `.varda` dir, not the
            // project root; make SOURCE absolute against `varda_dir` first.
            let source = if spec.source.is_absolute() {
                spec.source.clone()
            } else {
                varda_dir.join(&spec.source)
            };
            crate::sandbox::check_credential_denylist(&source)?;
            let abs_spec = crate::sandbox::MountSpec {
                source,
                target: spec.target.clone(),
                writable: spec.writable,
            };
            let hardened = crate::sandbox::harden_varda_mount(
                &abs_spec,
                project_root,
                self.defaults.allow_varda_writable_mounts,
                varda_file,
            )?;
            let mode = if hardened.writable { "rw" } else { "ro" };
            out.push(format!(
                "{}:{}:{mode}",
                hardened.source.display(),
                hardened.target.display()
            ));
        }
        Ok(out)
    }
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            cargo_vendor: false,
            cargo_vendor_git: false,
            image: None,
            build: None,
            image_from: None,
            primitive: default_primitive(),
            engine: None,
            mounts: Vec::new(),
            task_mounts: Vec::new(),
            env: BTreeMap::new(),
            secrets: BTreeMap::new(),
            secrets_scope: crate::secrets::SecretScope::default(),
            egress: Vec::new(),
            egress_mode: EgressMode::Strict,
            egress_proxy_image: None,
            memory: None,
            cpus: None,
            tmpfs: Vec::new(),
            sidecars: Vec::new(),
            untrusted: false,
        }
    }
}

/// `env`'s own keys when `untrusted`, else empty. Used to feed a fragment-sourced
/// sandbox's/route's own env keys into `resolve_sandbox_for`'s `varda_env_keys`,
/// the same way the repo-local `.varda` origin's keys already are. `pub(crate)`
/// so `build_client`'s no-`project_path` branch in `main.rs` can reuse it too.
pub(crate) fn untrusted_env_keys_if(
    env: &BTreeMap<String, String>,
    untrusted: bool,
) -> Vec<String> {
    if untrusted {
        env.keys().cloned().collect()
    } else {
        Vec::new()
    }
}

/// Union two untrusted-key lists without duplicates (small lists; O(n^2) is fine).
pub(crate) fn union_keys(mut a: Vec<String>, b: Vec<String>) -> Vec<String> {
    for key in b {
        if !a.contains(&key) {
            a.push(key);
        }
    }
    a
}

fn merge_static_env(
    sandbox_env: &BTreeMap<String, String>,
    route_env: &BTreeMap<String, String>,
    varda_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.extend(sandbox_env.clone());
    env.extend(route_env.clone());
    env.extend(varda_env.clone());
    env
}

/// The whole-value sentinel that binds a static env var to a HOST `fnox` secret:
/// `MY_VAR = "${fnox:secret-name}"`. Returns the secret NAME when `value` is exactly
/// such a binding, else `None`.
///
/// Only WHOLE-value bindings are recognized (not substrings of a larger literal), so
/// the resolved secret is never embedded in — nor logged as part of — a bigger string.
/// varda resolves the returned name on the exterior (next to fnox) at prepare time and
/// injects only the resolved value; the agent/sandbox never sees this sentinel or fnox.
pub fn fnox_env_ref(value: &str) -> Option<&str> {
    let inner = value.strip_prefix("${fnox:")?.strip_suffix('}')?;
    (!inner.is_empty()).then_some(inner)
}

pub fn is_reserved_varda_env_key(key: &str) -> bool {
    matches!(
        key,
        "PATH" | "HOME" | "LD_PRELOAD" | "LD_LIBRARY_PATH" | "SSH_AUTH_SOCK"
    ) || key.starts_with("DYLD_")
        || key.starts_with("VARDA_")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentConfig {
    pub kind: AgentKind,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_prompt_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Whether the agent streams stdout/stderr while working. When `true`, Varda's
    /// idle watchdog may treat session-log growth as a liveness signal. When
    /// `false` or unset, the agent is buffered-safe: no log growth alone is not
    /// evidence that the child is wedged, so only natural process exit or the
    /// cumulative `max_seconds` ceiling stops it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_output: Option<bool>,
    /// M11 auth-token injection. Name of a HOST env var (resolved from the
    /// environment / a secret store like `fnox`, NEVER a raw secret in the repo)
    /// holding a DEDICATED, scoped, rotatable sandbox token — not the user's
    /// primary credential. At `prepare` its value is read and injected into the
    /// box as a scoped env var so the agent boots already authenticated, without
    /// mounting `~/.claude`/`~/.codex`/etc. Cross-ref: the stronger "agent never
    /// holds the key" form is the M8 capability-broker (out of scope here).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_env: Option<String>,
    /// In-box env var name the agent reads its token from (e.g.
    /// `ANTHROPIC_API_KEY`). Defaults to `auth_token_env` when unset, so the same
    /// name can be re-exported into the box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_target: Option<String>,
    /// M11-ext — a LIST of scoped credential injections (`[[agents.X.credentials]]`).
    /// Each entry names exactly one SOURCE (host env var, host secret store, or a
    /// host command whose stdout is a short-lived token) and exactly one TARGET
    /// (a scoped in-box env var, or a read-only file staged in the guest). The
    /// legacy `auth_token_env`/`auth_token_target` pair is one-entry sugar over
    /// this list (see [`AgentConfig::effective_credentials`]). Sources live only in
    /// the TRUSTED central config, never `.varda`; a credential DIR is never mounted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<CredentialConfig>,
    /// Per-agent credential-injector secrets (`[agents.X.secrets.NAME]`),
    /// merged over the central/sandbox catalog for this agent's runs. Trusted
    /// central config only — a fragment-sourced agent may not declare secrets
    /// (same refusal as `credentials`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, crate::secrets::SecretConfig>,
    /// Command to use when running interactively (inherits terminal stdio).
    /// When set, the agent is spawned with all streams inherited from the terminal
    /// and $VARDA_PROMPT_FILE points to a file containing the task prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_args: Option<Vec<String>>,
    /// Template used to build the resume command after an interactive session ends.
    /// `{external_session_id}` is replaced with the agent's own session id (discovered
    /// from the agent's session storage), and `{project}` with the task's project path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_command_template: Option<String>,
    /// Agent used for the post-session interpretation/finalization pass over an
    /// interactive run's session log (M13a §7). That pass only reads the host
    /// session log and emits a recap — no untrusted exec — so it always runs
    /// UN-sandboxed and local. A bare `sh` interactive command cannot produce a
    /// Varda recap on its own, so when this is unset it defaults to the SAME agent
    /// that drove the interactive session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter_agent: Option<String>,
    /// When `true`, this agent never launches outside an isolating sandbox: a run that
    /// resolves to `local` (no pin, a `--sandbox local`, a route without a sandbox) is
    /// refused. For agents whose args skip every permission prompt
    /// (`bypassPermissions`, `--dangerously-bypass-approvals-and-sandbox`): the box is
    /// their only boundary.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requires_sandbox: bool,
    /// When `true`, skip the post-interactive interpreter/recap pass entirely for
    /// this agent — no `interpreter_agent` (or fallback) is invoked, and the task
    /// closes with a minimal, non-LLM-produced note. Intended for bare interactive
    /// shells (e.g. the `shell` agent behind `vmsbsh`/`vdocksh`), which have no
    /// Varda recap to produce, so spending an agent invocation on "interpreting"
    /// them is wasted, needs auth, and produces pointless output. Defaults to
    /// `false`, so existing agents keep running the interpreter pass unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub skip_recap: bool,
    /// Which agent HARNESS (CLI) this agent runs — `claude` (Claude Code),
    /// `codex`, `opencode`, `pi` or `copilot` — independent of the model backend
    /// it talks to. Selects the resident LLM endpoint family
    /// ([`resident_egress_allowlist_for_agent`]) and base-URL key
    /// ([`resident_base_url_host`]) instead of inferring them from the agent
    /// NAME. Unset ⇒ the legacy name-substring inference applies. Trusted
    /// central config only: a fragment-sourced agent may not set it, and
    /// [`AgentConfig::trusted_harness`] ignores it on an untrusted agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<AgentHarness>,
    /// Provenance, NOT a TOML field (never (de)serialized — set only by
    /// [`resolve_includes`] after merge). `true` when this agent was declared by an
    /// included, less-trusted fragment rather than the central config. Consulted by
    /// `resolve_agent_credentials` in `main.rs`, which refuses to mint ANY host
    /// credential (`credentials`/`auth_token_env`, regardless of source) for an
    /// agent flagged this way — a fragment can declare `[[agents.X.credentials]]
    /// command = "..."` (arbitrary host code exec) or `from_env`/`from_secret`
    /// naming any host env var / secret, and nothing short of refusal stops it from
    /// exfiltrating through the sandbox the moment the agent's identity resolves.
    #[serde(skip)]
    pub untrusted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AgentKind {
    Acp,
}

/// The agent HARNESS — the CLI that drives the session — declared by
/// `[agents.<name>].harness`. Orthogonal to the model backend: a `claude`
/// harness may talk to Anthropic or to an Anthropic-compatible gateway via
/// `ANTHROPIC_BASE_URL`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AgentHarness {
    Claude,
    Codex,
    Opencode,
    Pi,
    Copilot,
}

impl AgentHarness {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentHarness::Claude => "claude",
            AgentHarness::Codex => "codex",
            AgentHarness::Opencode => "opencode",
            AgentHarness::Pi => "pi",
            AgentHarness::Copilot => "copilot",
        }
    }
}

impl AgentConfig {
    /// The declared harness, honoured ONLY for a trusted (central-config) agent.
    /// A fragment-sourced agent is refused at load if it sets `harness`; this is
    /// the defense-in-depth half, so an untrusted agent can never steer the
    /// resident endpoint family through it.
    pub fn trusted_harness(&self) -> Option<AgentHarness> {
        if self.untrusted { None } else { self.harness }
    }
}

/// Which underlying CLI an agent invocation ultimately execs, whether it's called
/// directly (`command = "copilot"`) or through a `sh -c "<setup>; exec copilot ..."`
/// wrapper. This is the single source of truth for "is this a copilot/claude/codex
/// agent" — session-capture (`acp.rs`) and `--add-dir` injection (`config.rs`) must
/// both derive from it rather than each re-deriving their own string match, or they
/// drift out of sync (task #783: `starts_with` vs `contains` disagreed on any agent
/// whose shell arg ran setup before invoking the CLI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentCli {
    Claude,
    Copilot,
    Codex,
}

impl AgentCli {
    fn from_binary(token: &str) -> Option<Self> {
        match token {
            "claude" => Some(AgentCli::Claude),
            "copilot" => Some(AgentCli::Copilot),
            "codex" => Some(AgentCli::Codex),
            _ => None,
        }
    }
}

/// Resolves the CLI an agent invocation execs. For a bare command this is just the
/// command itself; for a `sh -c "<script>"` wrapper it's the command word of the last
/// shell segment (split on `;`, `&&`, `||`, `|`, newlines, with a leading `exec `
/// stripped) that names a known CLI — so a setup preamble like
/// `mkdir -p "$HOME/.copilot"; exec copilot ...` resolves to `Copilot`, not `None`,
/// and doesn't false-match on `.copilot` substrings inside the preamble either.
pub fn agent_cli_kind(command: &str, args: &[String]) -> Option<AgentCli> {
    // Match on the command's FILE NAME, never the literal string. An INCLUDED
    // config fragment must spell `command` ABSOLUTELY (`/bin/sh`), because
    // `resolve_bundle_relative_command` joins a bare `"sh"` to the fragment's own
    // directory (task #873). The old literal `command == "sh"` test therefore
    // missed every fragment-declared agent: `agent_cli_kind` returned `None`, so
    // `record_external_session` spawned NO recorder, so no `external_session_log=`
    // line reached the session log — and the interpreter pass, handed a log with
    // nothing but the header and `status=`, could only report "no transcript, no
    // recap" (observed on interactive `dpt-copilot` runs, 2026-09-07).
    let binary = std::path::Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(command);

    if let Some(kind) = AgentCli::from_binary(binary) {
        return Some(kind);
    }

    if matches!(binary, "sh" | "bash" | "zsh") && args.first().is_some_and(|arg| arg == "-c") {
        if let Some(script) = args.get(1) {
            return shell_script_cli_kind(script);
        }
    }

    None
}

pub(crate) fn is_shell_command(command: &str) -> bool {
    let program = Path::new(command)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or(command);
    [
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "fish",
        "pwsh",
        "powershell",
        "cmd",
    ]
    .iter()
    .any(|shell| program.eq_ignore_ascii_case(shell))
}

/// Splits `script` into segments on `;`, `&`, `|`, and newline, but only when those
/// characters appear outside a single- or double-quoted span — a naive substring
/// split would treat a separator character inside a quoted string literal (e.g.
/// `echo 'x; copilot foo'`) as a real segment boundary (task #783). A backslash
/// outside single quotes (whether inside a double-quoted span or bare) escapes the
/// following character, so `\"` doesn't close a quote and `\;` outside any quote
/// isn't treated as a segment boundary either, as a reasonable approximation of
/// shell quoting; single-quoted spans have no escape mechanism, matching POSIX
/// shell semantics.
fn shell_script_cli_kind(script: &str) -> Option<AgentCli> {
    let chars: Vec<char> = script.chars().collect();
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if !in_single && c == '\\' && i + 1 < chars.len() {
            current.push(c);
            current.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        } else if matches!(c, ';' | '&' | '|' | '\n') && !in_single && !in_double {
            segments.push(std::mem::take(&mut current));
            i += 1;
            continue;
        }
        current.push(c);
        i += 1;
    }
    segments.push(current);

    let mut found = None;
    for segment in segments {
        let mut token = segment.trim();
        if let Some(rest) = token.strip_prefix("exec ") {
            token = rest.trim_start();
        }
        let first_word = token.split_whitespace().next().unwrap_or("");
        let binary = first_word.rsplit('/').next().unwrap_or(first_word);
        if let Some(kind) = AgentCli::from_binary(binary) {
            found = Some(kind);
        }
    }
    found
}

/// One scoped credential injection for a sandboxed agent (M11-ext).
///
/// Each entry names exactly one **source** — where the scoped value is minted on
/// the HOST at `prepare` time — and exactly one **target** — how the (minimal,
/// scoped) value is exposed INSIDE the box. A credential DIR is never mounted; only
/// the resolved value crosses the boundary.
///
/// Sources belong in the TRUSTED central config only. `.varda` may reference secret
/// NAMES (`from_secret`) but must never carry a raw value or a `command`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CredentialConfig {
    /// SOURCE: read the value from this HOST env var at prepare time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_env: Option<String>,
    /// SOURCE: read the value from this named secret in the host secret store
    /// (`fnox` / Proton Pass), resolved by `fnox get <name>` at prepare time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_secret: Option<String>,
    /// SOURCE: alias of [`Self::from_secret`] that names the host secret store
    /// explicitly. Resolved identically (`fnox get <name>` on the host at prepare
    /// time); prefer this spelling when standardizing on fnox as the store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_fnox: Option<String>,
    /// SOURCE: run this command on the HOST at prepare time and use its stdout
    /// (trailing newline trimmed) — for host-minted, least-privilege short-lived
    /// tokens. The minting identity stays on the host; the box only sees the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// TARGET (default): inject the value as this scoped in-box env var.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    /// TARGET: stage the value as a read-only file at this absolute GUEST path
    /// (via the session's `stage_file`; cleaned on teardown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Re-mint (`command` sources) after this many seconds for long interactive
    /// sessions. Parsed and preserved for forward-compat; periodic refresh is a
    /// follow-up — today the value is minted ONCE at `prepare`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_seconds: Option<u64>,
    /// Allow this credential to resolve to NOTHING: an EMPTY (but successful) mint is
    /// skipped instead of failing the run. For deliberately conditional credentials —
    /// a `command` that gates on a wrapper env var, or one that emits nothing when the
    /// upstream it reads is not running. A command that FAILS (non-zero exit) still
    /// fails loudly: a broken mint must never silently degrade to an unauthenticated
    /// run. Has no effect on `from_env`, which is always skipped when unset/empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
}

/// The validated SOURCE of a [`CredentialConfig`] (exactly one is set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource<'a> {
    /// Host env var name.
    Env(&'a str),
    /// Host secret-store name (`fnox`).
    Secret(&'a str),
    /// Host command whose stdout is the value.
    Command(&'a str),
}

/// The validated TARGET of a [`CredentialConfig`] (exactly one is set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialTarget<'a> {
    /// Scoped in-box env var name.
    Env(&'a str),
    /// Absolute guest path for a staged read-only file.
    File(&'a str),
}

impl CredentialConfig {
    /// Validate and return the single source, erroring when none or more than one is set.
    pub fn source(&self) -> Result<CredentialSource<'_>> {
        let set = self.from_env.is_some() as u8
            + self.from_secret.is_some() as u8
            + self.from_fnox.is_some() as u8
            + self.command.is_some() as u8;
        if set == 0 {
            bail!(
                "credential entry has no source: set exactly one of `from_env`, `from_secret`, `from_fnox`, or `command`"
            );
        }
        if set > 1 {
            bail!(
                "credential entry sets multiple sources: use exactly one of `from_env`, `from_secret`, `from_fnox`, or `command`"
            );
        }
        if let Some(name) = &self.from_env {
            Ok(CredentialSource::Env(name))
        } else if let Some(name) = &self.from_secret {
            Ok(CredentialSource::Secret(name))
        } else if let Some(name) = &self.from_fnox {
            Ok(CredentialSource::Secret(name))
        } else {
            Ok(CredentialSource::Command(
                self.command.as_deref().expect("command set"),
            ))
        }
    }

    /// Validate and return the single target, erroring when none or both are set.
    pub fn target(&self) -> Result<CredentialTarget<'_>> {
        match (self.env.as_deref(), self.file.as_deref()) {
            (Some(_), Some(_)) => {
                bail!("credential entry sets both `env` and `file`: choose exactly one target")
            }
            (Some(env), None) => Ok(CredentialTarget::Env(env)),
            (None, Some(file)) => Ok(CredentialTarget::File(file)),
            (None, None) => {
                bail!("credential entry has no target: set exactly one of `env` or `file`")
            }
        }
    }
}

impl AgentConfig {
    /// Effective credential list: the explicit `[[agents.X.credentials]]` entries,
    /// plus the legacy `auth_token_env`/`auth_token_target` single-token pair folded
    /// in as one-entry sugar (`from_env` → `env`, defaulting the target name to the
    /// source name). The legacy entry is appended last so explicit entries win on a
    /// duplicate target during resolution.
    pub fn effective_credentials(&self) -> Vec<CredentialConfig> {
        let mut creds = self.credentials.clone();
        if let Some(src) = &self.auth_token_env {
            creds.push(CredentialConfig {
                from_env: Some(src.clone()),
                env: Some(
                    self.auth_token_target
                        .clone()
                        .unwrap_or_else(|| src.clone()),
                ),
                ..Default::default()
            });
        }
        creds
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitConfig {
    #[serde(default = "default_auto_commit")]
    pub auto_commit: bool,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            auto_commit: default_auto_commit(),
        }
    }
}

impl Config {
    /// Resolve the effective sandbox provider for a route.
    ///
    /// Precedence: `route.sandbox` → `defaults.sandbox` → [`DEFAULT_SANDBOX_PROVIDER`].
    pub fn effective_sandbox<'a>(&'a self, route: &'a Route) -> &'a str {
        route
            .sandbox
            .as_deref()
            .or(self.defaults.sandbox.as_deref())
            .unwrap_or(DEFAULT_SANDBOX_PROVIDER)
    }
}

// ---------------------------------------------------------------------------
// Sandboxed-resident route enforcement (#461 capstone — `varda orchestrate`).
//
// The self-hosting orchestrator (the RESIDENT) runs inside a sandbox with a
// dedicated workspace mounted rw. These functions assert, IN CODE (not just
// docs), the load-bearing security gates before the resident is allowed to
// launch. A violation is a loud, refused launch — never a silent downgrade.
// ---------------------------------------------------------------------------

/// In-box env var NAMES that would hand the sandbox a `git push` credential — OR a
/// channel through which one can be injected (an askpass helper, an `SSH_AUTH_SOCK`
/// forward, a `GIT_CONFIG_*` override that installs a credential helper). A resident
/// receiving any of these — via a credential target OR via a plain `[…].env` map —
/// could authenticate a push to a remote, which the sandboxed-resident model forbids
/// (pushing is a separate, human-gated HOST step). Matched case-insensitively.
///
/// `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` are matched by prefix in
/// [`env_key_enables_push`], not listed here, because their suffix is unbounded.
pub const PUSH_CREDENTIAL_ENV_TARGETS: &[&str] = &[
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "GIT_TOKEN",
    "GIT_PASSWORD",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "SSH_AUTH_SOCK",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_TERMINAL_PROMPT",
];

/// Substrings of a staged-file TARGET path that would hand the sandbox a git push
/// credential: an SSH private key, a `*credential*` store file (`.git-credentials`,
/// `~/.config/git/credentials`, any `credential.helper = store --file <path>`
/// target), the gh CLI token store (`~/.config/gh/hosts.yml`), an askpass/credential
/// helper SCRIPT, or a netrc. Broad on purpose — a resident that stages ANY of these
/// as a file is carrying a push credential regardless of the exact filename.
pub const PUSH_CREDENTIAL_FILE_MARKERS: &[&str] = &[
    "credential", // .git-credentials, .config/git/credentials, *-credential-store, helper stores
    ".netrc",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "/.ssh/",
    ".config/gh", // gh CLI hosts.yml token store (any file under .config/gh)
    "askpass",    // askpass / credential-helper scripts
];

/// True when an in-box env var NAMED `key` would hand the sandbox a push credential
/// or a channel to inject one. Covers the fixed [`PUSH_CREDENTIAL_ENV_TARGETS`] list
/// plus the unbounded `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` family (which can set
/// `credential.helper` from the environment). Case-insensitive.
pub fn env_key_enables_push(key: &str) -> bool {
    if PUSH_CREDENTIAL_ENV_TARGETS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(key))
    {
        return true;
    }
    let upper = key.to_ascii_uppercase();
    upper.starts_with("GIT_CONFIG_KEY_") || upper.starts_with("GIT_CONFIG_VALUE_")
}

/// The first push-enabling key present in `env`, if any. `env` is the resident's
/// EFFECTIVE env (agent + sandbox + route + `.varda`, merged with the same
/// precedence as the real launch) — presence of the key is what matters, not its
/// origin or value, so a push-enabling var slipped in through ANY `[…].env` map is
/// caught here even though it is not a `[[credentials]]` entry.
pub fn env_enables_push(env: &BTreeMap<String, String>) -> Option<String> {
    env.keys().find(|key| env_key_enables_push(key)).cloned()
}

/// True when injecting `cred` into the box would give it a credential capable of
/// authenticating `git push` to a remote. Conservative: an unresolvable/ambiguous
/// target is treated as NOT a push cred here (the `target()` validation runs
/// elsewhere) so this never masks a config error — it only classifies valid ones.
pub fn credential_enables_push(cred: &CredentialConfig) -> bool {
    match cred.target() {
        Ok(CredentialTarget::Env(name)) => env_key_enables_push(name),
        Ok(CredentialTarget::File(path)) => {
            let lower = path.to_ascii_lowercase();
            PUSH_CREDENTIAL_FILE_MARKERS
                .iter()
                .any(|marker| lower.contains(marker))
        }
        Err(_) => false,
    }
}

/// The LLM endpoint family a sandboxed resident belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidentEndpointFamily {
    /// Anthropic endpoints + `ANTHROPIC_BASE_URL`.
    Anthropic,
    /// OpenAI endpoints + `OPENAI_BASE_URL`.
    OpenAi,
    /// Copilot — fails closed while its endpoint set is empty.
    Copilot,
}

const COPILOT_RESIDENT_UNSUPPORTED: &str = "Copilot resident sandbox egress is unsupported until exact non-push Copilot auth/API endpoints are known; \
     do not add blanket `github.com` to resident egress. Use Claude/Codex for `varda orchestrate`, or run \
     Copilot only as an ordinary worker sandbox with explicit route/user-approved egress.";

/// Resolve the resident endpoint family of `agent`: from its declared, TRUSTED
/// `harness` first (pass [`AgentConfig::trusted_harness`]), else by the legacy
/// agent-NAME inference (`claude*` → Anthropic, `codex*`/`openai*` → OpenAI,
/// `copilot*` → Copilot). `opencode`/`pi` harnesses have no known endpoint set
/// and fail closed, as does an unrecognised name.
pub fn resident_endpoint_family(
    agent: &str,
    harness: Option<AgentHarness>,
) -> Result<ResidentEndpointFamily> {
    if let Some(harness) = harness {
        return match harness {
            AgentHarness::Claude => Ok(ResidentEndpointFamily::Anthropic),
            AgentHarness::Codex => Ok(ResidentEndpointFamily::OpenAi),
            AgentHarness::Copilot => Ok(ResidentEndpointFamily::Copilot),
            AgentHarness::Opencode | AgentHarness::Pi => bail!(
                "resident endpoint policy for agent '{agent}' (harness '{}') is not configured; add exact LLM endpoints before using it as a sandboxed resident",
                harness.as_str()
            ),
        };
    }
    // Legacy fallback: custom, operator-configured resident agents (trusted
    // config) inherit the endpoint policy of the LLM family in their name, e.g.
    // `claude-resident`. Copilot is checked first so it stays fail-closed.
    let a = agent.to_ascii_lowercase();
    if a.contains("copilot") {
        Ok(ResidentEndpointFamily::Copilot)
    } else if a.contains("claude") {
        Ok(ResidentEndpointFamily::Anthropic)
    } else if a.contains("codex") || a.contains("openai") {
        Ok(ResidentEndpointFamily::OpenAi)
    } else {
        bail!(
            "resident endpoint policy for agent '{a}' is not configured; set `harness` on the agent or add exact LLM endpoints before using it as a sandboxed resident"
        )
    }
}

/// Return the resident egress allowlist for one backend agent (family resolved by
/// [`resident_endpoint_family`]).
///
/// This is intentionally NOT a worker sandbox policy. Workers may use whatever
/// egress their trusted route/user configuration permits. The long-lived resident
/// is stricter because allowing broad GitHub domains there can create a push or
/// exfiltration path from the orchestrator workspace.
pub fn resident_egress_allowlist_for_agent(
    agent: &str,
    harness: Option<AgentHarness>,
) -> Result<&'static [&'static str]> {
    match resident_endpoint_family(agent, harness)? {
        ResidentEndpointFamily::Anthropic => Ok(CLAUDE_RESIDENT_EGRESS_ALLOWLIST),
        ResidentEndpointFamily::OpenAi => Ok(CODEX_RESIDENT_EGRESS_ALLOWLIST),
        ResidentEndpointFamily::Copilot if !COPILOT_RESIDENT_EGRESS_ALLOWLIST.is_empty() => {
            Ok(COPILOT_RESIDENT_EGRESS_ALLOWLIST)
        }
        ResidentEndpointFamily::Copilot => bail!("{COPILOT_RESIDENT_UNSUPPORTED}"),
    }
}

/// The extra LLM endpoint a resident is configured to talk to through its own
/// base-URL override: the host of `ANTHROPIC_BASE_URL` for the Anthropic family, of
/// `OPENAI_BASE_URL` for OpenAI (e.g. an OpenCode Go gateway). The family comes
/// from [`resident_endpoint_family`] (trusted `harness`, else the agent name).
///
/// Read ONLY from the agent's central config env (`agent_env`), never from
/// sandbox/route/`.varda` env, so a repo cannot widen the resident's egress. The
/// sandbox must separately list the exact host in its egress policy. Only an
/// HTTPS URL with an ASCII DNS-style host (never an IP literal, in any
/// inet_aton spelling) and no userinfo counts. GitHub push and package
/// endpoints are excluded.
pub fn resident_base_url_host(
    agent: &str,
    harness: Option<AgentHarness>,
    agent_env: &BTreeMap<String, String>,
) -> Option<String> {
    let key = match resident_endpoint_family(agent, harness).ok()? {
        ResidentEndpointFamily::Anthropic => "ANTHROPIC_BASE_URL",
        ResidentEndpointFamily::OpenAi => "OPENAI_BASE_URL",
        ResidentEndpointFamily::Copilot => return None,
    };
    let (scheme, rest) = agent_env.get(key)?.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        port.parse::<u16>().ok()?;
        host
    } else {
        authority
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let valid = host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        // A DNS name's TLD is never a numeric IPv4 part: this rejects dotted-quad
        // IPv4 literals (`140.82.112.3`, a GitHub IP) AND the inet_aton/WHATWG
        // shorthand forms whose last label is decimal/octal (all digits) or hex
        // (`0x…`) — `140.82.112.0x3`, `0x8e.0x52.0x70.0x03`, `127.1`. Every IPv4
        // literal has a numeric last label, and resolvers (`getaddrinfo`) still
        // turn these into a direct IP, so approving one would open direct-IP
        // egress. `host` is already ASCII-lowercased, so `0X…` is covered too.
        && host.rsplit('.').next().is_some_and(|tld| {
            let decimal_or_octal = tld.bytes().all(|byte| byte.is_ascii_digit());
            let hex = tld
                .strip_prefix("0x")
                .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()));
            !decimal_or_octal && !hex
        });
    let github = ["github.com", "githubusercontent.com", "ghcr.io"]
        .iter()
        .any(|g| host == *g || host.ends_with(&format!(".{g}")));
    (valid && !github).then_some(host)
}

/// Inspect a workspace's `.git/config` (and any submodule configs under
/// `.git/modules`) for a pre-seeded push credential: a remote URL with an EMBEDDED
/// credential (`https://x-access-token:TOKEN@…`, `https://user:pass@…`) or a
/// configured `credential.helper`. A resident that *merges* worker branches is fine;
/// a workspace whose `.git/config` already carries a token-bearing remote or a
/// credential helper hands the box a push credential and is REFUSED.
///
/// Absent/unreadable configs are treated as clean (a bare workspace has no `.git`);
/// this only classifies configs it can read.
pub fn enforce_workspace_git_config(workspace: &Path) -> Result<()> {
    let git_dir = workspace.join(".git");
    inspect_git_config_file(&git_dir.join("config"), workspace)?;
    let modules = git_dir.join("modules");
    if modules.is_dir() {
        inspect_git_config_tree(&modules, workspace, 0)?;
    }
    Ok(())
}

/// Bounded recursive walk of a `.git/modules` tree, inspecting every `config` file.
fn inspect_git_config_tree(dir: &Path, workspace: &Path, depth: usize) -> Result<()> {
    if depth > 12 {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            inspect_git_config_tree(&path, workspace, depth + 1)?;
        } else if path.file_name().and_then(|n| n.to_str()) == Some("config") {
            inspect_git_config_file(&path, workspace)?;
        }
    }
    Ok(())
}

/// Maximum `[include]`/`[includeIf]` chain depth to follow, mirroring git's own
/// built-in include-depth limit — bounds recursion against a cyclic or
/// pathologically deep include chain.
const MAX_GIT_CONFIG_INCLUDE_DEPTH: usize = 10;

/// Read one git config file and reject an embedded-credential remote or a configured
/// credential helper, THEN recurse into any `[include]`/`[includeIf "…"]` `path =`
/// directives it carries. Missing/unreadable file ⇒ clean.
fn inspect_git_config_file(path: &Path, workspace: &Path) -> Result<()> {
    inspect_git_config_file_at_depth(path, workspace, 0)
}

/// `includeIf` condition predicates (`gitdir:`, `onbranch:`, …) are NOT evaluated —
/// every include is followed unconditionally, so this scan is conservative: it may
/// inspect a config that a real `git` invocation would not have included, but it
/// never misses one that could seed a push credential.
fn inspect_git_config_file_at_depth(path: &Path, workspace: &Path, depth: usize) -> Result<()> {
    if depth > MAX_GIT_CONFIG_INCLUDE_DEPTH {
        return Ok(());
    }
    let Ok(text) = fs::read_to_string(path) else {
        return Ok(());
    };
    if let Some(reason) = git_config_text_has_push_credential(&text) {
        bail!(
            "orchestration workspace {} has a pre-seeded push credential in its git config ({reason}); \
             the sandboxed resident MUST NOT carry a credential that can push to a remote. Remove the \
             embedded-credential remote / credential helper — pushing is a separate, human-gated host step.",
            workspace.display()
        );
    }
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    for included in included_config_paths(&text, base_dir) {
        inspect_git_config_file_at_depth(&included, workspace, depth + 1)?;
    }
    Ok(())
}

/// Strip a trailing `#`/`;` comment from a git-config line, mirroring git's own
/// quote-aware comment rule: `#`/`;` outside a double-quoted value starts a
/// comment; inside one (or escaped with `\`) it's literal. Returns the slice up to
/// (not including) the comment, or the whole line when there is none.
fn strip_unquoted_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' | ';' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Join backslash-continued physical lines of a git-config file into logical
/// lines, mirroring git's own line-continuation rule: a line ending in an ODD
/// number of trailing backslashes continues onto the next physical line, with the
/// trailing `\` and the newline removed and the two lines concatenated directly
/// (no whitespace inserted) — this is legal INSIDE a double-quoted value and is how
/// git lets a `path = "…"` value span multiple physical lines. An EVEN number of
/// trailing backslashes means the last one is itself escaped, so the line does NOT
/// continue. Must run on the RAW text before comment-stripping / quote-tracking,
/// since those operate within a single line and don't see across a continuation.
fn join_git_config_continuations(text: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        let trailing_backslashes = raw.chars().rev().take_while(|&c| c == '\\').count();
        if trailing_backslashes % 2 == 1 {
            current.push_str(&raw[..raw.len() - 1]);
        } else {
            current.push_str(raw);
            logical.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        logical.push(current);
    }
    logical
}

/// Collect resolved `path` values from `[include]` / `[includeIf "…"]` sections in
/// `text`. Relative paths resolve against `base_dir` (the directory containing the
/// including file, per git's own semantics); a leading `~/` (or bare `~`) resolves
/// against `$HOME`.
fn included_config_paths(text: &str, base_dir: &Path) -> Vec<PathBuf> {
    let mut section = String::new();
    let mut paths = Vec::new();
    for logical in join_git_config_continuations(text) {
        let line = logical.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let line = strip_unquoted_comment(line).trim_end();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if key != "path" || !(section == "include" || section.starts_with("includeif")) {
            continue;
        }
        if let Some(resolved) = resolve_git_config_include_path(value.trim(), base_dir) {
            paths.push(resolved);
        }
    }
    paths
}

/// Unescape a double-quoted git-config value's inner content: `\"` → `"`, `\\` →
/// `\`, `\n`/`\t`/`\b` → their control characters, per git's config value quoting
/// rules. Any other `\`-escape is passed through literally (matching git's leniency
/// rather than erroring). `value` must already have its surrounding quotes removed.
fn unescape_git_config_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{8}'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Decode a git-config value that may freely mix quoted and unquoted segments
/// which concatenate directly, e.g. `"creds".inc` → `creds.inc`, or
/// `"a"b"c"` → `abc` — a value is NOT required to be entirely quoted or entirely
/// bare. A `"` toggles the in-quotes state and is itself a delimiter, never
/// content. Each quoted segment's escapes are decoded via
/// [`unescape_git_config_value`] (`\"` → `"`, `\\` → `\`, `\n`/`\t`/`\b` → control
/// chars, …); outside quotes every character — including `\` — is literal, since
/// git config value syntax has no unquoted escaping.
///
/// This subsumes the simpler "fully quoted" case (`"foo"` tokenizes to `foo`)
/// without a separate special-case check, and closes the bypass where a
/// partially-quoted value like `"creds".inc` would previously fall through
/// untouched — keeping its literal quote characters — and resolve to a
/// nonexistent/wrong path, letting a crafted include dodge the scanner.
fn tokenize_git_config_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut in_quotes = false;
    let mut escaped = false;
    let mut segment_start = 0;
    for (idx, ch) in value.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => {
                    out.push_str(&unescape_git_config_value(&value[segment_start..idx]));
                    in_quotes = false;
                    segment_start = idx + 1;
                }
                _ => {}
            }
        } else if ch == '"' {
            out.push_str(&value[segment_start..idx]);
            in_quotes = true;
            segment_start = idx + 1;
        }
    }
    if in_quotes {
        out.push_str(&unescape_git_config_value(&value[segment_start..]));
    } else {
        out.push_str(&value[segment_start..]);
    }
    out
}

/// Resolve one `include(If).path` value to an absolute path: `~/…` (or bare `~`)
/// against `$HOME`, a relative path against `base_dir`, an absolute path as-is.
/// Returns `None` for an empty value or a `~`-prefixed value with no `$HOME` set.
///
/// The value is first decoded with [`tokenize_git_config_value`], which handles
/// arbitrary quoted/unquoted segment interleaving — a naive
/// `trim_matches('"')`-style check would resolve a crafted
/// `path = "..\\/evil\"dir"` (or a partially-quoted `"creds".inc`) to a DIFFERENT
/// literal path than real git does, letting an attacker point real git's include
/// at a credential-seeding file while this scanner looks elsewhere and reports
/// clean.
fn resolve_git_config_include_path(value: &str, base_dir: &Path) -> Option<PathBuf> {
    let value = tokenize_git_config_value(value);
    if value.is_empty() {
        return None;
    }
    if let Some(rest) = value.strip_prefix("~/") {
        let home = std::env::var_os("HOME")?;
        return Some(PathBuf::from(home).join(rest));
    }
    if value == "~" {
        return std::env::var_os("HOME").map(PathBuf::from);
    }
    let p = PathBuf::from(&value);
    Some(if p.is_absolute() { p } else { base_dir.join(p) })
}

/// Classify git-config TEXT (INI-like) for a push credential. Returns a redacted
/// reason (never the secret itself) when the config embeds a credential in a remote
/// URL or configures a `credential.helper`.
fn git_config_text_has_push_credential(text: &str) -> Option<String> {
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
            None => (line.to_ascii_lowercase(), ""),
        };
        // `[credential]` / `[credential "https://…"]` with a non-empty helper.
        if section.starts_with("credential") && key == "helper" && !value.is_empty() {
            return Some("credential.helper is configured".to_owned());
        }
        // A remote (or any) URL that embeds userinfo (`user[:pass]@host`).
        if key == "url" && url_embeds_credential(value) {
            return Some("remote url embeds an inline credential".to_owned());
        }
    }
    None
}

/// True when `url` carries a non-empty userinfo component (`scheme://userinfo@host…`)
/// — e.g. `https://x-access-token:TOKEN@github.com/…` or `https://user:pass@…`. The
/// userinfo value itself is never returned, so callers cannot leak the secret.
fn url_embeds_credential(url: &str) -> bool {
    let Some((_, after_scheme)) = url.split_once("://") else {
        return false;
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    match authority.split_once('@') {
        Some((userinfo, _host)) => !userinfo.is_empty(),
        None => false,
    }
}

/// Refuse an orchestration workspace that is not a DEDICATED directory, so the
/// blast radius of the rw mount stays bounded to un-pushed work. Refused:
/// `$HOME` itself or any ancestor of `$HOME` (e.g. `/`, `/Users`, `/home`), the
/// dev tree `$HOME/dev`, and anything that OVERLAPS the Varda control plane —
/// the Varda home (`$VARDA_HOME`, else `$HOME/.varda`) or `$HOME/.varda`, as an
/// ancestor, the directory itself, or anything inside it (#1623). The default
/// workspace ([`default_orchestrate_workspace_dir`]) lives outside it.
pub fn enforce_dedicated_workspace(workspace: &Path) -> Result<()> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    enforce_dedicated_workspace_with(workspace, home.as_deref(), &control_plane_dirs())
}

/// The Varda control-plane directories no workspace or mount may overlap:
/// [`varda_home`] and `$HOME/.varda` (they differ when `$VARDA_HOME` is set).
pub fn control_plane_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(varda_home) = varda_home() {
        dirs.push(varda_home);
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        dirs.extend(
            crate::sandbox::CONTROL_PLANE_DENYLIST
                .iter()
                .map(|entry| home.join(entry)),
        );
    }
    dirs
}

/// Default root for spawned workers' isolated checkouts:
/// `$XDG_STATE_HOME/varda/worktrees` (when set to an absolute path), else
/// `$HOME/.local/state/varda/worktrees`. Deliberately OUTSIDE the Varda control
/// plane: the checkout is mounted rw into the worker's sandbox, and the mount
/// denylist refuses any source under `~/.varda` / `$VARDA_HOME`.
pub fn default_worktree_root() -> Result<PathBuf> {
    default_worktree_root_with(
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

/// [`default_worktree_root`] over explicit env values (pure for tests).
fn default_worktree_root_with(
    xdg_state_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Result<PathBuf> {
    // The XDG spec says a relative value is invalid and must be ignored.
    let state = match xdg_state_home.filter(|p| p.is_absolute()) {
        Some(state) => state,
        None => home
            .context("HOME is not set; cannot derive the default worker worktree root")?
            .join(".local")
            .join("state"),
    };
    Ok(state.join("varda").join("worktrees"))
}

/// Resolve the effective worker worktree root from `defaults.worktree_root`
/// (expanded) or [`default_worktree_root`], then validate it with
/// [`validate_worktree_root`].
pub fn worktree_root(config: &Config) -> Result<PathBuf> {
    let root = match config.defaults.worktree_root.as_deref() {
        Some(raw) => PathBuf::from(
            expand_env_and_home(raw)
                .with_context(|| format!("invalid defaults.worktree_root '{raw}'"))?,
        ),
        None => default_worktree_root()?,
    };
    validate_worktree_root(&root)?;
    Ok(root)
}

/// Refuse a worker worktree root that is relative, or that overlaps the Varda
/// control plane or a credential store (inside it, or a folder above it).
/// Reuses the sandbox mount denylist so the two can never drift: a root that
/// passes here yields checkouts the sandbox will agree to mount.
pub fn validate_worktree_root(root: &Path) -> Result<()> {
    if !root.is_absolute() {
        bail!(
            "defaults.worktree_root '{}' must be an absolute path",
            root.display()
        );
    }
    crate::sandbox::check_credential_denylist(root).with_context(|| {
        format!(
            "refusing worker worktree root '{}': worker checkouts are mounted rw into their \
             sandbox, so the root must live outside the varda control plane and every \
             credential store (set defaults.worktree_root elsewhere, or unset it for the \
             default $XDG_STATE_HOME/varda/worktrees)",
            root.display()
        )
    })
}

/// The workspace `varda orchestrate` falls back to outside an orchestrated
/// repo: `<varda_home>-orchestrate/workspace` (by default
/// `~/.varda-orchestrate/workspace`). A SIBLING of the Varda home, never inside
/// it: the workspace is mounted rw, and the mount denylist refuses any source
/// under the control plane.
pub fn default_orchestrate_workspace_dir() -> Result<PathBuf> {
    default_orchestrate_workspace_dir_for(&varda_home()?)
}

/// [`default_orchestrate_workspace_dir`] for an explicit Varda home.
pub fn default_orchestrate_workspace_dir_for(varda_home: &Path) -> Result<PathBuf> {
    let parent = varda_home.parent().with_context(|| {
        format!(
            "cannot derive a default orchestration workspace beside Varda home {}; pass --workspace",
            varda_home.display()
        )
    })?;
    let name = varda_home
        .file_name()
        .with_context(|| {
            format!(
                "cannot derive a default orchestration workspace beside Varda home {}; pass --workspace",
                varda_home.display()
            )
        })?
        .to_string_lossy();
    Ok(parent.join(format!("{name}-orchestrate")).join("workspace"))
}

/// [`enforce_dedicated_workspace`] over an explicit `home` and control-plane
/// directories (pure for tests; the public wrapper reads the environment).
pub fn enforce_dedicated_workspace_with(
    workspace: &Path,
    home: Option<&Path>,
    control_planes: &[PathBuf],
) -> Result<()> {
    if !workspace.is_absolute() {
        bail!(
            "orchestration workspace {} must be an absolute path",
            workspace.display()
        );
    }
    let ws = crate::sandbox::resolve_symlinks(workspace);
    if let Some(home) = home {
        let home = crate::sandbox::resolve_symlinks(home);
        if ws == home {
            bail!(
                "orchestration workspace {} is $HOME; use a dedicated directory (never your home or dev tree)",
                workspace.display()
            );
        }
        if home.starts_with(&ws) {
            bail!(
                "orchestration workspace {} is an ancestor of $HOME ({}); use a dedicated directory",
                workspace.display(),
                home.display()
            );
        }
        let dev = crate::sandbox::resolve_symlinks(&home.join("dev"));
        if ws == dev {
            bail!(
                "orchestration workspace {} is your dev tree ({}); use a dedicated directory",
                workspace.display(),
                dev.display()
            );
        }
    }
    enforce_workspace_outside(workspace, control_planes)
}

/// Refuse a `workspace` that overlaps any of `protected` — an ancestor of it,
/// the path itself, or anything inside it. A rw workspace mount overlapping the
/// control plane (Varda home, operations store, the resident workspace record)
/// would let the resident rewrite host-owned state, e.g. forge its own
/// workspace of record (#1623).
pub fn enforce_workspace_outside(workspace: &Path, protected: &[PathBuf]) -> Result<()> {
    let ws = crate::sandbox::resolve_symlinks(workspace);
    for path in protected {
        let resolved = crate::sandbox::resolve_symlinks(path);
        if resolved.starts_with(&ws) || ws.starts_with(&resolved) {
            bail!(
                "orchestration workspace {} overlaps the Varda control plane {}; \
                 use a dedicated directory outside it",
                workspace.display(),
                path.display()
            );
        }
    }
    Ok(())
}

/// Best-effort canonicalization for prefix comparison; falls back to the path as
/// written when it does not yet exist on the host.
fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// True when `mounts` (merged `source[:target][:mode]` strings) mount `workspace`
/// as a READ-WRITE bind — the resident must be able to write its merged result to
/// the host-visible mount.
pub fn workspace_mounted_rw(mounts: &[String], workspace: &Path) -> bool {
    let ws = canonical_or_self(workspace);
    mounts.iter().any(|raw| {
        let Ok(spec) = crate::sandbox::parse_mount(raw) else {
            return false;
        };
        spec.writable && canonical_or_self(&spec.source) == ws
    })
}

/// Assert every load-bearing gate of the sandboxed-resident model before launch.
///
/// - **G1** — `workspace` is a dedicated dir (not `$HOME`/home-ancestor) and is
///   mounted **rw** in `mounts`.
/// - **G2** — the sandbox is **isolating** (`primitive != "local"`, name != `local`),
///   **net-restricted** (every `egress` host must be in the selected agent's exact
///   LLM endpoint allowlist; `github.com`/general hosts stay denied so there is no
///   push or exfiltration; an empty `egress` ⇒ `--network none` still passes), and
///   the resident identity carries **no push credential**. "No push credential"
///   spans every channel a credential can reach the box through: a forwarded SSH
///   agent, a push-capable `credentials` target, a push-enabling key in the
///   resident's EFFECTIVE `env` (agent + sandbox + route + `.varda`, per
///   `effective_env`), or a pre-seeded push credential in the workspace's
///   `.git/config`.
/// - **G7** — orchestration is enabled (so the broker is wired) and `local` is in
///   `deny_sandboxes` (spawned workers can never land un-sandboxed).
///
/// Any violation is a hard, refused launch. Net-deny already contains an actual push
/// today; this CLAIMED gate is defense-in-depth — if net-deny is ever misconfigured,
/// the resident must still hold no push credential.
#[allow(clippy::too_many_arguments)]
pub fn enforce_resident_launch(
    resident_agent: &str,
    sandbox_name: &str,
    sandbox: &SandboxConfig,
    mounts: &[String],
    workspace: &Path,
    credentials: &[CredentialConfig],
    effective_env: &BTreeMap<String, String>,
    forward_ssh_agent: bool,
    orchestration: &crate::orchestration::OrchestrationPolicy,
    agent_env: &BTreeMap<String, String>,
    resident_harness: Option<AgentHarness>,
) -> Result<()> {
    // G2 — isolating sandbox. A resident about to launch un-sandboxed is refused.
    if sandbox_name == DEFAULT_SANDBOX_PROVIDER || sandbox.primitive == "local" {
        bail!(
            "resident route resolved to an un-sandboxed provider (name='{sandbox_name}', primitive='{}'); \
             the orchestrator MUST run in an isolating sandbox (docker/microsandbox). Set an isolating \
             `sandbox` on the workspace route.",
            sandbox.primitive
        );
    }

    // G2 — microsandbox-parity egress semantics. A non-empty resident allow-list is
    // only acceptable when the provider can close the direct-IP bypass surface.
    // Docker's compatibility mode is DNS-pin only (`--dns 0.0.0.0` + `--add-host`),
    // so it blocks undeclared hostnames but still permits raw direct-IP egress on
    // the bridge network. For residents, do not silently downgrade that guarantee.
    if !sandbox.egress.is_empty() {
        if sandbox.egress_mode == EgressMode::DnsPin {
            bail!(
                "resident sandbox '{sandbox_name}' declares non-empty egress with `egress_mode = \"dns-pin\"`; \
                 residents require enforced egress because DNS pinning still allows direct-IP bypass. Use \
                 `microsandbox`, docker under strict/proxy egress, or set `egress = []` for fully offline."
            );
        }
        if !egress_is_enforced(&sandbox.primitive, sandbox.egress_mode) {
            bail!(
                "resident sandbox '{sandbox_name}' uses primitive '{}' with non-empty egress in `{:?}` mode, \
                 but this provider cannot enforce egress. Use `microsandbox`, docker (enforced via an \
                 allow-listing forward-proxy sidecar), or set `egress = []` for fully offline.",
                sandbox.primitive,
                sandbox.egress_mode
            );
        }
    }

    // G2 — LLM-only egress. The resident is a cloud LLM agent that MUST reach its
    // provider API, so a fully net-denied box would be inert. Permit egress ONLY to
    // that agent's fixed LLM-endpoint allowlist and deny everything else — crucially
    // `github.com` and any other host — so there is still NO push and NO arbitrary-host
    // exfiltration. An EMPTY egress still passes (fully offline is allowed). Matching
    // is a case-insensitive EXACT host comparison: no wildcard/suffix, so
    // `api.openai.com.attacker.com` is denied.
    let resident_allowlist = resident_egress_allowlist_for_agent(resident_agent, resident_harness)?;
    let base_url_host = resident_base_url_host(resident_agent, resident_harness, agent_env);
    for host in &sandbox.egress {
        let allowed = resident_allowlist
            .iter()
            .copied()
            .chain(base_url_host.as_deref())
            .any(|a| a.eq_ignore_ascii_case(host));
        if !allowed {
            bail!(
                "resident agent '{resident_agent}' sandbox '{sandbox_name}' allows egress to '{host}', which is not an approved endpoint for that agent; \
                 a net-restricted resident may reach ONLY its exact LLM API allowlist ({:?}) so there is no push \
                 and no exfiltration. Remove '{host}' from resident `egress` (github.com and general hosts stay denied).",
                resident_allowlist
            );
        }
    }

    // G2 — no push credential. The resident's identity must not reach a remote.
    if forward_ssh_agent {
        bail!(
            "resident identity forwards the SSH agent (`forward_ssh_agent = true`), which enables `git push`; \
             the sandboxed resident MUST NOT carry a push credential. Pushing is a separate, human-gated host step."
        );
    }
    for cred in credentials {
        if credential_enables_push(cred) {
            let target = match cred.target() {
                Ok(CredentialTarget::Env(name)) => format!("env `{name}`"),
                Ok(CredentialTarget::File(path)) => format!("file `{path}`"),
                Err(_) => "unknown target".to_owned(),
            };
            bail!(
                "resident identity injects a git push credential ({target}); the sandboxed resident MUST NOT \
                 carry a credential that can push to a remote. Remove it — pushing is a separate, human-gated host step."
            );
        }
    }
    // G2 — no push-enabling env. A push credential (or a channel to inject one) can
    // reach the box through ANY `[agents.X].env` / `[sandboxes.X].env` / `[[routes]].env`
    // map, not only via `[[credentials]]`. Scan the merged effective env.
    if let Some(key) = env_enables_push(effective_env) {
        bail!(
            "resident environment sets `{key}`, which hands the box a git push credential (or a channel to \
             inject one); the sandboxed resident MUST NOT carry a push credential. Remove it from the \
             agent/sandbox/route env — pushing is a separate, human-gated host step."
        );
    }

    // G1 — dedicated, rw workspace.
    enforce_dedicated_workspace(workspace)?;
    if !workspace_mounted_rw(mounts, workspace) {
        bail!(
            "orchestration workspace {} is not mounted read-write in the resident sandbox; add a \
             `{}:/workspace:rw` mount so the resident can merge worker branches against the host-visible dir.",
            workspace.display(),
            workspace.display()
        );
    }
    // G2 (defense-in-depth) — a workspace whose `.git/config` already carries a
    // token-bearing remote or a credential helper is a pre-seeded push credential.
    enforce_workspace_git_config(workspace)?;

    // G7 — broker wired + workers isolated.
    if !orchestration.enabled {
        bail!(
            "orchestration is disabled for the resident route; enable `[routes.orchestration] enabled = true` \
             so the spawn broker is wired and the resident can launch capped workers."
        );
    }
    if !orchestration.deny_sandboxes.iter().any(|s| s == "local") {
        bail!(
            "resident orchestration policy does not deny the `local` sandbox; add `local` to `deny_sandboxes` \
             so spawned workers can never land un-sandboxed."
        );
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitResult {
    pub config_path: String,
    pub operations_dir: String,
}

pub fn init_workspace(force: bool) -> Result<InitResult> {
    let home = varda_home()?;
    let config_path = home.join(CONFIG_FILENAME);
    let operations_dir = home.join(OPERATIONS_DIRNAME);
    let tasks_dir = operations_dir.join(TASKS_DIRNAME);
    let recaps_dir = operations_dir.join(RECAPS_DIRNAME);
    let runs_dir = operations_dir.join(RUNS_DIRNAME);
    let operations_readme = operations_dir.join(OPERATIONS_README);

    if config_path.exists() && !force {
        bail!(
            "{} already exists; pass --force to overwrite it",
            config_path.display()
        );
    }

    fs::create_dir_all(&home)
        .with_context(|| format!("failed to create Varda home {}", home.display()))?;
    ensure_git_repo(&home)?;
    fs::create_dir_all(&tasks_dir).context("failed to create tasks directory")?;
    fs::create_dir_all(&recaps_dir).context("failed to create recaps directory")?;
    fs::create_dir_all(&runs_dir).context("failed to create runs directory")?;

    fs::write(&config_path, DEFAULT_CONFIG).context("failed to write default config")?;
    ensure_keep_file(&tasks_dir.join(".gitkeep"))?;
    ensure_keep_file(&recaps_dir.join(".gitkeep"))?;
    ensure_keep_file(&runs_dir.join(".gitkeep"))?;

    if !operations_readme.exists() || force {
        fs::write(&operations_readme, OPERATIONS_README_CONTENT)
            .context("failed to write operations README")?;
    }

    Ok(InitResult {
        config_path: config_path.display().to_string(),
        operations_dir: operations_dir.display().to_string(),
    })
}

fn ensure_git_repo(path: &Path) -> Result<()> {
    if path.join(".git").exists() {
        return Ok(());
    }

    let output = Command::new("git")
        .arg("init")
        .arg(path)
        .output()
        .with_context(|| format!("failed to start git init for {}", path.display()))?;

    if !output.status.success() {
        bail!(
            "git init {} failed with status {}; stderr: {}",
            path.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(())
}

pub fn varda_home() -> Result<PathBuf> {
    if let Ok(home) = std::env::var(VARDA_HOME_ENV)
        && !home.trim().is_empty()
    {
        return Ok(PathBuf::from(home));
    }

    let home = std::env::var("HOME").context("HOME is not set and VARDA_HOME was not provided")?;
    Ok(PathBuf::from(home).join(".varda"))
}

pub fn config_file() -> Result<PathBuf> {
    Ok(varda_home()?.join(CONFIG_FILENAME))
}

/// Lowercase hex sha256 digest of `bytes`, in the same format an
/// `include[].sha256` pin is written in.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Merge every `config.include` entry's fragment into `config`.
///
/// Precedence: on a `sandboxes`/`agents` name collision, the CENTRAL config
/// always wins (an included name already defined centrally is silently
/// skipped). Among includes themselves, a LATER include wins over an earlier
/// one. Routes have no name: central routes stay first, included routes are
/// appended in include order.
///
/// `requires_commands`/`requires_secrets` declared by a fragment are unioned
/// into `config.requires_commands`/`config.requires_secrets` (deduped).
///
/// CENTRAL `config.routes`/`config.sandboxes` are never touched/expanded by
/// this function — only content coming from an included fragment goes
/// through mount expansion.
///
/// When an entry declares a `sha256` pin, the exact bytes just read from the
/// fragment (never a re-read — that would reintroduce a time-of-check/
/// time-of-use gap) are hashed and compared against it. On mismatch, `mode`
/// decides what happens: [`VerifyMode::Strict`] refuses the whole load;
/// [`VerifyMode::DiagnosticDegraded`] warns loudly on stderr, continues with
/// the unverified content, and records a human-readable warning in the
/// returned `Vec` so the (read-only diagnostic) caller can label its output
/// as unverified.
fn resolve_includes(
    config_dir: &Path,
    config: &mut Config,
    mode: VerifyMode,
) -> Result<Vec<String>> {
    let central_sandbox_names: std::collections::HashSet<String> =
        config.sandboxes.keys().cloned().collect();
    let central_agent_names: std::collections::HashSet<String> =
        config.agents.keys().cloned().collect();
    let mut unverified_warnings = Vec::new();

    for entry in &config.include {
        let expanded_path = expand_env_and_home(entry.path())
            .with_context(|| format!("failed to resolve include path {}", entry.path()))?;
        let include_path = PathBuf::from(resolve_bundle_relative(&expanded_path, config_dir));
        let bundle_dir = include_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| config_dir.to_path_buf());

        let mut content = fs::read_to_string(&include_path)
            .with_context(|| format!("failed to read included config fragment {}", entry.path()))?;

        if let Some(pin) = entry.sha256_pin() {
            let actual = sha256_hex(content.as_bytes());
            if actual != pin {
                let message = format!(
                    "config include {} failed sha256 verification: expected {pin}, got {actual}",
                    entry.path()
                );
                match mode {
                    VerifyMode::Strict => {
                        content = resolve_pin_mismatch(
                            &include_path,
                            entry.path(),
                            &bundle_dir,
                            &content,
                            pin,
                            &actual,
                        )?;
                    }
                    VerifyMode::DiagnosticDegraded => {
                        eprintln!(
                            "WARNING: {message}; continuing with UNVERIFIED content because \
                             this is a read-only diagnostic command"
                        );
                        unverified_warnings.push(message);
                    }
                }
            }
        }

        let mut fragment = parse_and_process_fragment(&content, entry.path(), &bundle_dir)?;

        config.routes.append(&mut fragment.routes);
        for (name, sandbox) in fragment.sandboxes {
            if !central_sandbox_names.contains(&name) {
                config.sandboxes.insert(name, sandbox);
            }
        }
        for (name, agent) in fragment.agents {
            if !central_agent_names.contains(&name) {
                config.agents.insert(name, agent);
            }
        }
        for tracker in fragment.trackers {
            if !config.trackers.iter().any(|t| t.name == tracker.name) {
                config.trackers.push(tracker);
            }
        }
        for command in fragment.requires_commands {
            if !config.requires_commands.contains(&command) {
                config.requires_commands.push(command);
            }
        }
        for secret in fragment.requires_secrets {
            if !config.requires_secrets.contains(&secret) {
                config.requires_secrets.push(secret);
            }
        }
    }

    Ok(unverified_warnings)
}

/// Parse a fragment's raw `content` and apply the per-fragment processing shared by
/// [`resolve_includes`]'s merge loop and [`fragment_capability_summary`]: unknown-key
/// rejection, nested-include rejection, mount expansion relative to `bundle_dir`, and
/// flagging every route/sandbox/agent as `untrusted`. Extracting this into one
/// function (rather than two hand-synced copies) is what makes the two call sites
/// incapable of drifting — see #765 follow-up / cross-review #806.
fn parse_and_process_fragment(
    content: &str,
    entry_path: &str,
    bundle_dir: &Path,
) -> Result<ConfigFragment> {
    reject_unknown_fragment_keys(content, entry_path)?;
    let mut fragment: ConfigFragment = toml::from_str(content)
        .with_context(|| format!("failed to parse included config fragment {entry_path}"))?;
    if !fragment.include.is_empty() {
        bail!(
            "included config fragment {entry_path} declares its own `include`; \
             nested includes are not supported"
        );
    }
    if !fragment.secrets.is_empty() {
        bail!(
            "included config fragment {entry_path} declares `[secrets.*]`; the \
             credential-injector secret catalog is trusted central config only — \
             a fragment may not name host fnox entries"
        );
    }

    for route in &mut fragment.routes {
        expand_route_mounts(route, Some(bundle_dir))?;
        // This route comes from a less-trusted included fragment, not the
        // central config — `resolve_sandbox_for` unions its own `env` keys
        // into `varda_env_keys` so a fnox binding in it is refused. See the
        // field doc on `untrusted`.
        route.untrusted = true;
    }
    for sandbox in fragment.sandboxes.values_mut() {
        expand_sandbox_mounts(sandbox, Some(bundle_dir))?;
        // Same provenance flag as above, for fragment-sourced sandboxes. See
        // the field doc on `SandboxConfig::untrusted`.
        sandbox.untrusted = true;
    }
    for agent in fragment.agents.values_mut() {
        agent.command = resolve_bundle_relative_command(&agent.command, bundle_dir);
        if let Some(working_dir) = &agent.working_dir {
            agent.working_dir = Some(resolve_bundle_relative_command(working_dir, bundle_dir));
        }
        // `harness` selects the resident LLM endpoint family; like agent env
        // and credentials it is trusted central config only.
        if let Some(harness) = agent.harness {
            bail!(
                "included config fragment {entry_path} sets `harness = \"{}\"` on an agent; \
                 `harness` is trusted central config only — set it in ~/.varda/config.toml",
                harness.as_str()
            );
        }
        // This agent comes from a less-trusted included fragment, not the
        // central config — `resolve_agent_credentials` (main.rs) refuses to
        // mint any host credential for it. See the field doc on `untrusted`.
        agent.untrusted = true;
    }

    Ok(fragment)
}

/// Field names recognized by [`ConfigFragment`] / [`SandboxConfig`] / [`AgentConfig`]
/// / [`Route`] / [`CredentialConfig`], used by [`reject_unknown_fragment_keys`] to
/// catch a key an included fragment sets that this varda version does not
/// understand (a typo, or version skew between the varda that authored a shared
/// bundle and the one loading it).
///
/// MAINTENANCE: there is no compile-time reflection available here, so each list
/// must be updated BY HAND whenever a field is added to (or renamed on) the
/// corresponding struct — this is a known trade-off, not an oversight. If a struct
/// gains a `#[serde(rename = "...")]` field, list it under the RENAMED name (the
/// name as it appears in TOML), matching what serde itself accepts.
const FRAGMENT_TOP_LEVEL_FIELDS: &[&str] = &[
    "routes",
    "sandboxes",
    "agents",
    "requires_commands",
    "requires_secrets",
    "trackers",
    "include",
    "secrets",
];
pub(crate) const SANDBOX_CONFIG_FIELDS: &[&str] = &[
    "image",
    "build",
    "image_from",
    "primitive",
    "engine",
    "mounts",
    "task_mounts",
    "env",
    "egress",
    "egress_mode",
    "egress_proxy_image",
    "memory",
    "cpus",
    "tmpfs",
    "secrets",
    "secrets_scope",
    "sidecars",
];
pub(crate) const AGENT_CONFIG_FIELDS: &[&str] = &[
    "kind",
    "command",
    "args",
    "max_prompt_tokens",
    "working_dir",
    "env",
    "streams_output",
    "auth_token_env",
    "auth_token_target",
    "credentials",
    "secrets",
    "interactive_command",
    "interactive_args",
    "resume_command_template",
    "interpreter_agent",
    "skip_recap",
    "harness",
];
pub(crate) const CREDENTIAL_CONFIG_FIELDS: &[&str] = &[
    "from_env",
    "from_secret",
    "from_fnox",
    "command",
    "env",
    "file",
    "refresh_seconds",
    "optional",
];
pub(crate) const ROUTE_FIELDS: &[&str] = &[
    "glob",
    "agents",
    "sandbox",
    "mounts",
    "env",
    "orchestration",
    "verify",
];

/// Reject a key in `table` that isn't in `known` — named by `fragment_path` (the
/// include path as written) and `location` (e.g. `"sandboxes.mydev"`) so the error
/// pinpoints exactly where the unrecognized key lives.
fn check_table_keys(
    table: &toml::value::Table,
    known: &[&str],
    fragment_path: &str,
    location: &str,
) -> Result<()> {
    for key in table.keys() {
        if !known.contains(&key.as_str()) {
            bail!(
                "included config fragment {fragment_path} has an unrecognized key '{key}' in \
                 {location}; this varda version does not recognize it (possible typo or version \
                 skew) and refuses to silently ignore it"
            );
        }
    }
    Ok(())
}

/// Where THIS process is running, for the purpose of deciding who may be asked
/// to approve a capability change (#765 wave 2b, Decision 2). Order of checks in
/// [`detect_launch_context`] matters: `Sandboxed` is checked BEFORE the TTY check
/// so a sandboxed process that happens to have a pty attached still refuses
/// rather than ever offering the prompt — an agent must never be able to approve
/// its own capability escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchContext {
    /// A human is attached on a real terminal; may be prompted.
    InteractiveTty,
    /// `varda task run`, cron, any non-TTY run — must refuse, never block.
    Headless,
    /// Running inside a varda-managed sandbox (a spawned worker or the
    /// resident) — must refuse, and must never even offer the prompt.
    Sandboxed,
}

/// Detect [`LaunchContext`] for the current process.
///
/// Sandbox detection's PRIMARY signal is [`crate::sandbox::SANDBOXED_MARKER_ENV`]
/// (`mark_sandboxed`), which `acp.rs` sets on `CommandSpec.env` for EVERY
/// non-`local` sandbox launch — batch or interactive, with or without
/// orchestration's MCP broker wired. That universality matters: an interactive
/// docker/microsandbox launch with no broker attached (a human working
/// directly inside the sandbox on a real TTY) sets no `VARDA_MCP_ADDR`/
/// `VARDA_MCP_SOCKET`, so relying on those alone would let such a process
/// misclassify itself as `InteractiveTty` and get offered the approval prompt
/// from inside the very sandbox a capability change would affect (#806).
///
/// The `VARDA_MCP_ADDR`/`VARDA_MCP_SOCKET` guest-env signal `env_for_request`
/// sets when wiring an orchestrated agent to the host's MCP broker is kept as
/// an additional fallback signal — harmless belt-and-suspenders, since it can
/// only ever widen `Sandboxed` detection, never narrow it.
///
/// Interactivity reuses the codebase's existing `std::io::IsTerminal` convention
/// (see `main.rs`'s `--file`-less task-add prompt and `acp.rs`'s stream-to-terminal
/// check). Both stdin AND stdout are required to be a real terminal: a prompt
/// whose output is redirected away is not meaningfully "shown" to anyone even if
/// stdin happens to be a tty, and treating that as interactive would risk
/// silently blocking on a prompt no one can see — the exact failure mode
/// Decision 2 warns about for the headless case.
fn detect_launch_context() -> LaunchContext {
    if std::env::var_os(crate::sandbox::SANDBOXED_MARKER_ENV).is_some()
        || std::env::var_os("VARDA_MCP_ADDR").is_some()
        || std::env::var_os("VARDA_MCP_SOCKET").is_some()
    {
        return LaunchContext::Sandboxed;
    }
    use std::io::IsTerminal as _;
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        LaunchContext::InteractiveTty
    } else {
        LaunchContext::Headless
    }
}

/// Derive the [`config_approval::CapabilitySummary`] of a standalone fragment's
/// content, via the same [`parse_and_process_fragment`] helper [`resolve_includes`]
/// itself calls before merging, so the summary reflects exactly what would be
/// merged — without actually merging it into the caller's `Config`. Used to diff the
/// previously-approved copy of a bundle against its new content; never the full
/// merged config (approval is scoped per include file, matching
/// [`config_approval::ApprovalStore`]'s per-bundle-path keying).
fn fragment_capability_summary(
    content: &str,
    entry_path: &str,
    bundle_dir: &Path,
) -> Result<config_approval::CapabilitySummary> {
    let fragment = parse_and_process_fragment(content, entry_path, bundle_dir)?;
    let mut summary_config: Config =
        toml::from_str(DEFAULT_CONFIG).expect("DEFAULT_CONFIG template must parse");
    summary_config.routes = fragment.routes;
    summary_config.sandboxes = fragment.sandboxes;
    summary_config.agents = fragment.agents;
    summary_config.trackers = fragment.trackers;
    Ok(config_approval::CapabilitySummary::from_config(
        &summary_config,
    ))
}

/// Print a capability-change diff to stderr, critical (sandbox-escape / host-code-
/// exec) entries first — `changes` already arrives sorted that way from
/// [`config_approval::diff_capabilities`].
fn print_capability_diff(entry_path: &str, changes: &[config_approval::CapabilityChange]) {
    eprintln!(
        "config: included bundle {entry_path} changed and no longer matches its sha256 pin. \
         Its capability surface would change as follows:"
    );
    for change in changes {
        let marker = if change.critical { "!!" } else { " -" };
        eprintln!("  {marker} {}", change.sentence);
    }
}

/// Read a real y/N answer from the attached terminal. Only ever called from
/// [`LaunchContext::InteractiveTty`], so stdin/stdout are known to be real
/// terminals. EOF (`read_line` returning `Ok(0)`) reads as an empty answer, which
/// falls through to "no" — the same safe default as an explicit decline.
fn prompt_capability_approval() -> Result<bool> {
    use std::io::Write as _;
    print!("Approve this bundle's new capabilities and re-pin it? [y/N]: ");
    std::io::stdout().flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    Ok(matches!(
        input.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// On a Strict-mode pin mismatch, decide what content this include entry actually
/// resolves to: the launch-time capability-diff approval flow (#765 wave 2b,
/// Decisions 1-3), replacing the old unconditional refuse. Thin wrapper around
/// [`resolve_pin_mismatch_with`] that supplies the real [`LaunchContext`] and the
/// real interactive-prompt function; see that function for the actual logic and
/// its unit tests for the injectable seams this split exists for.
fn resolve_pin_mismatch(
    include_path: &Path,
    entry_path: &str,
    bundle_dir: &Path,
    new_content: &str,
    pin: &str,
    actual: &str,
) -> Result<String> {
    let store = config_approval::ApprovalStore::open()
        .context("failed to open the launch-time bundle approval store")?;
    resolve_pin_mismatch_with(
        include_path,
        entry_path,
        bundle_dir,
        new_content,
        pin,
        actual,
        detect_launch_context(),
        prompt_capability_approval,
        &store,
    )
}

/// Core decision logic for [`resolve_pin_mismatch`], with [`LaunchContext`], the
/// approval prompt, AND the [`config_approval::ApprovalStore`] injected so it's
/// testable without a real terminal or the real `VARDA_HOME` (Decision 2's
/// TTY-prompt path is exercised by passing a fake `ask` closure; the context table
/// itself is exercised by passing each [`LaunchContext`] variant directly; the store
/// seam lets tests build an isolated `ApprovalStore::open_at(tempdir)` directly
/// instead of mutating the process-wide `VARDA_HOME` env var, which `cargo test`'s
/// default concurrent execution would otherwise race across tests).
///
/// Returns the content this include entry should actually be parsed from —
/// callers must use the RETURNED string, not re-read the fragment file, so a
/// decline-fallback to previously-approved content is honored.
fn resolve_pin_mismatch_with(
    include_path: &Path,
    entry_path: &str,
    bundle_dir: &Path,
    new_content: &str,
    pin: &str,
    actual: &str,
    launch_context: LaunchContext,
    mut ask: impl FnMut() -> Result<bool>,
    store: &config_approval::ApprovalStore,
) -> Result<String> {
    let previously_approved = store
        .load_approved_content(include_path)
        .with_context(|| format!("failed to load a previously-approved copy of {entry_path}"))?;

    let old_summary = match &previously_approved {
        Some(prev) => fragment_capability_summary(prev, entry_path, bundle_dir)?,
        None => config_approval::CapabilitySummary::default(),
    };
    let new_summary = fragment_capability_summary(new_content, entry_path, bundle_dir)?;
    let changes = config_approval::diff_capabilities(&old_summary, &new_summary);

    // Decision 3: nothing security-relevant changed (a comment, key reorder, or
    // pure capability removal) — re-pin silently, never prompt.
    if changes.is_empty() {
        store
            .store_approval(include_path, new_content)
            .with_context(|| format!("failed to re-pin approved content for {entry_path}"))?;
        return Ok(new_content.to_owned());
    }

    let refuse = |detail: &str| -> anyhow::Error {
        anyhow::anyhow!(
            "config REFUSED: pinned include {entry_path} does not match its sha256 pin \
             (expected {pin}, got {actual}); the bundle content has changed since it was \
             pinned, and its capability surface changed too — {detail}"
        )
    };

    match launch_context {
        LaunchContext::Sandboxed => Err(refuse(
            "refusing inside a sandbox: approving a capability change from inside a \
             sandboxed worker or the resident would let it approve its own escalation, \
             so it is never even offered the prompt; approve on an interactive host launch",
        )),
        LaunchContext::Headless => Err(refuse(
            "refusing in a non-interactive/headless context (no TTY attached), rather \
             than blocking on a prompt no one can see; re-run interactively on a host \
             terminal to review and approve",
        )),
        LaunchContext::InteractiveTty => {
            print_capability_diff(entry_path, &changes);
            if ask()? {
                store
                    .store_approval(include_path, new_content)
                    .with_context(|| format!("failed to store approval for {entry_path}"))?;
                return Ok(new_content.to_owned());
            }
            if let Some(prev) = previously_approved {
                eprintln!(
                    "config: declined; falling back to the previously-approved content for \
                     {entry_path}"
                );
                return Ok(prev);
            }
            Err(refuse(
                "declined at the approval prompt, and no previously-approved content \
                 exists to fall back to",
            ))
        }
    }
}

/// Outcome of a standalone `varda config approve <path>` run (#765 follow-up
/// #809) — the CLI-command counterpart to the launch-time
/// [`resolve_pin_mismatch_with`] flow, for reviewing and re-pinning a bundle
/// OUTSIDE of a `varda run` launch. Returned rather than printed directly so
/// the caller (`main.rs`) controls the user-facing message and exit code for
/// each case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// Nothing security-relevant changed since the last approval (or the
    /// bundle grants nothing on first approval) — re-pinned silently,
    /// matching Decision 3.
    NoChanges,
    /// The capability diff was approved (via `--yes` or the interactive
    /// prompt) and the store was updated to the new content.
    Approved {
        changes: Vec<config_approval::CapabilityChange>,
    },
    /// The interactive prompt was shown and declined; the store was left
    /// untouched.
    Declined {
        changes: Vec<config_approval::CapabilityChange>,
    },
}

/// Review and re-pin a standalone bundle file at `path`, entry point for the
/// `varda config approve <path>` CLI command (#765 follow-up #809). Thin
/// wrapper around [`approve_bundle_with`] that supplies the real
/// [`LaunchContext`], the real interactive-prompt function, and a real
/// [`config_approval::ApprovalStore`]; see that function for the actual
/// decision logic and its unit tests for the injectable seams this split
/// exists for.
pub fn approve_bundle(path: &Path, auto_yes: bool) -> Result<ApprovalOutcome> {
    let store = config_approval::ApprovalStore::open()
        .context("failed to open the launch-time bundle approval store")?;
    approve_bundle_with(
        path,
        auto_yes,
        detect_launch_context(),
        prompt_capability_approval,
        &store,
    )
}

/// Core decision logic for [`approve_bundle`], with [`LaunchContext`], the
/// approval prompt, AND the [`config_approval::ApprovalStore`] injected so
/// it's testable without a real terminal or the real `VARDA_HOME` — same
/// rationale as [`resolve_pin_mismatch_with`]'s injectable seams.
///
/// `LaunchContext::Sandboxed` is refused UNCONDITIONALLY, checked before
/// `auto_yes` is ever consulted: a sandboxed worker or the resident must
/// never be able to approve its own capability escalation, `--yes` or not —
/// this is the same invariant [`resolve_pin_mismatch_with`] enforces for the
/// launch-time flow, and this standalone command must not diverge from it.
/// `auto_yes` only ever bypasses the prompt for `Headless`; `InteractiveTty`
/// always prompts regardless of `auto_yes`.
fn approve_bundle_with(
    path: &Path,
    auto_yes: bool,
    launch_context: LaunchContext,
    mut ask: impl FnMut() -> Result<bool>,
    store: &config_approval::ApprovalStore,
) -> Result<ApprovalOutcome> {
    let entry_path = path.display().to_string();
    let bundle_dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read bundle {entry_path}"))?;

    let previously_approved = store
        .load_approved_content(path)
        .with_context(|| format!("failed to load a previously-approved copy of {entry_path}"))?;

    let old_summary = match &previously_approved {
        Some(prev) => fragment_capability_summary(prev, &entry_path, &bundle_dir)?,
        None => config_approval::CapabilitySummary::default(),
    };
    let new_summary = fragment_capability_summary(&content, &entry_path, &bundle_dir)?;
    let changes = config_approval::diff_capabilities(&old_summary, &new_summary);

    if changes.is_empty() {
        store
            .store_approval(path, &content)
            .with_context(|| format!("failed to record approval for {entry_path}"))?;
        return Ok(ApprovalOutcome::NoChanges);
    }

    match launch_context {
        LaunchContext::Sandboxed => anyhow::bail!(
            "config approve REFUSED: cannot approve a capability change from inside a sandbox \
             — a sandboxed worker must never be able to approve its own escalation; run \
             `varda config approve` on an interactive host terminal instead"
        ),
        LaunchContext::Headless if !auto_yes => anyhow::bail!(
            "config approve REFUSED: no TTY attached to review and confirm {entry_path}'s \
             capability changes; re-run interactively, or pass --yes if it has already been \
             reviewed by other means"
        ),
        LaunchContext::Headless => {
            // auto_yes == true here
            store
                .store_approval(path, &content)
                .with_context(|| format!("failed to record approval for {entry_path}"))?;
            Ok(ApprovalOutcome::Approved { changes })
        }
        LaunchContext::InteractiveTty => {
            print_capability_diff(&entry_path, &changes);
            if ask()? {
                store
                    .store_approval(path, &content)
                    .with_context(|| format!("failed to record approval for {entry_path}"))?;
                Ok(ApprovalOutcome::Approved { changes })
            } else {
                Ok(ApprovalOutcome::Declined { changes })
            }
        }
    }
}

/// Parse a fragment's raw TOML text a SECOND time as a generic [`toml::Value`] and
/// reject any key the corresponding typed struct doesn't recognize.
///
/// The lenient, typed `toml::from_str::<ConfigFragment>` parse used elsewhere in
/// [`resolve_includes`] silently drops unknown fields (serde's default behavior for
/// a struct without `deny_unknown_fields`). That is fine — even desirable — for the
/// CENTRAL `config.toml`, which is edited by the same operator who runs it. But a
/// fragment/bundle may be authored on a different varda version and shared across
/// hosts: a security-relevant key this version doesn't recognize yet would silently
/// vanish, with the sandbox coming up on defaults for whatever it was meant to set.
///
/// `SandboxConfig`/`AgentConfig`/`Route`/`ConfigFragment` deliberately do NOT get
/// `#[serde(deny_unknown_fields)]` directly — those types are shared verbatim by the
/// central config's own (deliberately permissive) parsing, and making them strict
/// would also make central-config parsing strict. This check applies strictness
/// ONLY to fragment-sourced content, by re-parsing the same text out-of-band.
fn reject_unknown_fragment_keys(raw: &str, fragment_path: &str) -> Result<()> {
    let value: toml::Value = toml::from_str(raw).with_context(|| {
        format!("failed to parse included config fragment {fragment_path}")
    })?;
    let Some(table) = value.as_table() else {
        return Ok(());
    };

    check_table_keys(table, FRAGMENT_TOP_LEVEL_FIELDS, fragment_path, "top level")?;

    if let Some(sandboxes) = table.get("sandboxes").and_then(toml::Value::as_table) {
        for (name, sandbox) in sandboxes {
            if let Some(sandbox_table) = sandbox.as_table() {
                check_table_keys(
                    sandbox_table,
                    SANDBOX_CONFIG_FIELDS,
                    fragment_path,
                    &format!("sandboxes.{name}"),
                )?;
            }
        }
    }

    if let Some(agents) = table.get("agents").and_then(toml::Value::as_table) {
        for (name, agent) in agents {
            let Some(agent_table) = agent.as_table() else {
                continue;
            };
            check_table_keys(
                agent_table,
                AGENT_CONFIG_FIELDS,
                fragment_path,
                &format!("agents.{name}"),
            )?;
            if let Some(credentials) = agent_table.get("credentials").and_then(toml::Value::as_array)
            {
                for (idx, cred) in credentials.iter().enumerate() {
                    if let Some(cred_table) = cred.as_table() {
                        check_table_keys(
                            cred_table,
                            CREDENTIAL_CONFIG_FIELDS,
                            fragment_path,
                            &format!("agents.{name}.credentials[{idx}]"),
                        )?;
                    }
                }
            }
        }
    }

    if let Some(routes) = table.get("routes").and_then(toml::Value::as_array) {
        for (idx, route) in routes.iter().enumerate() {
            if let Some(route_table) = route.as_table() {
                check_table_keys(
                    route_table,
                    ROUTE_FIELDS,
                    fragment_path,
                    &format!("routes[{idx}]"),
                )?;
            }
        }
    }

    Ok(())
}

/// Expand `${env:NAME}` references and a leading `~` in a plain (non-mount)
/// string, e.g. an include path. `${env:NAME}` errors if `NAME` is unset.
fn expand_env_and_home(value: &str) -> Result<String> {
    let mut result = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${env:") {
        result.push_str(&rest[..start]);
        let after = &rest[start + "${env:".len()..];
        let end = after
            .find('}')
            .context("malformed ${env:NAME} reference: missing closing '}'")?;
        let name = &after[..end];
        let resolved = std::env::var(name).with_context(|| {
            format!("environment variable '{name}' referenced by ${{env:{name}}} is not set")
        })?;
        result.push_str(&resolved);
        rest = &after[end + 1..];
    }
    result.push_str(rest);

    if let Some(stripped) = result.strip_prefix('~')
        && (stripped.is_empty() || stripped.starts_with('/'))
    {
        let home = std::env::var("HOME").context("HOME is not set, cannot expand '~'")?;
        result = format!("{home}{stripped}");
    }

    Ok(result)
}

/// Resolve a bundle-relative path/value against `base_dir` (the directory the
/// value's OWN config fragment lives in). Values already absolute pass
/// through unchanged. Values containing the literal substring `{project}`
/// ALSO pass through unchanged: `{project}` is a symbolic placeholder
/// resolved later, at sandbox-launch time, by `crate::sandbox::expand_mount_path`
/// against the matched project root — resolving it here as a literal relative
/// path would corrupt it (e.g. "{project}/vendor" would become
/// "<bundle_dir>/{project}/vendor").
fn resolve_bundle_relative(value: &str, base_dir: &Path) -> String {
    if value.contains("{project}") {
        return value.to_owned();
    }
    let candidate = Path::new(value);
    if candidate.is_absolute() {
        value.to_owned()
    } else {
        base_dir.join(candidate).to_string_lossy().into_owned()
    }
}

fn resolve_bundle_relative_command(value: &str, base_dir: &Path) -> String {
    resolve_bundle_relative(value, base_dir)
}

/// Split a `source[:target][:mode]` mount spec on `:`, keeping any
/// `${env:NAME}` reference atomic (a `:` inside `${env:...}` is part of the
/// reference syntax, never a segment delimiter).
fn split_mount_segments(spec: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i < spec.len() {
        if spec[i..].starts_with("${env:") {
            match spec[i..].find('}') {
                Some(rel_end) => {
                    i += rel_end + 1;
                    continue;
                }
                None => break,
            }
        }
        if spec.as_bytes()[i] == b':' {
            segments.push(spec[seg_start..i].to_owned());
            seg_start = i + 1;
        }
        i += 1;
    }
    segments.push(spec[seg_start..].to_owned());
    segments
}

/// Expand `${env:NAME}` and a leading `~` (in whichever segment it leads) within
/// one mount segment. If a resolved `${env:NAME}` value itself contains `:`,
/// error WITHOUT embedding the resolved value in the message (it may be
/// credential-bearing) — name only the mount, segment role, and env var NAME.
fn expand_mount_segment(segment: &str, mount_desc: &str, segment_role: &str) -> Result<String> {
    let mut result = String::new();
    let mut rest = segment;
    while let Some(start) = rest.find("${env:") {
        result.push_str(&rest[..start]);
        let after = &rest[start + "${env:".len()..];
        let end = after.find('}').with_context(|| {
            format!("mount '{mount_desc}' ({segment_role} segment): malformed ${{env:NAME}} reference, missing closing '}}'")
        })?;
        let name = &after[..end];
        let value = std::env::var(name).with_context(|| {
            format!("mount '{mount_desc}' ({segment_role} segment): environment variable '{name}' referenced by ${{env:{name}}} is not set")
        })?;
        if value.contains(':') {
            bail!(
                "mount '{mount_desc}' ({segment_role} segment): value resolved from ${{env:{name}}} contains ':', which is not allowed in a mount segment"
            );
        }
        result.push_str(&value);
        rest = &after[end + 1..];
    }
    result.push_str(rest);

    if let Some(stripped) = result.strip_prefix('~')
        && (stripped.is_empty() || stripped.starts_with('/'))
    {
        let home = std::env::var("HOME").with_context(|| {
            format!(
                "mount '{mount_desc}' ({segment_role} segment): HOME is not set, cannot expand '~'"
            )
        })?;
        result = format!("{home}{stripped}");
    }

    Ok(result)
}

fn expand_relocatable_mount(spec: &str, bundle_dir: Option<&Path>) -> Result<String> {
    let segments = split_mount_segments(spec);
    let mut expanded = Vec::with_capacity(segments.len());
    for (idx, segment) in segments.iter().enumerate() {
        let role = match idx {
            0 => "source",
            1 => "target",
            _ => "mode",
        };
        let mut value = expand_mount_segment(segment, spec, role)?;
        if idx == 0
            && let Some(base) = bundle_dir
        {
            value = resolve_bundle_relative(&value, base);
        }
        expanded.push(value);
    }
    Ok(expanded.join(":"))
}

fn expand_route_mounts(route: &mut Route, bundle_dir: Option<&Path>) -> Result<()> {
    for mount in &mut route.mounts {
        *mount = expand_relocatable_mount(mount, bundle_dir)?;
    }
    Ok(())
}

fn expand_sandbox_mounts(sandbox: &mut SandboxConfig, bundle_dir: Option<&Path>) -> Result<()> {
    for mount in &mut sandbox.mounts {
        *mount = expand_relocatable_mount(mount, bundle_dir)?;
    }
    Ok(())
}

/// Per-key memoization cache: each key maps to its own `OnceLock`, so a cache
/// MISS only ever blocks concurrent callers asking for the SAME key (they wait
/// on that key's `get_or_init`), while different keys never contend with each
/// other beyond the brief map-lock needed to fetch-or-insert their cell. A
/// plain `HashMap<String, bool>` with a separate check-then-insert would let
/// two threads both miss on the same key and both run `compute` — for
/// `secret_is_resolvable` that means two redundant `fnox` shell-outs (each a
/// potential Vault network round trip), which defeats the point of caching.
struct MemoCache(Mutex<HashMap<String, std::sync::Arc<OnceLock<bool>>>>);

impl MemoCache {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    fn get_or_compute(&self, key: &str, compute: impl FnOnce() -> bool) -> bool {
        let cell = {
            let mut cache = self.0.lock().unwrap();
            std::sync::Arc::clone(
                cache
                    .entry(key.to_owned())
                    .or_insert_with(|| std::sync::Arc::new(OnceLock::new())),
            )
        };
        *cell.get_or_init(compute)
    }
}

fn command_on_path_cache() -> &'static MemoCache {
    static CACHE: OnceLock<MemoCache> = OnceLock::new();
    CACHE.get_or_init(MemoCache::new)
}

fn secret_resolvable_cache() -> &'static MemoCache {
    static CACHE: OnceLock<MemoCache> = OnceLock::new();
    CACHE.get_or_init(MemoCache::new)
}

/// Whether `command` resolves to an executable file somewhere on `$PATH`.
/// Cached for the lifetime of the process (keyed by command name) so that
/// repeated `resolve_config` calls within one `varda` invocation only ever
/// stat the filesystem once per distinct command.
fn command_on_path(command: &str) -> bool {
    command_on_path_cache().get_or_compute(command, || {
        std::env::var_os("PATH").is_some_and(|path_var| {
            std::env::split_paths(&path_var).any(|dir| dir.join(command).is_file())
        })
    })
}

/// Whether stdout captured from `fnox get NAME` counts as a resolved secret.
/// A bare newline (fnox exits 0 but the secret is unset/empty) must NOT count
/// as resolved — only non-whitespace content does.
fn fnox_output_is_resolved(output: &str) -> bool {
    !output.trim().is_empty()
}

/// Whether `fnox get name` resolves to a non-empty value on this host. Never
/// surfaces the resolved value anywhere — only success/emptiness is reported.
/// Cached for the lifetime of the process (keyed by secret name) so that
/// repeated `resolve_config` calls within one `varda` invocation only ever
/// shell out to `fnox` once per distinct secret — each shell-out can be a
/// network round trip to a Vault-backed store.
fn secret_is_resolvable(name: &str) -> bool {
    secret_resolvable_cache().get_or_compute(name, || {
        std::process::Command::new("fnox")
            .arg("get")
            .arg(name)
            .output()
            .map(|output| {
                output.status.success()
                    && fnox_output_is_resolved(&String::from_utf8_lossy(&output.stdout))
            })
            .unwrap_or(false)
    })
}

/// Fail loudly, at config-load time, when a declared `requires_commands` or
/// `requires_secrets` dependency is not satisfied on this host — listing
/// EVERY missing item in ONE error, not stopping at the first.
fn validate_requirements(config: &Config) -> Result<()> {
    let mut missing = Vec::new();

    for command in &config.requires_commands {
        if !command_on_path(command) {
            missing.push(format!("command '{command}' not found on $PATH"));
        }
    }
    for secret in &config.requires_secrets {
        if !secret_is_resolvable(secret) {
            missing.push(format!(
                "secret '{secret}' not resolvable via `fnox get {secret}`"
            ));
        }
    }

    if missing.is_empty() {
        return Ok(());
    }
    bail!(
        "config declares requirements not satisfied on this host:\n  - {}",
        missing.join("\n  - ")
    );
}

fn parse_central_config(path: &Path) -> Result<Config> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read config at {}", path.display()))?;
    let mut config: Config = toml::from_str(&content)
        .with_context(|| format!("failed to parse config at {}", path.display()))?;
    resolve_config_paths(path, &mut config)?;
    validate_include_pin_formats(&config)?;
    validate_trackers(&config.trackers)?;
    validate_config_secrets(&mut config)?;
    if config.defaults.worktree_root.is_some() {
        worktree_root(&config)?;
    }

    Ok(config)
}

/// Tier 1: parses only the central `config.toml` file itself. Does NOT resolve
/// `include`d bundle fragments and does NOT validate `requires_commands`/`requires_secrets`.
/// `config.include` is populated from parsing but left unprocessed — `sandboxes`/`agents`/
/// `routes` reflect only the central file's own content. Cheap and side-effect free (no
/// fragment file reads, no `fnox` shell-outs, no sha256 verification — a pin's FORMAT is
/// still validated here since that only inspects the already-parsed central config). Use
/// this for call sites that don't need bundle-sourced routes/agents/sandboxes to be correct.
pub fn load_config(path: impl AsRef<Path>) -> Result<Config> {
    let path = path.as_ref();
    let mut config = parse_central_config(path)?;
    remove_legacy_codex_exec_args(&mut config);
    add_varda_project_dir_to_default_agents(&mut config);

    Ok(config)
}

/// Tier 2: central-config parsing, then `resolve_includes` (merges bundle fragments'
/// `[[routes]]`/`[sandboxes.*]`/`[agents.*]`, verifying any `sha256` pin against the exact
/// bytes read), then the same agent-normalization steps as `load_config` (now applied to the
/// merged agent set, matching the pre-split behavior), then `validate_requirements` (enforces
/// `requires_commands`/`requires_secrets`).
///
/// Runs in [`VerifyMode::Strict`]: a pin mismatch refuses the whole load. This is the correct
/// default for anything that launches or dispatches work — use this call site unless you have
/// a specific, read-only diagnostic reason not to (see [`resolve_config_for_diagnostics`]).
pub fn resolve_config(path: impl AsRef<Path>) -> Result<Config> {
    resolve_config_with_mode(path.as_ref(), VerifyMode::Strict).map(|(config, _warnings)| config)
}

/// Tier 2, in [`VerifyMode::DiagnosticDegraded`]: identical to [`resolve_config`] except a
/// pinned include whose bytes don't match its `sha256` does NOT refuse the load — it warns
/// loudly (stderr) and continues with the unverified fragment content, and the returned `Vec`
/// names every include that failed verification so the caller can label its output as
/// unverified.
///
/// Reserved for READ-ONLY diagnostic commands (`inspect`, `doctor`) that must keep reporting
/// the true route/agent/sandbox even when a bundle has drifted. Anything that launches or
/// dispatches work (task run, orchestrate, plan, resume, spawn, …) MUST use [`resolve_config`]
/// instead — refusing is the safe behavior there.
pub fn resolve_config_for_diagnostics(path: impl AsRef<Path>) -> Result<(Config, Vec<String>)> {
    resolve_config_with_mode(path.as_ref(), VerifyMode::DiagnosticDegraded)
}

fn resolve_config_with_mode(path: &Path, mode: VerifyMode) -> Result<(Config, Vec<String>)> {
    let (config, warnings) = resolve_config_metadata(path, mode)?;
    validate_requirements(&config)?;
    Ok((config, warnings))
}

/// Resolve verified includes for a task update. Host command and secret
/// availability is checked when the task runs.
pub(crate) fn resolve_config_for_task_update(path: &Path) -> Result<Config> {
    resolve_config_metadata(path, VerifyMode::Strict).map(|(config, _)| config)
}

fn resolve_config_metadata(path: &Path, mode: VerifyMode) -> Result<(Config, Vec<String>)> {
    let mut config = parse_central_config(path)?;
    let config_dir = path
        .parent()
        .with_context(|| format!("config path {} has no parent", path.display()))?;
    let warnings = resolve_includes(config_dir, &mut config, mode)?;
    validate_trackers(&config.trackers)?;
    validate_config_secrets(&mut config)?;
    remove_legacy_codex_exec_args(&mut config);
    add_varda_project_dir_to_default_agents(&mut config);

    Ok((config, warnings))
}

pub fn save_config(path: impl AsRef<Path>, config: &Config) -> Result<()> {
    let path = path.as_ref();
    let content = toml::to_string_pretty(config).context("failed to serialize config")?;
    fs::write(path, content)
        .with_context(|| format!("failed to write config at {}", path.display()))?;

    Ok(())
}

pub fn add_project_route(path: impl AsRef<Path>, glob: String, agents: Vec<String>) -> Result<()> {
    if agents.is_empty() {
        bail!("project route must allow at least one agent");
    }

    let mut config = load_config_raw(&path)?;

    for agent in &agents {
        if !config.agents.contains_key(agent) && !config.roles.contains_key(agent) {
            bail!("unknown agent or role '{agent}'");
        }
    }

    config.routes.insert(
        0,
        Route {
            glob,
            agents,
            sandbox: None,
            mounts: Vec::new(),
            env: BTreeMap::new(),
            orchestration: None,
            verify: Vec::new(),
            untrusted: false,
        },
    );
    save_config(path, &config)
}

fn load_config_raw(path: impl AsRef<Path>) -> Result<Config> {
    let path = path.as_ref();
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read config at {}", path.display()))?;
    let config = toml::from_str(&content)
        .with_context(|| format!("failed to parse config at {}", path.display()))?;

    Ok(config)
}

fn resolve_config_paths(path: &Path, config: &mut Config) -> Result<()> {
    let operations_dir = Path::new(&config.defaults.operations_dir);
    if operations_dir.is_absolute() {
        return Ok(());
    }

    let config_dir = path
        .parent()
        .with_context(|| format!("config path {} has no parent", path.display()))?;
    config.defaults.operations_dir = config_dir.join(operations_dir).display().to_string();

    Ok(())
}

/// Match a `command` field by its FILE NAME, never the literal string.
/// `resolve_bundle_relative_command` rewrites a bare, fragment-declared command
/// (e.g. `"codex"`) to an absolute bundle path (task #873), so any load-time
/// normalization that keys off the command must resolve the basename first —
/// a literal `command == "codex"` check silently never fires for a
/// fragment-sourced agent, letting it skip normalization passes that a
/// centrally-defined agent always gets.
fn command_basename(command: &str) -> &str {
    std::path::Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(command)
}

fn remove_legacy_codex_exec_args(config: &mut Config) {
    for agent in config.agents.values_mut() {
        if command_basename(&agent.command) != "codex"
            || !agent.args.iter().any(|arg| arg == "exec")
        {
            continue;
        }

        let mut cleaned = Vec::with_capacity(agent.args.len());
        let mut index = 0;

        while index < agent.args.len() {
            if agent.args[index] == "--ask-for-approval" {
                index += 1;
                if agent.args.get(index).is_some_and(|value| value == "never") {
                    index += 1;
                }
                continue;
            }

            cleaned.push(agent.args[index].clone());
            index += 1;
        }

        agent.args = cleaned;
    }
}

fn add_varda_project_dir_to_default_agents(config: &mut Config) {
    for agent in config.agents.values_mut() {
        match command_basename(&agent.command) {
            "codex" => add_codex_varda_project_dir(agent),
            "claude" => add_varda_dirs_as_arg_pairs(&mut agent.args),
            "sh" if matches!(
                agent_cli_kind(&agent.command, &agent.args),
                Some(AgentCli::Copilot)
            ) =>
            {
                add_varda_dirs_to_shell_arg(&mut agent.args);
            }
            _ => {}
        }

        if agent
            .interactive_command
            .as_deref()
            .is_some_and(|command| command == "sh")
        {
            let is_wrapped_agent = agent
                .interactive_args
                .as_deref()
                .is_some_and(|args| agent_cli_kind("sh", args).is_some());
            if is_wrapped_agent && let Some(args) = agent.interactive_args.as_mut() {
                add_varda_dirs_to_shell_arg(args);
            }
        }

        if let Some(template) = agent.resume_command_template.as_mut() {
            if template.contains("codex resume") && !template.contains(" -C ") {
                template.push_str(" -C {project}");
            }
            if template.contains("codex resume") && !template.contains(" -s ") {
                template.push_str(" -s workspace-write");
            }
            if template.contains("codex resume")
                || template.contains("claude --resume")
                || template.contains("copilot --resume=")
            {
                add_shell_fragment_once(template, "--add-dir {varda_project}", "{varda_project}");
                add_shell_fragment_once(template, "--add-dir {varda_home}", "{varda_home}");
            }
        }
    }
}

fn add_codex_varda_project_dir(agent: &mut AgentConfig) {
    let mut additions = Vec::new();
    if !agent.args.iter().any(|arg| arg == "{varda_project}") {
        additions.extend(["--add-dir".to_owned(), "{varda_project}".to_owned()]);
    }
    if !agent.args.iter().any(|arg| arg == "{varda_home}") {
        additions.extend(["--add-dir".to_owned(), "{varda_home}".to_owned()]);
    }
    if additions.is_empty() {
        return;
    }

    let insert_at = agent
        .args
        .iter()
        .position(|arg| arg == "--sandbox")
        .unwrap_or(agent.args.len());
    agent.args.splice(insert_at..insert_at, additions);
}

fn add_varda_dirs_as_arg_pairs(args: &mut Vec<String>) {
    add_arg_pair_once(args, "--add-dir", "{varda_project}");
    add_arg_pair_once(args, "--add-dir", "{varda_home}");
}

fn add_arg_pair_once(args: &mut Vec<String>, flag: &str, value: &str) {
    if args.iter().any(|arg| arg == value) {
        return;
    }
    args.push(flag.to_owned());
    args.push(value.to_owned());
}

fn add_varda_dirs_to_shell_arg(args: &mut [String]) {
    if let Some(shell_command) = args.get_mut(1) {
        add_shell_fragment_once(
            shell_command,
            "--add-dir {varda_project}",
            "{varda_project}",
        );
        add_shell_fragment_once(shell_command, "--add-dir {varda_home}", "{varda_home}");
    }
}

fn add_shell_fragment_once(command: &mut String, addition: &str, marker: &str) {
    if !command.contains(marker) {
        command.push(' ');
        command.push_str(addition);
    }
}

fn ensure_keep_file(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::write(path, "").with_context(|| format!("failed to write {}", path.display()))?;
    }

    Ok(())
}

fn default_auto_commit() -> bool {
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn egress_label_globs_need_the_docker_proxy() {
        let sandbox = |toml_text: &str| toml::from_str::<super::SandboxConfig>(toml_text).unwrap();
        let glob = "egress = [\"*vsblobprodsea*.blob.core.windows.net\"]";
        assert!(super::validate_label_globs("d", &sandbox(&format!("primitive = \"docker\"\negress_mode = \"proxy\"\n{glob}"))).is_ok());
        assert!(super::validate_label_globs("m", &sandbox(&format!("primitive = \"microsandbox\"\n{glob}"))).is_err());
        assert!(super::validate_label_globs("p", &sandbox(&format!("primitive = \"docker\"\negress_mode = \"dns-pin\"\n{glob}"))).is_err());
        assert!(super::validate_label_globs("b", &sandbox("primitive = \"docker\"\negress = [\"*ab*.windows.net\"]")).is_err());
    }

    #[test]
    fn always_is_refused_outside_agent_secrets() {
        let secrets = std::collections::BTreeMap::from([(
            "LLM".to_owned(),
            toml::from_str::<crate::secrets::SecretConfig>(
                "command = 'mint'\nhosts = ['api.anthropic.com']\nalways = true",
            )
            .unwrap(),
        )]);
        let err = super::refuse_always_secrets(&secrets, "[secrets]").unwrap_err();
        assert!(format!("{err}").contains("only `[agents.X.secrets.*]`"));
    }

    use super::*;

    fn agent_with_credentials(credentials: Vec<CredentialConfig>) -> AgentConfig {
        AgentConfig {
            requires_sandbox: false,
            secrets: std::collections::BTreeMap::new(),
            untrusted: false,
            kind: AgentKind::Acp,
            command: "claude".to_owned(),
            args: vec![],
            max_prompt_tokens: None,
            working_dir: None,
            env: BTreeMap::new(),
            streams_output: None,
            auth_token_env: None,
            auth_token_target: None,
            credentials,
            interactive_command: None,
            interactive_args: None,
            resume_command_template: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
        }
    }

    #[test]
    fn agent_cli_kind_agrees_across_real_config_shapes() {
        // Bare command, as used by the default `claude`/`codex` agents.
        assert_eq!(agent_cli_kind("claude", &[]), Some(AgentCli::Claude));
        assert_eq!(
            agent_cli_kind("codex", &["exec".to_owned()]),
            Some(AgentCli::Codex)
        );

        // `sh -c "copilot ..."`, as used by the default `copilot` agent.
        let bare_wrapped = vec![
            "-c".to_owned(),
            "copilot -p \"$(cat)\" --allow-all-tools -s".to_owned(),
        ];
        assert_eq!(agent_cli_kind("sh", &bare_wrapped), Some(AgentCli::Copilot));

        // `sh -c "<setup>; exec copilot ..."`, as used by `adb-copilot` (task #783):
        // a trustedFolders preamble runs before the CLI is exec'd. The preamble's
        // `.copilot` substring must NOT cause a false match on its own, and the
        // segment that actually execs copilot must be found despite the preamble.
        let setup_wrapped = vec![
            "-c".to_owned(),
            "mkdir -p \"$HOME/.copilot\"; exec copilot -p \"$(cat)\" --allow-all-tools -s"
                .to_owned(),
        ];
        assert_eq!(
            agent_cli_kind("sh", &setup_wrapped),
            Some(AgentCli::Copilot)
        );

        // A setup preamble ending in `&&` rather than `;`, and no `exec`.
        let and_wrapped = vec![
            "-c".to_owned(),
            "mkdir -p \"$HOME/.copilot\" && copilot -p \"$(cat)\"".to_owned(),
        ];
        assert_eq!(agent_cli_kind("sh", &and_wrapped), Some(AgentCli::Copilot));

        // Unknown CLI wrapped in sh -c resolves to None, not a false positive.
        let unknown_wrapped = vec!["-c".to_owned(), "opencode run --auto".to_owned()];
        assert_eq!(agent_cli_kind("sh", &unknown_wrapped), None);
    }

    #[test]
    fn agent_cli_kind_resolves_an_absolute_shell_command() {
        // An INCLUDED fragment must spell the command absolutely (task #873), and
        // that must not cost the agent its external-session capture (no recorder
        // => transcript-less session log => the interpreter cannot produce a recap).
        let wrapped = vec![
            "-c".to_owned(),
            "copilot -p \"$(cat)\" --allow-all-tools --add-dir /p -s".to_owned(),
        ];
        assert_eq!(
            agent_cli_kind("/bin/sh", &wrapped),
            Some(AgentCli::Copilot),
            "an absolute /bin/sh wrapper must resolve like a bare sh one"
        );
        assert_eq!(
            agent_cli_kind("/bin/bash", &wrapped),
            Some(AgentCli::Copilot)
        );
        assert_eq!(
            agent_cli_kind("/opt/homebrew/bin/claude", &[]),
            Some(AgentCli::Claude),
            "an absolute agent binary must resolve by its file name"
        );
    }

    #[test]
    fn agent_cli_kind_ignores_separators_inside_quoted_strings() {
        assert_eq!(
            agent_cli_kind("sh", &["-c".to_owned(), "echo 'x; copilot foo'".to_owned()]),
            None,
            "a separator character inside a quoted string must not be treated as a real segment boundary"
        );
    }

    #[test]
    fn agent_cli_kind_ignores_backslash_escaped_separator_outside_quotes() {
        assert_eq!(
            agent_cli_kind("sh", &["-c".to_owned(), "echo x\\; copilot foo".to_owned()]),
            None,
            "a backslash-escaped separator outside any quote must not be treated as a real segment boundary"
        );
    }

    #[test]
    fn add_varda_project_dir_to_default_agents_injects_for_setup_wrapped_copilot() {
        // Regression test for task #783: an agent whose shell arg runs setup before
        // `exec copilot ...` must still get the `--add-dir` injection, using the same
        // `agent_cli_kind` predicate that drives session-capture in acp.rs.
        let mut config: Config = toml::from_str(DEFAULT_CONFIG).expect("default config parses");
        config.agents.insert(
            "adb-copilot".to_owned(),
            AgentConfig {
                requires_sandbox: false,
                secrets: std::collections::BTreeMap::new(),
                untrusted: false,
                kind: AgentKind::Acp,
                command: "sh".to_owned(),
                args: vec![
                    "-c".to_owned(),
                    "mkdir -p \"$HOME/.copilot\"; exec copilot -p \"$(cat)\" --allow-all-tools -s"
                        .to_owned(),
                ],
                max_prompt_tokens: None,
                working_dir: None,
                env: BTreeMap::new(),
                streams_output: None,
                auth_token_env: None,
                auth_token_target: None,
                credentials: vec![],
                interactive_command: None,
                interactive_args: None,
                resume_command_template: None,
                interpreter_agent: None,
                skip_recap: false,
                harness: None,
            },
        );

        add_varda_project_dir_to_default_agents(&mut config);

        let args = &config.agents["adb-copilot"].args;
        assert!(
            args[1].contains("--add-dir {varda_project}"),
            "expected varda_project add-dir injection, got: {}",
            args[1]
        );
        assert!(
            args[1].contains("--add-dir {varda_home}"),
            "expected varda_home add-dir injection, got: {}",
            args[1]
        );
    }

    #[test]
    fn credential_source_and_target_validation() {
        // Exactly one source + one target resolves.
        let ok = CredentialConfig {
            from_env: Some("HOST_TOKEN".to_owned()),
            env: Some("IN_BOX".to_owned()),
            ..Default::default()
        };
        assert_eq!(ok.source().unwrap(), CredentialSource::Env("HOST_TOKEN"));
        assert_eq!(ok.target().unwrap(), CredentialTarget::Env("IN_BOX"));

        // No source / no target both error.
        let bare = CredentialConfig::default();
        assert!(bare.source().is_err(), "no source must error");
        let no_target = CredentialConfig {
            command: Some("mint".to_owned()),
            ..Default::default()
        };
        assert!(no_target.target().is_err(), "no target must error");

        // Multiple sources / both targets error.
        let two_sources = CredentialConfig {
            from_env: Some("A".to_owned()),
            command: Some("mint".to_owned()),
            env: Some("X".to_owned()),
            ..Default::default()
        };
        assert!(two_sources.source().is_err(), "multiple sources must error");
        let two_targets = CredentialConfig {
            from_secret: Some("s".to_owned()),
            env: Some("X".to_owned()),
            file: Some("/etc/tok".to_owned()),
            ..Default::default()
        };
        assert!(two_targets.target().is_err(), "both targets must error");

        // `from_fnox` is an explicit alias of `from_secret`: same resolved source.
        let fnox = CredentialConfig {
            from_fnox: Some("vault/key".to_owned()),
            env: Some("IN_BOX".to_owned()),
            ..Default::default()
        };
        assert_eq!(fnox.source().unwrap(), CredentialSource::Secret("vault/key"));
        // ...and it counts as a source, so combining it with another errors.
        let fnox_plus = CredentialConfig {
            from_fnox: Some("vault/key".to_owned()),
            from_env: Some("A".to_owned()),
            env: Some("X".to_owned()),
            ..Default::default()
        };
        assert!(
            fnox_plus.source().is_err(),
            "from_fnox plus another source must error"
        );
    }

    #[test]
    fn fnox_env_ref_recognizes_whole_value_bindings_only() {
        assert_eq!(fnox_env_ref("${fnox:tfc-token}"), Some("tfc-token"));
        assert_eq!(fnox_env_ref("${fnox:vault/key}"), Some("vault/key"));
        // Not a whole-value binding / not a binding at all ⇒ left untouched.
        assert_eq!(fnox_env_ref("plain-literal"), None);
        assert_eq!(fnox_env_ref("Bearer ${fnox:token}"), None);
        assert_eq!(fnox_env_ref("${fnox:}"), None);
        assert_eq!(fnox_env_ref("${env:token}"), None);
        assert_eq!(fnox_env_ref("${fnox:token"), None);
    }

    #[test]
    fn effective_credentials_folds_legacy_auth_token_sugar() {
        // Legacy single-token pair becomes a trailing `from_env` → `env` entry, with
        // the target defaulting to the source name when `auth_token_target` is unset.
        let mut agent = agent_with_credentials(vec![]);
        agent.auth_token_env = Some("HOST_ANTHROPIC".to_owned());
        let creds = agent.effective_credentials();
        assert_eq!(creds.len(), 1);
        assert_eq!(
            creds[0].source().unwrap(),
            CredentialSource::Env("HOST_ANTHROPIC")
        );
        assert_eq!(
            creds[0].target().unwrap(),
            CredentialTarget::Env("HOST_ANTHROPIC")
        );

        agent.auth_token_target = Some("ANTHROPIC_API_KEY".to_owned());
        let creds = agent.effective_credentials();
        assert_eq!(
            creds[0].target().unwrap(),
            CredentialTarget::Env("ANTHROPIC_API_KEY")
        );

        // Explicit entries come first, legacy sugar appended last.
        agent.credentials = vec![CredentialConfig {
            command: Some("mint".to_owned()),
            file: Some("/home/agent/.token".to_owned()),
            ..Default::default()
        }];
        let creds = agent.effective_credentials();
        assert_eq!(creds.len(), 2);
        assert_eq!(
            creds[0].target().unwrap(),
            CredentialTarget::File("/home/agent/.token")
        );
        assert_eq!(
            creds[1].source().unwrap(),
            CredentialSource::Env("HOST_ANTHROPIC")
        );
    }

    #[test]
    fn credentials_list_parses_from_toml() {
        let toml = r#"kind = "acp"
command = "claude"

[[credentials]]
command = "gcloud auth print-access-token"
env = "CLOUDSDK_AUTH_ACCESS_TOKEN"

[[credentials]]
from_secret = "tfc-token"
env = "TF_TOKEN_app_terraform_io"

[[credentials]]
from_env = "HOST_TOKEN"
file = "/home/agent/.config/token"
refresh_seconds = 1800
"#;
        let agent: AgentConfig = toml::from_str(toml).unwrap();
        assert_eq!(agent.credentials.len(), 3);
        assert_eq!(
            agent.credentials[0].source().unwrap(),
            CredentialSource::Command("gcloud auth print-access-token")
        );
        assert_eq!(
            agent.credentials[1].source().unwrap(),
            CredentialSource::Secret("tfc-token")
        );
        assert_eq!(
            agent.credentials[2].target().unwrap(),
            CredentialTarget::File("/home/agent/.config/token")
        );
        assert_eq!(agent.credentials[2].refresh_seconds, Some(1800));
    }

    #[test]
    fn legacy_config_without_m10_bounds_parses_with_defaults() {
        // A pre-M10 config sets only `timeout_seconds`; the new bounds must fall
        // back to their serde defaults and the deprecated alias must feed the
        // soft ceiling unchanged.
        let legacy = r#"[defaults]
timeout_seconds = 600
operations_dir = "operations"

[[routes]]
glob = "**"
agents = ["codex"]

[agents.codex]
kind = "acp"
command = "codex"
args = []
"#;
        let config: Config = toml::from_str(legacy).expect("legacy config should parse");
        assert_eq!(config.defaults.idle_timeout_seconds, 180);
        assert_eq!(config.defaults.max_continuations, 0);
        assert_eq!(config.defaults.max_tool_calls, 0);
        assert_eq!(config.defaults.max_seconds, None);
        // With no explicit `max_seconds`, the deprecated `timeout_seconds` alias
        // supplies the soft ceiling — existing configs behave unchanged.
        assert_eq!(config.defaults.effective_max_seconds(), Some(600));
    }

    #[test]
    fn max_seconds_accepts_integer_and_none_keyword() {
        let with_int = r#"[defaults]
timeout_seconds = 600
operations_dir = "operations"
max_seconds = 1200
"#;
        let config: Config = toml::from_str(with_int).expect("integer max_seconds should parse");
        assert_eq!(config.defaults.max_seconds, Some(MaxSeconds::Seconds(1200)));
        assert_eq!(config.defaults.effective_max_seconds(), Some(1200));

        // Explicit "none" overrides the alias with "no ceiling".
        let none = r#"[defaults]
timeout_seconds = 600
operations_dir = "operations"
max_seconds = "none"
"#;
        let config: Config = toml::from_str(none).expect("none max_seconds should parse");
        assert_eq!(config.defaults.effective_max_seconds(), None);

        // `timeout_seconds = 0` with no explicit ceiling ⇒ no ceiling.
        let zero = r#"[defaults]
timeout_seconds = 0
operations_dir = "operations"
"#;
        let config: Config = toml::from_str(zero).expect("zero timeout should parse");
        assert_eq!(config.defaults.effective_max_seconds(), None);
    }

    #[test]
    fn parses_default_config() {
        let config: Config = toml::from_str(DEFAULT_CONFIG).expect("default config should parse");

        assert_eq!(config.defaults.timeout_seconds, 600);
        assert_eq!(config.defaults.idle_timeout_seconds, 180);
        assert_eq!(config.defaults.max_continuations, 0);
        assert_eq!(config.defaults.max_tool_calls, 0);
        // `max_seconds = "none"` ⇒ no soft ceiling, ignoring the deprecated alias.
        assert_eq!(
            config.defaults.max_seconds,
            Some(MaxSeconds::Keyword("none".to_owned()))
        );
        assert_eq!(config.defaults.effective_max_seconds(), None);
        assert_eq!(config.routes[0].agents, vec!["codex"]);
        assert_eq!(config.agents["codex"].command, "codex");
        assert!(!config.agents.contains_key("tester"));
        assert_eq!(config.roles["tester"].backend, "codex");
        assert!(config.roles["tester"].instructions.is_some());
        assert_eq!(config.agents["claude"].command, "claude");
        assert_eq!(
            config.agents["claude"].args,
            vec![
                "-p",
                "--permission-mode",
                "acceptEdits",
                "--add-dir",
                "{project}",
                "--add-dir",
                "{varda_project}",
                "--add-dir",
                "{varda_home}"
            ]
        );
        assert_eq!(
            config.agents["claude"].interactive_command.as_deref(),
            Some("sh")
        );
        assert!(
            config.agents["claude"]
                .interactive_args
                .as_ref()
                .is_some_and(|a| a[0] == "-c")
        );
        assert_eq!(config.agents["copilot"].command, "sh");
        assert_eq!(
            config.agents["copilot"].args,
            vec![
                "-c",
                "copilot -p \"$(cat)\" --allow-all-tools --add-dir {project} --add-dir {varda_project} --add-dir {varda_home} -s"
            ]
        );
        // M13b: copilot runs interactively under the sandbox too, seeded from the
        // staged prompt file — mirroring claude/codex.
        assert_eq!(
            config.agents["copilot"].interactive_command.as_deref(),
            Some("sh")
        );
        let copilot_interactive = config.agents["copilot"]
            .interactive_args
            .as_ref()
            .expect("copilot must have interactive_args wired for the sandbox interactive path");
        assert_eq!(copilot_interactive[0], "-c");
        assert!(
            copilot_interactive[1].contains("copilot \"$(cat $VARDA_PROMPT_FILE)\""),
            "copilot interactive must read the prompt from the staged VARDA_PROMPT_FILE, got: {}",
            copilot_interactive[1]
        );
        // Normalization must fold the varda dirs into the copilot interactive arg.
        assert!(copilot_interactive[1].contains("--add-dir {varda_project}"));
        assert!(copilot_interactive[1].contains("--add-dir {varda_home}"));
        // The `shell` agent (vmsbsh/vdocksh) drives a bare interactive shell with no
        // Varda recap to produce, so it must opt out of the interpreter pass.
        assert!(config.agents["shell"].skip_recap);
        assert_eq!(
            config.agents["shell"].interactive_command.as_deref(),
            Some("sh")
        );
        assert!(!config.agents["codex"].skip_recap);
        assert!(!config.agents["claude"].skip_recap);
        assert!(!config.agents["copilot"].skip_recap);
        assert_eq!(config.agents["codex"].max_prompt_tokens, None);
        assert!(
            !config.agents["codex"]
                .args
                .iter()
                .any(|arg| arg == "--ask-for-approval")
        );
        assert!(config.git.auto_commit);
    }

    #[test]
    fn strips_legacy_codex_exec_approval_args_on_load() {
        let path =
            std::env::temp_dir().join(format!("varda-legacy-codex-{}.toml", std::process::id()));
        let config = DEFAULT_CONFIG.replace(
            r#"args = ["exec", "--cd", ".", "--add-dir", "{varda_project}", "--add-dir", "{varda_home}", "--sandbox", "workspace-write", "-"]"#,
            r#"args = ["exec", "--cd", ".", "--sandbox", "workspace-write", "--ask-for-approval", "never", "-"]"#,
        );
        fs::write(&path, config).expect("config should be written");

        let config = load_config(&path).expect("legacy config should load");
        fs::remove_file(path).expect("config should be removed");

        assert_eq!(
            config.agents["codex"].args,
            vec![
                "exec",
                "--cd",
                ".",
                "--add-dir",
                "{varda_project}",
                "--add-dir",
                "{varda_home}",
                "--sandbox",
                "workspace-write",
                "-"
            ]
        );
    }

    #[test]
    fn prepends_project_route_before_catch_all() {
        let path = std::env::temp_dir().join(format!("varda-config-{}.toml", std::process::id()));
        fs::write(&path, DEFAULT_CONFIG).expect("config should be written");

        add_project_route(
            &path,
            "/work/project/**".to_owned(),
            vec!["codex".to_owned()],
        )
        .expect("project route should be prepended");

        let config = load_config(&path).expect("config should reload");
        fs::remove_file(path).expect("config should be removed");

        assert_eq!(config.routes.len(), 2);
        assert_eq!(config.routes[0].glob, "/work/project/**");
        assert_eq!(config.routes[0].agents, vec!["codex"]);
        assert_eq!(config.routes[1].glob, "**");
    }

    #[test]
    fn resolves_relative_operations_dir_against_config_dir() {
        let root = std::env::temp_dir().join(format!("varda-home-{}", std::process::id()));
        fs::create_dir_all(&root).expect("config directory should be created");
        let path = root.join("config.toml");
        fs::write(&path, DEFAULT_CONFIG).expect("config should be written");

        let config = load_config(&path).expect("config should load");

        assert_eq!(
            config.defaults.operations_dir,
            root.join("operations").display().to_string()
        );
    }

    #[test]
    fn default_config_round_trips_without_sandbox_keys() {
        let config: Config = toml::from_str(DEFAULT_CONFIG).expect("default config should parse");

        assert!(config.sandboxes.is_empty());
        assert!(config.defaults.sandbox.is_none());
        assert!(config.routes.iter().all(|route| route.sandbox.is_none()));

        let serialized = toml::to_string_pretty(&config).expect("config should serialize");
        // The only "sandbox" occurrences must be Codex's own `--sandbox` CLI args,
        // never our config keys (`sandbox = ` under [defaults]/[[routes]] or a
        // `[sandboxes]` table).
        assert!(
            !serialized.contains("sandbox = ") && !serialized.contains("[sandboxes"),
            "no sandbox config keys should be emitted when none are set: {serialized}"
        );

        let reparsed: Config = toml::from_str(&serialized).expect("serialized config should parse");
        assert_eq!(config, reparsed);
    }

    #[test]
    fn documented_config_knobs_parse_and_round_trip() {
        let documented = format!(
            r#"{DEFAULT_CONFIG}

[[routes]]
glob = "/work/gcp/**"
agents = ["claude"]
sandbox = "devcontainer"
env = {{ GCLOUD_PROJECT = "example-project" }}

[routes.orchestration]
enabled = false
max_depth = 1
max_fanout = 1
global_child_budget = 2

[[agents.claude.credentials]]
from_env = "CLAUDE_SANDBOX_TOKEN"
env = "ANTHROPIC_API_KEY"

[[agents.claude.credentials]]
from_secret = "gcp-service-account-json"
file = "/home/agent/.config/gcloud/application_default_credentials.json"

[[agents.claude.credentials]]
command = "gcloud auth print-access-token --impersonate-service-account=deployer@example-project.iam.gserviceaccount.com"
env = "CLOUDSDK_AUTH_ACCESS_TOKEN"

[[agents.claude.credentials]]
command = "gcloud auth print-access-token --impersonate-service-account=deployer@example-project.iam.gserviceaccount.com"
env = "GOOGLE_OAUTH_ACCESS_TOKEN"

[[agents.claude.credentials]]
from_secret = "tfc-token"
env = "TF_TOKEN_app_terraform_io"

[[agents.claude.credentials]]
from_secret = "azdo-pat"
env = "AZURE_DEVOPS_EXT_PAT"

[[agents.claude.credentials]]
from_secret = "azure-client-id"
env = "AZURE_CLIENT_ID"

[[agents.claude.credentials]]
from_secret = "azure-client-secret"
env = "AZURE_CLIENT_SECRET"

[[agents.claude.credentials]]
from_secret = "azure-tenant-id"
env = "AZURE_TENANT_ID"

[[agents.claude.credentials]]
command = "az account get-access-token --query accessToken -o tsv"
env = "AZURE_TOKEN"

[[agents.claude.credentials]]
command = "security find-generic-password -w -s varda-sandbox-token"
env = "CUSTOM_SANDBOX_TOKEN"
refresh_seconds = 1800

[agents.claude.env]
STATIC_TOOL_VALUE = "enabled"

[agents.local-shell]
kind = "acp"
command = "sh"
args = ["-c", "cat"]
interactive_command = "sh"
interactive_args = ["-i"]
interpreter_agent = "codex"

[sandboxes.devcontainer]
image_from = "devcontainer"
primitive = "docker"
env = {{ GCLOUD_PROJECT = "example-project" }}

[sandboxes.custom]
build = "./Dockerfile.varda"
primitive = "docker"

[orchestration]
enabled = true
max_depth = 2
max_fanout = 4
global_child_budget = 16
deny_sandboxes = ["local"]
"#
        );
        let config: Config =
            toml::from_str(&documented).expect("documented config examples should parse");

        assert_eq!(
            config.agents["local-shell"].interpreter_agent.as_deref(),
            Some("codex")
        );
        assert_eq!(config.agents["claude"].credentials.len(), 11);
        assert!(
            config.agents["claude"]
                .credentials
                .iter()
                .any(
                    |cred| cred.from_env.as_deref() == Some("CLAUDE_SANDBOX_TOKEN")
                        && cred.env.as_deref() == Some("ANTHROPIC_API_KEY")
                )
        );
        assert!(
            config.agents["claude"]
                .credentials
                .iter()
                .any(
                    |cred| cred.from_secret.as_deref() == Some("gcp-service-account-json")
                        && cred.file.as_deref()
                            == Some(
                                "/home/agent/.config/gcloud/application_default_credentials.json"
                            )
                )
        );
        assert!(config.agents["claude"].credentials.iter().any(|cred| {
            cred.command
                .as_deref()
                .is_some_and(|command| command.contains("gcloud auth print-access-token"))
                && cred.env.as_deref() == Some("CLOUDSDK_AUTH_ACCESS_TOKEN")
        }));
        assert_eq!(
            config.routes[1]
                .env
                .get("GCLOUD_PROJECT")
                .map(String::as_str),
            Some("example-project")
        );
        assert_eq!(
            config.sandboxes["devcontainer"]
                .env
                .get("GCLOUD_PROJECT")
                .map(String::as_str),
            Some("example-project")
        );
        assert_eq!(
            config.sandboxes["devcontainer"].image_from.as_deref(),
            Some("devcontainer")
        );
        assert_eq!(
            config.sandboxes["custom"].build.as_deref(),
            Some("./Dockerfile.varda")
        );
        assert!(config.orchestration.enabled);
        assert_eq!(config.orchestration.max_fanout, 4);
        assert!(
            config.routes[1]
                .orchestration
                .as_ref()
                .is_some_and(|policy| !policy.enabled && policy.max_depth == 1)
        );
        assert_eq!(config.agents["codex"].streams_output, Some(true));

        let serialized = toml::to_string_pretty(&config).expect("config should serialize");
        let reparsed: Config = toml::from_str(&serialized).expect("serialized config should parse");
        assert_eq!(config, reparsed);
    }

    #[test]
    fn resolves_effective_sandbox_provider_precedence() {
        let mut config: Config =
            toml::from_str(DEFAULT_CONFIG).expect("default config should parse");

        let route = config.routes[0].clone();
        assert_eq!(config.effective_sandbox(&route), DEFAULT_SANDBOX_PROVIDER);

        config.defaults.sandbox = Some("docker".to_owned());
        assert_eq!(config.effective_sandbox(&route), "docker");

        let route_with_sandbox = Route {
            glob: "**".to_owned(),
            agents: vec!["codex".to_owned()],
            sandbox: Some("firejail".to_owned()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            orchestration: None,
            verify: Vec::new(),
            untrusted: false,
        };
        assert_eq!(config.effective_sandbox(&route_with_sandbox), "firejail");
    }

    #[test]
    fn parses_sandboxes_table() {
        let toml = format!(
            "{DEFAULT_CONFIG}\n[sandboxes.docker]\nimage = \"varda:latest\"\nmounts = [\"/tmp\"]\negress = [\"api.example.com\"]\n"
        );
        let config: Config = toml::from_str(&toml).expect("config with sandboxes should parse");

        let docker = &config.sandboxes["docker"];
        assert_eq!(docker.image.as_deref(), Some("varda:latest"));
        assert_eq!(docker.mounts, vec!["/tmp"]);
        assert_eq!(docker.egress, vec!["api.example.com"]);
        assert_eq!(docker.egress_mode, EgressMode::Strict);
        // `primitive` defaults to "docker" when omitted, `build` to None.
        assert_eq!(docker.primitive, "docker");
        assert!(docker.build.is_none());
    }

    #[test]
    fn parses_explicit_egress_mode() {
        let toml = format!(
            "{DEFAULT_CONFIG}\n[sandboxes.docker]\nimage = \"varda:latest\"\negress = [\"api.example.com\"]\negress_mode = \"dns-pin\"\n"
        );
        let config: Config = toml::from_str(&toml).expect("config with egress mode should parse");
        assert_eq!(config.sandboxes["docker"].egress_mode, EgressMode::DnsPin);
    }

    #[test]
    fn sandbox_config_round_trips_primitive_and_build() {
        let toml = format!(
            "{DEFAULT_CONFIG}\n[sandboxes.rustvm]\nbuild = \"./testdata/Dockerfile.rust\"\nprimitive = \"microsandbox\"\n"
        );
        let config: Config = toml::from_str(&toml).expect("config with build should parse");

        let rustvm = &config.sandboxes["rustvm"];
        assert!(rustvm.image.is_none());
        assert_eq!(rustvm.build.as_deref(), Some("./testdata/Dockerfile.rust"));
        assert_eq!(rustvm.primitive, "microsandbox");

        // Round-trip: serialize then reparse to an identical config.
        let serialized = toml::to_string_pretty(&config).expect("config should serialize");
        let reparsed: Config = toml::from_str(&serialized).expect("serialized config should parse");
        assert_eq!(config, reparsed);
        // The explicit primitive survives serialization.
        assert_eq!(reparsed.sandboxes["rustvm"].primitive, "microsandbox");
    }

    #[test]
    fn initializes_git_repo_when_needed() {
        let root = std::env::temp_dir().join(format!("varda-git-init-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).expect("old test directory should be removed");
        }
        fs::create_dir_all(&root).expect("test directory should be created");

        ensure_git_repo(&root).expect("git repo should initialize");

        assert!(root.join(".git").exists());
        fs::remove_dir_all(root).expect("test directory should be removed");
    }
}

#[cfg(test)]
mod m6b_tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("varda-m6b-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn base_config() -> Config {
        let mut c: Config = toml::from_str(DEFAULT_CONFIG).unwrap();
        c.routes = vec![Route {
            glob: "**".to_owned(),
            agents: vec!["codex".to_owned()],
            sandbox: None,
            mounts: vec![],
            orchestration: None,
            env: BTreeMap::new(),
            verify: Vec::new(),
            untrusted: false,
        }];
        c
    }

    #[test]
    fn walk_up_finds_nearest_varda() {
        let root = tmp("walkup");
        let nested = root.join("a/b/c");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.join("a").join(VARDA_FILE), "sandbox = \"rust\"\n").unwrap();
        fs::write(nested.join(VARDA_FILE), "sandbox = \"go\"\n").unwrap();

        let found = find_nearest_varda(&nested, &root).unwrap();
        assert_eq!(found, nested.join(VARDA_FILE));

        // From the middle dir the higher `.varda` is the nearest.
        let mid = root.join("a/b");
        assert_eq!(
            find_nearest_varda(&mid, &root).unwrap(),
            root.join("a").join(VARDA_FILE)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reference_and_central_precedence() {
        let root = tmp("ref");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let mut config = base_config();
        config.sandboxes.insert(
            "rust".to_owned(),
            SandboxConfig {
                image: Some("rust:latest".to_owned()),
                ..SandboxConfig::default()
            },
        );

        // No `.varda` ⇒ central route/defaults ⇒ "local".
        let r = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        assert_eq!(r.name, "local");
        assert!(r.varda_file.is_none());

        // Reference `.varda` selects the central sandbox by name.
        fs::write(proj.join(VARDA_FILE), "sandbox = \"rust\"\n").unwrap();
        let r = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        assert_eq!(r.name, "rust");
        assert_eq!(r.config.image.as_deref(), Some("rust:latest"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn task_pinned_sandbox_wins_over_route_and_varda() {
        let root = tmp("pinned");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let mut config = base_config();
        config.sandboxes.insert(
            "msbshell".to_owned(),
            SandboxConfig {
                image: Some("msb:latest".to_owned()),
                ..SandboxConfig::default()
            },
        );

        // Route/defaults would resolve "local"; the task-pin forces "msbshell".
        let r = config
            .resolve_sandbox_for(&proj, &root, Some("msbshell"))
            .unwrap();
        assert_eq!(r.name, "msbshell");
        assert_eq!(r.config.image.as_deref(), Some("msb:latest"));
        assert!(r.varda_file.is_none());

        // Even a `.varda` reference is overridden by the task-pin (highest precedence).
        fs::write(proj.join(VARDA_FILE), "sandbox = \"rust\"\n").unwrap();
        let r = config
            .resolve_sandbox_for(&proj, &root, Some("msbshell"))
            .unwrap();
        assert_eq!(r.name, "msbshell");
        assert!(r.varda_file.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn task_pinned_unknown_sandbox_errors() {
        let root = tmp("pinned-unknown");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let config = base_config();

        let err = config
            .resolve_sandbox_for(&proj, &root, Some("nope"))
            .unwrap_err();
        assert!(err.to_string().contains("nope"));
        assert!(err.to_string().contains("not configured"));

        // "local" is always a valid pin (identity provider), never an error.
        let r = config
            .resolve_sandbox_for(&proj, &root, Some("local"))
            .unwrap();
        assert_eq!(r.name, "local");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_pin_leaves_route_based_resolution_unchanged() {
        let root = tmp("nopin");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let mut config = base_config();
        config.sandboxes.insert(
            "rust".to_owned(),
            SandboxConfig {
                image: Some("rust:latest".to_owned()),
                ..SandboxConfig::default()
            },
        );
        // A `.varda` reference still governs when no task-pin is supplied.
        fs::write(proj.join(VARDA_FILE), "sandbox = \"rust\"\n").unwrap();
        let r = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        assert_eq!(r.name, "rust");
        assert!(r.varda_file.is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn inline_varda_mount_is_hardened_and_ro() {
        let root = tmp("inline");
        let proj = root.join("proj");
        fs::create_dir_all(proj.join("ctx")).unwrap();
        let config = base_config();
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nmounts = [\"ctx:/ctx\"]\n",
        )
        .unwrap();

        let r = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        assert_eq!(r.name, "inline");
        assert_eq!(r.varda_mounts.len(), 1);
        // Forced :ro (writable not allowed by default) and source made absolute.
        assert!(r.varda_mounts[0].ends_with(":/ctx:ro"));
        assert!(r.varda_mounts[0].starts_with(proj.join("ctx").to_str().unwrap()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn inline_varda_may_not_grant_task_mounts() {
        let root = tmp("inline-task-mounts");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let config = base_config();
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\ntask_mounts = [\"/\"]\n",
        )
        .unwrap();

        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("task_mounts"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn inline_varda_may_not_enable_cargo_vendor() {
        let root = tmp("inline-cargo-vendor");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let config = base_config();
        // A repo-committed `.varda` must not be able to make the HOST run
        // `cargo vendor` on an attacker-chosen manifest. `cargo_vendor` is
        // central-config only; the inline origin never sets `untrusted`, so the
        // provider gate alone does not catch it — it must be refused at parse.
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nprimitive = \"docker\"\nimage = \"x:1\"\ncargo_vendor = true\n",
        )
        .unwrap();

        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("cargo_vendor"), "{err}");
        // Nor the git opt-in (#1600): it widens what the host fetches.
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nprimitive = \"docker\"\nimage = \"x:1\"\ncargo_vendor_git = true\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("cargo_vendor_git"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn static_env_merges_agent_sandbox_route_varda_precedence_inputs() {
        let root = tmp("envmerge");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let mut config = base_config();
        config.routes[0].sandbox = Some("rust".to_owned());
        config.routes[0]
            .env
            .insert("FROM_ROUTE".to_owned(), "route".to_owned());
        config.routes[0]
            .env
            .insert("SHARED".to_owned(), "route".to_owned());
        config.sandboxes.insert(
            "rust".to_owned(),
            SandboxConfig {
                env: BTreeMap::from([
                    ("FROM_SANDBOX".to_owned(), "sandbox".to_owned()),
                    ("SHARED".to_owned(), "sandbox".to_owned()),
                ]),
                ..SandboxConfig::default()
            },
        );

        let r = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        assert_eq!(r.env["FROM_SANDBOX"], "sandbox");
        assert_eq!(r.env["FROM_ROUTE"], "route");
        assert_eq!(r.env["SHARED"], "route");

        // A normal .varda env key is allowed and wins over the sandbox origin.
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nenv = { FROM_VARDA = \"varda\", FROM_SANDBOX = \"varda\" }\n",
        )
        .unwrap();
        let r = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        assert_eq!(r.env["FROM_SANDBOX"], "varda");
        assert_eq!(r.env["FROM_ROUTE"], "route");
        assert_eq!(r.env["FROM_VARDA"], "varda");
        assert_eq!(r.varda_env_keys, vec!["FROM_SANDBOX", "FROM_VARDA"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn varda_env_rejects_reserved_key_and_trusted_override() {
        let root = tmp("envfloor");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let mut config = base_config();
        config.routes[0]
            .env
            .insert("TRUSTED".to_owned(), "route".to_owned());

        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nenv = { PATH = \"/tmp\" }\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("PATH"), "{err}");

        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nenv = { TRUSTED = \"override\" }\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("TRUSTED"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn floor_rejects_local_primitive() {
        let root = tmp("local");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let config = base_config();
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nprimitive = \"local\"\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("primitive"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn floor_rejects_out_of_tree_source() {
        let root = tmp("outoftree");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let config = base_config();
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nmounts = [\"/etc:/data\"]\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(
            err.to_string().contains("outside the project root"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn floor_rejects_system_target_and_egress_over_ceiling() {
        let root = tmp("systgt");
        let proj = root.join("proj");
        fs::create_dir_all(proj.join("ctx")).unwrap();
        let config = base_config();
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nmounts = [\"ctx:/etc\"]\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("system dir"), "{err}");

        // Egress ceiling clamp.
        let mut config = base_config();
        config.defaults.egress_ceiling = Some(vec!["api.ok.com".to_owned()]);
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\negress = [\"evil.example.com\"]\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("egress_ceiling"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn writable_varda_mount_allowed_when_opted_in() {
        let root = tmp("writable");
        let proj = root.join("proj");
        fs::create_dir_all(proj.join("ctx")).unwrap();
        let mut config = base_config();
        config.defaults.allow_varda_writable_mounts = true;
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nmounts = [\"ctx:/ctx:rw\"]\n",
        )
        .unwrap();
        let r = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        assert!(
            r.varda_mounts[0].ends_with(":/ctx:rw"),
            "{:?}",
            r.varda_mounts
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// M6b-wire: the LIVE run path (resolve → merge origins → build provider), not
    /// `resolve_sandbox_for` in isolation. A reference `.varda` in a project
    /// SUBFOLDER selects that central sandbox's provider at run time.
    #[test]
    fn run_path_reference_varda_selects_provider() {
        let root = tmp("runref");
        let sub = root.join("service");
        fs::create_dir_all(&sub).unwrap();
        let mut config = base_config();
        config.sandboxes.insert(
            "rust".to_owned(),
            SandboxConfig {
                image: Some("rust:latest".to_owned()),
                primitive: "docker".to_owned(),
                ..SandboxConfig::default()
            },
        );
        fs::write(sub.join(VARDA_FILE), "sandbox = \"rust\"\n").unwrap();

        let resolved = config.resolve_sandbox_for(&sub, &root, None).unwrap();
        let mounts = crate::sandbox::merge_mount_origins(
            &resolved.config.mounts,
            &resolved.route_mounts,
            &resolved.varda_mounts,
        );
        let provider = crate::sandbox::provider_from_config(
            &resolved.name,
            &resolved.config,
            mounts,
            &crate::sandbox::SandboxIdentity::default(),
        )
        .unwrap();
        assert_eq!(provider.name(), "rust");
        let _ = fs::remove_dir_all(&root);
    }

    /// M6b-wire: an inline `.varda` mount flows through the run path as a
    /// `MountOrigin::Varda` in the merged set handed to the provider (hardened,
    /// `:ro`), so it is applied rather than dropped.
    #[test]
    fn run_path_inline_varda_produces_varda_origin() {
        let root = tmp("runinline");
        let proj = root.join("proj");
        fs::create_dir_all(proj.join("ctx")).unwrap();
        let config = base_config();
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nmounts = [\"ctx:/ctx\"]\n",
        )
        .unwrap();

        let resolved = config.resolve_sandbox_for(&proj, &root, None).unwrap();
        let mounts = crate::sandbox::merge_mount_origins(
            &resolved.config.mounts,
            &resolved.route_mounts,
            &resolved.varda_mounts,
        );
        let varda: Vec<_> = mounts
            .iter()
            .filter(|(origin, _)| *origin == crate::sandbox::MountOrigin::Varda)
            .collect();
        assert_eq!(
            varda.len(),
            1,
            "expected one Varda-origin mount: {mounts:?}"
        );
        assert!(varda[0].1.ends_with(":/ctx:ro"), "{:?}", varda[0].1);
        // The provider builds from the inline config.
        let provider = crate::sandbox::provider_from_config(
            &resolved.name,
            &resolved.config,
            mounts,
            &crate::sandbox::SandboxIdentity::default(),
        )
        .unwrap();
        assert_eq!(provider.name(), "inline");
        let _ = fs::remove_dir_all(&root);
    }

    /// M6b-wire: a floor-violating inline `.varda` (primitive = "local", i.e. an
    /// escape from the box) refuses the run at resolution with a clear error,
    /// before any provider is built.
    #[test]
    fn run_path_floor_violation_refuses_before_provider() {
        let root = tmp("runfloor");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let config = base_config();
        fs::write(
            proj.join(VARDA_FILE),
            "[sandbox]\nimage = \"x:1\"\nprimitive = \"local\"\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(err.to_string().contains("primitive"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod orchestration_config_tests {
    use super::*;
    use crate::orchestration::OrchestrationPolicy;

    #[test]
    fn default_config_leaves_orchestration_locked_down() {
        // The shipped default config must not enable spawning.
        let c: Config = toml::from_str(DEFAULT_CONFIG).unwrap();
        assert!(!c.orchestration.enabled);
        assert!(c.orchestration.is_default());
    }

    #[test]
    fn orchestration_table_parses_from_toml() {
        let toml_src = r#"
[defaults]
timeout_seconds = 0
operations_dir = "ops"

[orchestration]
enabled = true
max_depth = 3
max_fanout = 5
allow_agents = ["claude"]

[[routes]]
glob = "**"
agents = ["claude"]
"#;
        let c: Config = toml::from_str(toml_src).unwrap();
        assert!(c.orchestration.enabled);
        assert_eq!(c.orchestration.max_depth, 3);
        assert_eq!(c.orchestration.max_fanout, 5);
        assert_eq!(c.orchestration.allow_agents, vec!["claude".to_owned()]);
        // deny_sandboxes still defaults to ["local"] even when only some keys are set.
        assert!(c.orchestration.deny_sandboxes.contains(&"local".to_owned()));
    }

    #[test]
    fn resolve_prefers_route_override_then_falls_back_to_defaults() {
        let strict = OrchestrationPolicy::default(); // disabled
        let permissive = OrchestrationPolicy {
            enabled: true,
            max_fanout: 9,
            ..OrchestrationPolicy::default()
        };
        let mut c: Config = toml::from_str(DEFAULT_CONFIG).unwrap();
        c.orchestration = permissive.clone();
        c.routes = vec![
            Route {
                glob: "**/locked/**".to_owned(),
                agents: vec!["claude".to_owned()],
                sandbox: None,
                mounts: vec![],
                env: BTreeMap::new(),
                orchestration: Some(strict.clone()),
                verify: Vec::new(),
                untrusted: false,
            },
            Route {
                glob: "**".to_owned(),
                agents: vec!["claude".to_owned()],
                sandbox: None,
                mounts: vec![],
                env: BTreeMap::new(),
                orchestration: None,
                verify: Vec::new(),
                untrusted: false,
            },
        ];

        // A path matching the override route gets the stricter policy.
        let locked = c.resolve_orchestration_for(Path::new("/work/locked/proj"));
        assert_eq!(locked, strict);
        // A path without an override inherits the top-level defaults.
        let other = c.resolve_orchestration_for(Path::new("/work/other/proj"));
        assert_eq!(other, permissive);
    }
}

#[cfg(test)]
mod resident_tests {
    use super::*;
    use crate::orchestration::OrchestrationPolicy;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("varda-resident-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// An isolating, net-denied sandbox — the required resident placement.
    fn isolating_sandbox() -> SandboxConfig {
        SandboxConfig {
            image: Some("dev:latest".to_owned()),
            primitive: "microsandbox".to_owned(),
            egress: vec![],
            ..SandboxConfig::default()
        }
    }

    /// A broker-enabled policy that denies `local` — the required resident policy.
    fn resident_policy() -> OrchestrationPolicy {
        OrchestrationPolicy {
            enabled: true,
            deny_sandboxes: vec!["local".to_owned()],
            ..OrchestrationPolicy::default()
        }
    }

    fn env_cred(target: &str) -> CredentialConfig {
        CredentialConfig {
            from_env: Some("HOST".to_owned()),
            env: Some(target.to_owned()),
            ..Default::default()
        }
    }

    /// An empty effective env — the default for gates that don't exercise the env
    /// scan.
    fn no_env() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    /// A single-entry effective env, for the push-via-env adversarial cases.
    fn env_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// Initialize `<workspace>/.git/config` with the given contents, returning the
    /// workspace so callers can chain it into `enforce_resident_launch`.
    fn seed_git_config(workspace: &Path, contents: &str) {
        let git_dir = workspace.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("config"), contents).unwrap();
    }

    /// Write an arbitrary file (e.g. an `[include]`d config), creating its parent
    /// directory first.
    fn write_file(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn credential_enables_push_flags_push_channels_only() {
        assert!(credential_enables_push(&env_cred("GITHUB_TOKEN")));
        assert!(credential_enables_push(&env_cred("gh_token"))); // case-insensitive
        assert!(credential_enables_push(&env_cred("SSH_AUTH_SOCK")));
        assert!(credential_enables_push(&CredentialConfig {
            from_secret: Some("k".to_owned()),
            file: Some("/home/agent/.ssh/id_ed25519".to_owned()),
            ..Default::default()
        }));
        // A plain LLM API key is NOT a push credential.
        assert!(!credential_enables_push(&env_cred("ANTHROPIC_API_KEY")));
        assert!(!credential_enables_push(&CredentialConfig {
            from_secret: Some("gcp".to_owned()),
            file: Some("/home/agent/.config/gcloud/adc.json".to_owned()),
            ..Default::default()
        }));
    }

    #[test]
    fn dedicated_workspace_rejects_home_and_ancestors() {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
        assert!(
            enforce_dedicated_workspace(&home).is_err(),
            "$HOME must be refused as a workspace"
        );
        if let Some(parent) = home.parent() {
            assert!(
                enforce_dedicated_workspace(parent).is_err(),
                "an ancestor of $HOME must be refused"
            );
        }
        assert!(
            enforce_dedicated_workspace(Path::new("relative/dir")).is_err(),
            "a relative workspace must be refused"
        );
        let dedicated = tmp("dedicated-ok");
        enforce_dedicated_workspace(&dedicated).expect("a dedicated dir must be accepted");
    }

    #[test]
    fn dedicated_workspace_rejects_dev_tree_and_control_plane_overlap() {
        // #1623: the docs/config template promise `~/dev` and the control plane
        // are refused, not only `$HOME` and its ancestors — and a workspace INSIDE
        // the control plane (e.g. the operations store) is refused too.
        let root = tmp("dedicated-dev-varda");
        let home = root.join("home");
        let varda = home.join(".varda");
        let srv = root.join("srv-varda");
        fs::create_dir_all(home.join("dev").join("repo")).unwrap();
        fs::create_dir_all(varda.join("operations")).unwrap();
        fs::create_dir_all(srv.join("operations")).unwrap();
        let planes = [srv.clone(), varda.clone()];
        let check = |ws: &Path| enforce_dedicated_workspace_with(ws, Some(&home), &planes);

        let err = check(&home.join("dev")).expect_err("~/dev must be refused");
        assert!(err.to_string().contains("dev tree"), "{err:#}");
        for refused in [
            varda.clone(),
            varda.join("operations"),
            varda.join("orchestrate").join("workspace"),
            srv.clone(),
            srv.join("operations"),
            root.clone(),
        ] {
            assert!(
                check(&refused).is_err(),
                "{} overlaps the control plane and must be refused",
                refused.display()
            );
        }
        check(&home.join("dev").join("repo")).expect("a repo under ~/dev is a dedicated dir");
        let default_ws = default_orchestrate_workspace_dir_for(&srv).unwrap();
        assert_eq!(default_ws, root.join("srv-varda-orchestrate").join("workspace"));
        check(&default_ws).expect("the default workspace sits outside the control plane");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn workspace_outside_refuses_the_record_file_and_its_ancestors() {
        let root = tmp("outside-record");
        let ops = root.join("ops");
        let record = ops.join("resident-workspaces.json");
        let protected = [ops.clone(), record.clone()];
        assert!(enforce_workspace_outside(&ops, &protected).is_err());
        assert!(enforce_workspace_outside(&root, &protected).is_err());
        assert!(enforce_workspace_outside(&ops.join("sub"), &protected).is_err());
        enforce_workspace_outside(&root.join("ws"), &protected).expect("a sibling is fine");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn default_orchestrate_workspace_passes_g1_and_the_mount_denylist() {
        // #1623 review: the documented default used to live under ~/.varda, which
        // G1 allowed but the mount denylist refused, so it could never launch.
        let ws = default_orchestrate_workspace_dir().expect("default workspace resolves");
        enforce_dedicated_workspace(&ws).expect("the default workspace passes G1");
        crate::sandbox::check_credential_denylist(&ws)
            .expect("the default workspace passes the mount denylist");
    }

    #[test]
    fn workspace_rw_mount_detection() {
        let ws = tmp("rw-detect");
        let rw = vec![format!("{}:/workspace:rw", ws.display())];
        let ro = vec![format!("{}:/workspace:ro", ws.display())];
        assert!(workspace_mounted_rw(&rw, &ws));
        assert!(!workspace_mounted_rw(&ro, &ws), "ro mount is not writable");
        assert!(!workspace_mounted_rw(&[], &ws), "no mount");
    }

    #[test]
    fn resident_allows_its_own_base_url_host_from_agent_env_only() {
        let ws = tmp("base-url");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        let mut sandbox = isolating_sandbox();
        sandbox.egress = vec!["api.anthropic.com".into(), "opencode.ai".into()];
        let agent_env = BTreeMap::from([(
            "ANTHROPIC_BASE_URL".to_owned(),
            "https://opencode.ai/inference/go/anthropic".to_owned(),
        )]);
        let run = |effective: &BTreeMap<String, String>, agent: &BTreeMap<String, String>| {
            enforce_resident_launch(
                "claude-resident",
                "orchestration",
                &sandbox,
                &mounts,
                &ws,
                &[env_cred("ANTHROPIC_AUTH_TOKEN")],
                effective,
                false,
                &resident_policy(),
                agent,
                None,
            )
        };
        run(&agent_env, &agent_env).expect("the agent's own base-URL host is an approved endpoint");
        // The same value arriving only through sandbox/route/.varda env must not count.
        let err = run(&agent_env, &no_env()).unwrap_err().to_string();
        assert!(err.contains("opencode.ai"), "{err}");
    }

    #[test]
    fn resident_base_url_host_parsing() {
        let env = |v: &str| BTreeMap::from([("ANTHROPIC_BASE_URL".to_owned(), v.to_owned())]);
        let host = |v: &str| resident_base_url_host("claude-resident", None, &env(v));
        assert_eq!(host("https://opencode.ai/inference/go/anthropic").as_deref(), Some("opencode.ai"));
        assert_eq!(host("https://Gateway.Example.com:8443").as_deref(), Some("gateway.example.com"));
        assert_eq!(host("http://opencode.ai"), None);
        assert_eq!(host("https://user:pw@opencode.ai"), None);
        assert_eq!(host("https://github.com/x"), None);
        assert_eq!(host("https://raw.githubusercontent.com"), None);
        assert_eq!(host("https://localhost"), None);
        assert_eq!(
            host(" HTTPS://Gateway.Example.com.?x ").as_deref(),
            Some("gateway.example.com")
        );
        assert_eq!(
            host("https://xn--bcher-kva.example").as_deref(),
            Some("xn--bcher-kva.example")
        );
        for invalid in [
            "https://GITHUB.COM./x",
            "https://api.github.com.:443",
            "https://raw.githubusercontent.com.",
            "https://ghcr.io.",
            "https://@gateway.example.com",
            "https://gateway.example.com:",
            "https://gateway.example.com:65536",
            "https://gateway..example.com",
            "https://gateway.example.com..",
            "https://gateway .example.com",
            "https://bücher.example",
            "https://[2001:db8::1]:443",
            "https://?x",
            // IPv4 literals are not DNS hosts (direct-IP egress, e.g. a GitHub IP).
            "https://140.82.112.3",
            "https://140.82.112.3:443/v1",
            "https://10.0.0.1.",
            "https://gateway.example.123",
            // inet_aton/WHATWG IPv4 shorthand whose LAST label is hex (or the
            // whole host is hex/octal parts) still resolves to a direct IP, so it
            // is an IP literal too — not a DNS host. `140.82.112.0x3` is GitHub.
            "https://140.82.112.0x3",
            "https://140.82.112.0x3:443/v1",
            "https://127.0.0.0x1",
            "https://0x8e.0x52.0x70.0x03",
            "https://127.1",
            "https://0x7f.1",
            "https://gateway.example.0x1",
        ] {
            assert_eq!(host(invalid), None, "{invalid}");
        }
        // Numeric labels are fine anywhere but the TLD.
        assert_eq!(host("https://1.example.com").as_deref(), Some("1.example.com"));
        // A hex-looking NON-TLD label is still a DNS name (TLD is alphabetic).
        assert_eq!(
            host("https://0xdead.example.com").as_deref(),
            Some("0xdead.example.com")
        );
        assert_eq!(resident_base_url_host("codex", None, &env("https://opencode.ai")), None);
        let openai = BTreeMap::from([("OPENAI_BASE_URL".to_owned(), "https://llm.example.org/v1".to_owned())]);
        assert_eq!(resident_base_url_host("codex", None, &openai).as_deref(), Some("llm.example.org"));
    }

    #[test]
    fn harness_parses_from_agent_config() {
        let agent: AgentConfig = toml::from_str(
            "kind = \"acp\"\ncommand = \"claude\"\nharness = \"claude\"\n",
        )
        .unwrap();
        assert_eq!(agent.harness, Some(AgentHarness::Claude));
        assert_eq!(agent.trusted_harness(), Some(AgentHarness::Claude));
        for (raw, want) in [
            ("codex", AgentHarness::Codex),
            ("opencode", AgentHarness::Opencode),
            ("pi", AgentHarness::Pi),
            ("copilot", AgentHarness::Copilot),
        ] {
            let agent: AgentConfig =
                toml::from_str(&format!("kind = \"acp\"\ncommand = \"x\"\nharness = \"{raw}\"\n"))
                    .unwrap();
            assert_eq!(agent.harness, Some(want));
            assert_eq!(want.as_str(), raw);
        }
        assert!(
            toml::from_str::<AgentConfig>("kind = \"acp\"\ncommand = \"x\"\nharness = \"gemini\"\n")
                .is_err(),
            "an unknown harness must not parse"
        );
        let unset: AgentConfig = toml::from_str("kind = \"acp\"\ncommand = \"x\"\n").unwrap();
        assert_eq!(unset.harness, None);
    }

    #[test]
    fn untrusted_agent_harness_is_ignored() {
        let mut agent: AgentConfig =
            toml::from_str("kind = \"acp\"\ncommand = \"x\"\nharness = \"claude\"\n").unwrap();
        agent.untrusted = true;
        assert_eq!(agent.trusted_harness(), None);
    }

    #[test]
    fn harness_wins_over_agent_name() {
        // Name says OpenAI, harness says Claude Code: harness decides.
        assert_eq!(
            resident_egress_allowlist_for_agent("codex-gateway", Some(AgentHarness::Claude)).unwrap(),
            CLAUDE_RESIDENT_EGRESS_ALLOWLIST
        );
        assert_eq!(
            resident_egress_allowlist_for_agent("claude-worker", Some(AgentHarness::Codex)).unwrap(),
            CODEX_RESIDENT_EGRESS_ALLOWLIST
        );
        let env = BTreeMap::from([
            ("ANTHROPIC_BASE_URL".to_owned(), "https://anthropic-gw.example.com".to_owned()),
            ("OPENAI_BASE_URL".to_owned(), "https://openai-gw.example.com".to_owned()),
        ]);
        assert_eq!(
            resident_base_url_host("codex-gateway", Some(AgentHarness::Claude), &env).as_deref(),
            Some("anthropic-gw.example.com")
        );
        assert_eq!(
            resident_base_url_host("claude-worker", Some(AgentHarness::Codex), &env).as_deref(),
            Some("openai-gw.example.com")
        );
    }

    #[test]
    fn harness_names_a_neutral_agent() {
        // `ccgo-resident` = Claude Code harness on OpenCode Go: no family in the
        // name, so only `harness` can place it.
        let env = BTreeMap::from([(
            "ANTHROPIC_BASE_URL".to_owned(),
            "https://opencode.ai/zen/go".to_owned(),
        )]);
        assert_eq!(
            resident_egress_allowlist_for_agent("ccgo-resident", Some(AgentHarness::Claude)).unwrap(),
            CLAUDE_RESIDENT_EGRESS_ALLOWLIST
        );
        assert_eq!(
            resident_base_url_host("ccgo-resident", Some(AgentHarness::Claude), &env).as_deref(),
            Some("opencode.ai")
        );
        // Without a harness the neutral name stays fail-closed, as before.
        let err = resident_egress_allowlist_for_agent("ccgo-resident", None).unwrap_err();
        assert!(err.to_string().contains("not configured"), "{err}");
        assert_eq!(resident_base_url_host("ccgo-resident", None, &env), None);
    }

    #[test]
    fn harness_name_fallback_is_unchanged() {
        for (name, want) in [
            ("claude", CLAUDE_RESIDENT_EGRESS_ALLOWLIST),
            ("claude-resident", CLAUDE_RESIDENT_EGRESS_ALLOWLIST),
            ("codex", CODEX_RESIDENT_EGRESS_ALLOWLIST),
            ("openai", CODEX_RESIDENT_EGRESS_ALLOWLIST),
            ("my-codex", CODEX_RESIDENT_EGRESS_ALLOWLIST),
        ] {
            assert_eq!(resident_egress_allowlist_for_agent(name, None).unwrap(), want, "{name}");
        }
        assert!(resident_egress_allowlist_for_agent("copilot", None).is_err());
        assert!(resident_egress_allowlist_for_agent("claude-copilot", None).is_err());
        assert!(resident_egress_allowlist_for_agent("gemini", None).is_err());
    }

    #[test]
    fn harness_without_endpoint_set_fails_closed() {
        for harness in [AgentHarness::Opencode, AgentHarness::Pi] {
            // Even a name that WOULD infer a family does not override the harness.
            let err = resident_egress_allowlist_for_agent("claude-x", Some(harness)).unwrap_err();
            assert!(err.to_string().contains("not configured"), "{err}");
            assert!(err.to_string().contains(harness.as_str()), "{err}");
        }
        let err =
            resident_egress_allowlist_for_agent("claude-x", Some(AgentHarness::Copilot)).unwrap_err();
        assert!(err.to_string().contains("Copilot"), "{err}");
        let env = BTreeMap::from([(
            "ANTHROPIC_BASE_URL".to_owned(),
            "https://opencode.ai".to_owned(),
        )]);
        assert_eq!(resident_base_url_host("claude-x", Some(AgentHarness::Pi), &env), None);
    }

    #[test]
    fn happy_path_passes_every_gate() {
        let ws = tmp("happy");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[env_cred("ANTHROPIC_API_KEY")],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .expect("a well-formed sandboxed-resident route must pass");
    }

    #[test]
    fn rejects_unsandboxed_resident() {
        let ws = tmp("local");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        // name == "local"
        let err = enforce_resident_launch(
            "claude",
            "local",
            &SandboxConfig {
                primitive: "local".to_owned(),
                ..SandboxConfig::default()
            },
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("isolating sandbox"), "{err}");
    }

    /// Run `enforce_resident_launch` for a resident whose ONLY departure from the happy
    /// path is the given agent/egress list. Returns Ok(()) / the refusal error.
    fn resident_agent_with_egress(agent: &str, tag: &str, egress: &[&str]) -> Result<()> {
        let ws = tmp(tag);
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        let mut sandbox = isolating_sandbox();
        sandbox.egress = egress.iter().map(|h| (*h).to_owned()).collect();
        enforce_resident_launch(
            agent,
            "orchestration",
            &sandbox,
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
    }

    fn resident_with_egress(tag: &str, egress: &[&str]) -> Result<()> {
        resident_agent_with_egress("claude", tag, egress)
    }

    #[test]
    fn resident_endpoint_inventory_is_agent_specific() {
        assert_eq!(
            resident_egress_allowlist_for_agent("claude", None).unwrap(),
            CLAUDE_RESIDENT_EGRESS_ALLOWLIST
        );
        assert_eq!(
            resident_egress_allowlist_for_agent("codex", None).unwrap(),
            CODEX_RESIDENT_EGRESS_ALLOWLIST
        );
        assert_eq!(
            resident_egress_allowlist_for_agent("openai", None).unwrap(),
            CODEX_RESIDENT_EGRESS_ALLOWLIST
        );
        assert!(
            resident_egress_allowlist_for_agent("copilot", None)
                .unwrap_err()
                .to_string()
                .contains("unsupported"),
            "Copilot must fail closed until exact non-push endpoints are known"
        );
    }

    #[test]
    fn allows_claude_resident_endpoint_egress() {
        resident_with_egress("claude-llm", CLAUDE_RESIDENT_EGRESS_ALLOWLIST)
            .expect("Claude egress limited to the Claude LLM allowlist must pass");
        // Matching is case-insensitive on the host.
        resident_with_egress("claude-case", &["API.Anthropic.Com"])
            .expect("host match must be case-insensitive");
    }

    #[test]
    fn allows_codex_resident_endpoint_egress() {
        resident_agent_with_egress("codex", "codex-llm", CODEX_RESIDENT_EGRESS_ALLOWLIST)
            .expect("Codex egress limited to the OpenAI allowlist must pass");
        resident_agent_with_egress("codex", "codex-one", &["api.openai.com"])
            .expect("a single Codex endpoint must pass");
    }

    #[test]
    fn rejects_cross_agent_resident_endpoint_egress() {
        let err = resident_agent_with_egress("claude", "claude-openai", &["api.openai.com"])
            .unwrap_err();
        assert!(
            err.to_string().contains("api.openai.com"),
            "Claude resident must not inherit Codex endpoints: {err}"
        );

        let err =
            resident_agent_with_egress("codex", "codex-claude", &["api.anthropic.com"])
                .unwrap_err();
        assert!(
            err.to_string().contains("api.anthropic.com"),
            "Codex resident must not inherit Claude endpoints: {err}"
        );
    }

    #[test]
    fn rejects_copilot_resident_until_exact_non_push_endpoints_are_known() {
        for egress in [&[][..], &["github.com"][..]] {
            let err = resident_agent_with_egress("copilot", "copilot", egress).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("Copilot resident sandbox egress is unsupported"), "{msg}");
            assert!(msg.contains("github.com"), "{msg}");
        }
    }

    #[test]
    fn empty_egress_still_passes() {
        // Fully offline (`--network none`) remains allowed.
        resident_with_egress("offline", &[]).expect("an empty egress (offline) must still pass");
    }

    #[test]
    fn rejects_github_egress() {
        // github.com is a push/exfil host — never an LLM endpoint.
        let err = resident_with_egress("gh", &["github.com"]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("github.com"),
            "error must name the host: {msg}"
        );
        assert!(
            msg.contains("LLM"),
            "error must state LLM-only policy: {msg}"
        );
    }

    #[test]
    fn one_bad_host_taints_the_whole_egress_list() {
        // A single non-LLM host is refused even alongside a legitimate LLM endpoint.
        let err = resident_with_egress("mixed", &["api.anthropic.com", "github.com"]).unwrap_err();
        assert!(
            err.to_string().contains("github.com"),
            "the offending host must be named: {err}"
        );
    }

    /// Docker under strict egress is now ENFORCED via the forward-proxy sidecar, so a
    /// resident whose allow-list is exactly its agent's LLM endpoint is ACCEPTED (the
    /// endpoint allowlist, no-push, and workspace gates still apply).
    #[test]
    fn accepts_docker_resident_proxy_enforced_egress() {
        let ws = tmp("docker-strict");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        for mode in [EgressMode::Strict, EgressMode::Proxy] {
            let sandbox = SandboxConfig {
                image: Some("dev:latest".to_owned()),
                primitive: "docker".to_owned(),
                egress: vec!["api.anthropic.com".to_owned()],
                egress_mode: mode,
                ..SandboxConfig::default()
            };
            enforce_resident_launch(
                "claude-resident",
                "orchestration",
                &sandbox,
                &mounts,
                &ws,
                &[],
                &no_env(),
                false,
                &resident_policy(),
                &no_env(),
                None,
            )
            .unwrap_or_else(|e| panic!("docker proxy-enforced resident ({mode:?}) must pass: {e}"));
        }
    }

    /// A docker resident whose allow-list includes a host OUTSIDE its agent's LLM
    /// endpoints is still refused even under proxy enforcement (no exfil/push).
    #[test]
    fn rejects_docker_resident_proxy_egress_to_non_llm_host() {
        let ws = tmp("docker-proxy-github");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        let sandbox = SandboxConfig {
            image: Some("dev:latest".to_owned()),
            primitive: "docker".to_owned(),
            egress: vec!["api.anthropic.com".to_owned(), "github.com".to_owned()],
            egress_mode: EgressMode::Strict,
            ..SandboxConfig::default()
        };
        let err = enforce_resident_launch(
            "claude-resident",
            "orchestration",
            &sandbox,
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("github.com"), "{err}");
    }

    #[test]
    fn rejects_dns_pin_resident_non_empty_egress() {
        let ws = tmp("resident-dns-pin");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        let sandbox = SandboxConfig {
            image: Some("dev:latest".to_owned()),
            primitive: "docker".to_owned(),
            egress: vec!["api.anthropic.com".to_owned()],
            egress_mode: EgressMode::DnsPin,
            ..SandboxConfig::default()
        };
        let err = enforce_resident_launch(
            "claude-resident",
            "orchestration",
            &sandbox,
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("dns-pin"), "{msg}");
        assert!(msg.contains("direct-IP bypass"), "{msg}");
        assert!(msg.contains("residents require enforced egress"), "{msg}");
    }

    #[test]
    fn rejects_lookalike_hosts_no_suffix_bypass() {
        // Exact match only — a suffix/subdomain of an allowlisted host is NOT admitted.
        for host in [
            "api.openai.com.evil.com",
            "notapi.anthropic.com",
            "api.anthropic.com.attacker.com",
            "evil-api.anthropic.com",
        ] {
            let err = resident_with_egress("lookalike", &[host]).unwrap_err();
            assert!(
                err.to_string().contains(host),
                "look-alike '{host}' must be refused by name: {err}"
            );
        }
    }

    #[test]
    fn rejects_forwarded_ssh_agent_and_push_cred() {
        let ws = tmp("push");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        // Forwarded SSH agent = push channel.
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            true,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("SSH agent"), "{err}");
        // A push-token credential.
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[env_cred("GITHUB_TOKEN")],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("push credential"), "{err}");
    }

    #[test]
    fn rejects_workspace_not_mounted_rw() {
        let ws = tmp("nomount");
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &[format!("{}:/workspace:ro", ws.display())],
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("read-write"), "{err}");
    }

    #[test]
    fn rejects_disabled_or_local_allowing_policy() {
        let ws = tmp("policy");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        // Broker disabled.
        let mut disabled = resident_policy();
        disabled.enabled = false;
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &disabled,
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("orchestration is disabled"),
            "{err}"
        );
        // Workers not pinned away from `local`.
        let mut allows_local = resident_policy();
        allows_local.deny_sandboxes = vec![];
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &allows_local,
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("deny the `local` sandbox"),
            "{err}"
        );
    }

    // ---- Finding 1 (BLOCKING) — push-enabling env via any `[…].env` map ----

    #[test]
    fn env_key_enables_push_classifies_channels() {
        // Direct token channels.
        assert!(env_key_enables_push("GITHUB_TOKEN"));
        assert!(env_key_enables_push("gh_token")); // case-insensitive
        assert!(env_key_enables_push("GITLAB_TOKEN"));
        // Askpass / ssh channels.
        assert!(env_key_enables_push("GIT_ASKPASS"));
        assert!(env_key_enables_push("SSH_ASKPASS"));
        assert!(env_key_enables_push("GIT_SSH_COMMAND"));
        assert!(env_key_enables_push("GIT_SSH"));
        assert!(env_key_enables_push("SSH_AUTH_SOCK"));
        // GIT_CONFIG_* credential-helper injection.
        assert!(env_key_enables_push("GIT_CONFIG_COUNT"));
        assert!(env_key_enables_push("GIT_CONFIG_KEY_0"));
        assert!(env_key_enables_push("GIT_CONFIG_VALUE_0"));
        assert!(env_key_enables_push("GIT_CONFIG_GLOBAL"));
        assert!(env_key_enables_push("GIT_CONFIG_SYSTEM"));
        assert!(env_key_enables_push("GIT_TERMINAL_PROMPT"));
        // Plain, non-push env is fine.
        assert!(!env_key_enables_push("ANTHROPIC_API_KEY"));
        assert!(!env_key_enables_push("PATH"));
        assert!(!env_key_enables_push("RUST_LOG"));
    }

    #[test]
    fn rejects_push_enabling_env_map() {
        let ws = tmp("env-push");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        // A resident whose merged env carries GITHUB_TOKEN is refused — even though
        // it arrives via a plain `[…].env` map, not a `[[credentials]]` entry.
        for pairs in [
            &[("GITHUB_TOKEN", "ghp_x")][..],
            &[("GIT_ASKPASS", "/tmp/ask.sh")][..],
            &[("GIT_CONFIG_KEY_0", "credential.helper")][..],
            &[("GIT_CONFIG_COUNT", "1")][..],
            &[("SSH_AUTH_SOCK", "/tmp/agent.sock")][..],
        ] {
            let err = enforce_resident_launch(
                "claude",
                "orchestration",
                &isolating_sandbox(),
                &mounts,
                &ws,
                &[],
                &env_map(pairs),
                false,
                &resident_policy(),
                &no_env(),
                None,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("push credential"),
                "env {pairs:?} must be refused: {err}"
            );
        }
        // A benign env map still passes.
        enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &env_map(&[("ANTHROPIC_API_KEY", "sk"), ("RUST_LOG", "info")]),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .expect("a benign env map must pass");
    }

    // ---- Finding 2 (BLOCKING) — file-target credential shapes ----

    #[test]
    fn credential_enables_push_flags_git_credential_file_shapes() {
        let file_cred = |path: &str| CredentialConfig {
            from_secret: Some("k".to_owned()),
            file: Some(path.to_owned()),
            ..Default::default()
        };
        // gh CLI token store.
        assert!(credential_enables_push(&file_cred(
            "/home/agent/.config/gh/hosts.yml"
        )));
        // git credential store files, any name/location.
        assert!(credential_enables_push(&file_cred(
            "/home/agent/.git-credentials"
        )));
        assert!(credential_enables_push(&file_cred(
            "/home/agent/.config/git/credentials"
        )));
        assert!(credential_enables_push(&file_cred(
            "/opt/creds/my-credential-store"
        )));
        // askpass / credential-helper scripts.
        assert!(credential_enables_push(&file_cred(
            "/home/agent/bin/git-askpass.sh"
        )));
        // Still NOT flagged: an LLM/cloud key file.
        assert!(!credential_enables_push(&file_cred(
            "/home/agent/.config/gcloud/adc.json"
        )));
    }

    #[test]
    fn rejects_file_target_push_credential() {
        let ws = tmp("file-push");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        let file_cred = |path: &str| CredentialConfig {
            from_secret: Some("k".to_owned()),
            file: Some(path.to_owned()),
            ..Default::default()
        };
        for path in [
            "/home/agent/.config/gh/hosts.yml",
            "/home/agent/.config/git/credentials",
        ] {
            let err = enforce_resident_launch(
                "claude",
                "orchestration",
                &isolating_sandbox(),
                &mounts,
                &ws,
                &[file_cred(path)],
                &no_env(),
                false,
                &resident_policy(),
                &no_env(),
                None,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("push credential"),
                "file {path} must be refused: {err}"
            );
        }
    }

    // ---- Finding 3 (BLOCKING) — pre-seeded workspace `.git/config` ----

    #[test]
    fn url_embeds_credential_classifies_remotes() {
        assert!(url_embeds_credential(
            "https://x-access-token:ghp_secret@github.com/foo/bar.git"
        ));
        assert!(url_embeds_credential("https://user:pass@example.com/repo"));
        assert!(url_embeds_credential("https://token@github.com/foo/bar"));
        // Clean remotes — no embedded userinfo.
        assert!(!url_embeds_credential("https://github.com/foo/bar.git"));
        assert!(!url_embeds_credential("git@github.com:foo/bar.git")); // ssh, no scheme://
        assert!(!url_embeds_credential("../relative/path"));
    }

    #[test]
    fn rejects_workspace_git_config_with_embedded_token() {
        let ws = tmp("git-token");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        seed_git_config(
            &ws,
            "[remote \"origin\"]\n\turl = https://x-access-token:ghp_secret@github.com/foo/bar.git\n",
        );
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("pre-seeded push credential"),
            "{err}"
        );
        // The secret itself is never echoed in the refusal.
        assert!(
            !err.to_string().contains("ghp_secret"),
            "must not leak token: {err}"
        );
    }

    #[test]
    fn rejects_workspace_git_config_with_credential_helper() {
        let ws = tmp("git-helper");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        seed_git_config(
            &ws,
            "[remote \"origin\"]\n\turl = https://github.com/foo/bar.git\n[credential]\n\thelper = store\n",
        );
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("pre-seeded push credential"),
            "{err}"
        );
    }

    #[test]
    fn rejects_workspace_git_config_with_include() {
        let ws = tmp("git-include");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        seed_git_config(&ws, "[include]\n\tpath = included.gitconfig\n");
        write_file(
            &ws.join(".git").join("included.gitconfig"),
            "[remote \"origin\"]\n\turl = https://x-access-token:ghp_secret@github.com/foo/bar.git\n",
        );
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("pre-seeded push credential"),
            "{err}"
        );
    }

    #[test]
    fn rejects_workspace_git_config_with_includeif() {
        // The `gitdir:` predicate is never evaluated — every includeIf is followed
        // unconditionally, so this must still be rejected even though the
        // condition plainly does not match this workspace.
        let ws = tmp("git-includeif");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        seed_git_config(
            &ws,
            "[includeIf \"gitdir:/nonexistent/path/\"]\n\tpath = included.gitconfig\n",
        );
        write_file(
            &ws.join(".git").join("included.gitconfig"),
            "[credential]\n\thelper = store\n",
        );
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("pre-seeded push credential"),
            "{err}"
        );
    }

    #[test]
    fn rejects_workspace_git_config_with_continued_and_commented_include() {
        // The `path` value is split across a backslash line-continuation, and the
        // logical line carries a trailing `;` comment — both must be handled
        // before the include is followed.
        let ws = tmp("git-continuation");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        seed_git_config(
            &ws,
            "[include]\n\tpath = include\\\nd.gitconfig ; trailing comment\n",
        );
        write_file(
            &ws.join(".git").join("included.gitconfig"),
            "[credential]\n\thelper = store\n",
        );
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("pre-seeded push credential"),
            "{err}"
        );
    }

    #[test]
    fn rejects_workspace_git_config_with_partially_quoted_include_path() {
        // Round-5 regression: `"creds".inc` mixes a quoted and an unquoted
        // segment that concatenate to `creds.inc` — the old all-or-nothing
        // "fully wrapped in quotes" check left the literal quote characters in
        // place and resolved to a nonexistent path, letting this include dodge
        // the scanner.
        let ws = tmp("git-partial-quote");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        seed_git_config(&ws, "[include]\n\tpath = \"creds\".inc\n");
        write_file(
            &ws.join(".git").join("creds.inc"),
            "[credential]\n\thelper = store\n",
        );
        let err = enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("pre-seeded push credential"),
            "{err}"
        );
    }

    #[test]
    fn unescape_git_config_value_handles_quote_and_backslash() {
        assert_eq!(unescape_git_config_value("a\\\"b"), "a\"b");
        assert_eq!(unescape_git_config_value("a\\\\b"), "a\\b");
        assert_eq!(unescape_git_config_value("a\\nb"), "a\nb");
        assert_eq!(unescape_git_config_value("a\\tb"), "a\tb");
        assert_eq!(unescape_git_config_value("a\\bb"), "a\u{8}b");
        // Unknown escape: passed through literally rather than erroring.
        assert_eq!(unescape_git_config_value("a\\zb"), "azb");
        // Trailing lone backslash: passed through literally.
        assert_eq!(unescape_git_config_value("a\\"), "a\\");
    }

    #[test]
    fn tokenize_git_config_value_handles_fully_quoted() {
        assert_eq!(tokenize_git_config_value("\"foo\""), "foo");
    }

    #[test]
    fn tokenize_git_config_value_handles_fully_unquoted() {
        assert_eq!(tokenize_git_config_value("foo/bar.inc"), "foo/bar.inc");
    }

    #[test]
    fn tokenize_git_config_value_handles_mixed_segments() {
        assert_eq!(tokenize_git_config_value("\"a\"b\"c\""), "abc");
        assert_eq!(tokenize_git_config_value("a\"b\"c"), "abc");
        assert_eq!(tokenize_git_config_value("\"creds\".inc"), "creds.inc");
    }

    #[test]
    fn tokenize_git_config_value_handles_quote_and_backslash_escapes() {
        // Same cases as `unescape_git_config_value_handles_quote_and_backslash`,
        // routed through the whole-value tokenizer.
        assert_eq!(tokenize_git_config_value("\"a\\\"b\""), "a\"b");
        assert_eq!(tokenize_git_config_value("\"a\\\\b\""), "a\\b");
        assert_eq!(tokenize_git_config_value("\"a\\nb\""), "a\nb");
    }

    #[test]
    fn join_git_config_continuations_no_continuation() {
        let logical = join_git_config_continuations("a\nb\nc\n");
        assert_eq!(
            logical,
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]
        );
    }

    #[test]
    fn join_git_config_continuations_odd_backslash_joins_next_line() {
        let logical = join_git_config_continuations("foo\\\nbar\n");
        assert_eq!(logical, vec!["foobar".to_owned()]);
    }

    #[test]
    fn join_git_config_continuations_even_backslash_does_not_join() {
        let logical = join_git_config_continuations("foo\\\\\nbar\n");
        assert_eq!(logical, vec!["foo\\\\".to_owned(), "bar".to_owned()]);
    }

    #[test]
    fn accepts_workspace_git_config_with_clean_remote() {
        let ws = tmp("git-clean");
        let mounts = vec![format!("{}:/workspace:rw", ws.display())];
        seed_git_config(
            &ws,
            "[remote \"origin\"]\n\turl = https://github.com/foo/bar.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n",
        );
        enforce_resident_launch(
            "claude",
            "orchestration",
            &isolating_sandbox(),
            &mounts,
            &ws,
            &[env_cred("ANTHROPIC_API_KEY")],
            &no_env(),
            false,
            &resident_policy(),
            &no_env(),
            None,
        )
        .expect("a workspace with a clean, credential-free remote must pass");
    }
}

#[cfg(test)]
mod bundle_include_tests {
    use super::*;

    fn minimal_config_toml() -> String {
        r#"[defaults]
timeout_seconds = 600
operations_dir = "operations"

[[routes]]
glob = "**"
agents = ["codex"]

[agents.codex]
kind = "acp"
command = "codex"
"#
        .to_owned()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "varda-bundle-{tag}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir should be created");
        dir
    }

    #[test]
    fn resolve_includes_central_wins_and_later_include_wins_among_fragments() {
        let root = temp_dir("precedence");

        fs::write(
            root.join("frag1.toml"),
            "[sandboxes.shared]\nimage = \"frag1-image\"\n\n[sandboxes.dup]\nimage = \"frag1-dup\"\n",
        )
        .expect("frag1 should be written");
        fs::write(
            root.join("frag2.toml"),
            "[sandboxes.shared]\nimage = \"frag2-image\"\n\n[sandboxes.dup]\nimage = \"frag2-dup\"\n",
        )
        .expect("frag2 should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.sandboxes.insert(
            "shared".to_owned(),
            SandboxConfig {
                image: Some("central-image".to_owned()),
                ..Default::default()
            },
        );
        config.include = vec![
            IncludeEntry::Path("frag1.toml".to_owned()),
            IncludeEntry::Path("frag2.toml".to_owned()),
        ];

        resolve_includes(&root, &mut config, VerifyMode::Strict).expect("includes should resolve");

        assert_eq!(
            config.sandboxes["shared"].image.as_deref(),
            Some("central-image"),
            "a name already defined centrally must never be overwritten by an include"
        );
        assert_eq!(
            config.sandboxes["dup"].image.as_deref(),
            Some("frag2-dup"),
            "among includes themselves, a later include must win over an earlier one"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// #741 cross-review: `resolve_includes` must run BEFORE
    /// `remove_legacy_codex_exec_args` in the `resolve_config` pipeline, so an agent
    /// merged in from an included fragment gets the same load-time normalization as
    /// a centrally-defined agent. Exercised end-to-end via `resolve_config` (rather
    /// than calling `resolve_includes` directly) because the ordering bug lives in
    /// how `resolve_config_with_mode` sequences its passes, not in `resolve_includes`
    /// itself.
    #[test]
    fn include_sourced_agent_gets_same_normalization_as_central_agent() {
        let root = temp_dir("include-normalization-order");
        let path = root.join("config.toml");

        fs::write(
            root.join("frag.toml"),
            "[agents.frag_codex]\nkind = \"acp\"\ncommand = \"codex\"\n\
             args = [\"exec\", \"--sandbox\", \"workspace-write\", \"--ask-for-approval\", \"never\", \"-\"]\n",
        )
        .expect("frag should be written");

        let content = format!("include = [\"frag.toml\"]\n{}", minimal_config_toml());
        fs::write(&path, content).expect("config should be written");

        let config = resolve_config(&path).expect("config with include should resolve");

        assert!(
            !config.agents["frag_codex"]
                .args
                .contains(&"--ask-for-approval".to_owned()),
            "an include-sourced codex agent must have legacy exec args stripped just like a \
             central agent: {:?}",
            config.agents["frag_codex"].args
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolve_includes_flags_fragment_sourced_agents_as_untrusted() {
        let root = temp_dir("agent-provenance");

        fs::write(
            root.join("frag.toml"),
            "[agents.frag_agent]\nkind = \"acp\"\ncommand = \"true\"\n",
        )
        .expect("frag should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];

        resolve_includes(&root, &mut config, VerifyMode::Strict).expect("includes should resolve");

        assert!(
            config.agents["frag_agent"].untrusted,
            "an agent merged in from an included fragment must be flagged untrusted"
        );
        assert!(
            !config.agents["codex"].untrusted,
            "a central-config agent must never be flagged untrusted by resolve_includes"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// Task #796 Gap 2: sandboxes and routes need the same fragment-provenance flag
    /// `resolve_includes_flags_fragment_sourced_agents_as_untrusted` already checks
    /// for agents, so `resolve_sandbox_for` can refuse a fnox binding in a
    /// fragment-sourced sandbox's/route's own `env` map.
    #[test]
    fn resolve_includes_flags_fragment_sourced_sandboxes_and_routes_as_untrusted() {
        let root = temp_dir("sandbox-route-provenance");

        fs::write(
            root.join("frag.toml"),
            "[sandboxes.frag_sandbox]\nimage = \"frag-image\"\n\n\
             [[routes]]\nglob = \"frag/**\"\nagents = [\"codex\"]\n",
        )
        .expect("frag should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.sandboxes.insert(
            "central_sandbox".to_owned(),
            SandboxConfig::default(),
        );
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];

        resolve_includes(&root, &mut config, VerifyMode::Strict).expect("includes should resolve");

        assert!(
            config.sandboxes["frag_sandbox"].untrusted,
            "a sandbox merged in from an included fragment must be flagged untrusted"
        );
        assert!(
            !config.sandboxes["central_sandbox"].untrusted,
            "a central-config sandbox must never be flagged untrusted by resolve_includes"
        );

        let frag_route = config
            .routes
            .iter()
            .find(|r| r.glob == "frag/**")
            .expect("fragment route must be merged in");
        assert!(
            frag_route.untrusted,
            "a route merged in from an included fragment must be flagged untrusted"
        );
        let central_route = config
            .routes
            .iter()
            .find(|r| r.glob == "**")
            .expect("central route must still be present");
        assert!(
            !central_route.untrusted,
            "a central-config route must never be flagged untrusted by resolve_includes"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// #765 follow-up (task #812): `resolve_includes` and `fragment_capability_summary`
    /// must share the exact same per-fragment processing (unknown-key rejection,
    /// mount expansion, `untrusted` flagging) rather than two hand-synced copies that
    /// could drift. This exercises the extracted [`parse_and_process_fragment`]
    /// helper directly, so a future change that reintroduces a hand-copied variant
    /// at either call site (rather than calling this helper) is not covered by this
    /// test — but a regression IN the helper itself is caught here.
    #[test]
    fn parse_and_process_fragment_expands_mounts_and_flags_untrusted() {
        let root = temp_dir("parse-and-process-fragment");

        let content = "[sandboxes.frag_sandbox]\nimage = \"frag-image\"\n\
                        mounts = [\"./data:/data:rw\"]\n\n\
                       [agents.frag_agent]\nkind = \"acp\"\ncommand = \"true\"\n\n\
                       [[routes]]\nglob = \"frag/**\"\nagents = [\"codex\"]\n";

        let fragment = parse_and_process_fragment(content, "frag.toml", &root)
            .expect("well-formed fragment should parse and process");

        let sandbox = &fragment.sandboxes["frag_sandbox"];
        assert!(
            sandbox.untrusted,
            "fragment sandbox must be flagged untrusted"
        );
        assert_eq!(
            sandbox.mounts,
            vec![root.join("./data").to_string_lossy().into_owned() + ":/data:rw"],
            "a relative mount source must expand relative to bundle_dir"
        );
        assert!(
            fragment.agents["frag_agent"].untrusted,
            "fragment agent must be flagged untrusted"
        );
        assert!(
            fragment.routes[0].untrusted,
            "fragment route must be flagged untrusted"
        );

        let unknown_key_err = parse_and_process_fragment(
            "[sandboxes.x]\nnot_a_real_field = true\n",
            "bad.toml",
            &root,
        )
        .expect_err("an unrecognized key must be rejected");
        assert!(
            unknown_key_err.to_string().contains("not_a_real_field"),
            "error must name the offending key: {unknown_key_err}"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// #1593: `harness` selects the resident endpoint family, so it is trusted
    /// central config only — an included fragment may not set it.
    #[test]
    fn parse_and_process_fragment_refuses_agent_harness() {
        let root = temp_dir("fragment-harness");
        let err = parse_and_process_fragment(
            "[agents.frag_agent]\nkind = \"acp\"\ncommand = \"true\"\nharness = \"claude\"\n",
            "frag.toml",
            &root,
        )
        .expect_err("a fragment-declared harness must be refused");
        let msg = err.to_string();
        assert!(msg.contains("harness"), "{msg}");
        assert!(msg.contains("central config"), "{msg}");
        fs::remove_dir_all(&root).ok();
    }

    /// #765 follow-up (task #812): guards against `resolve_includes`'s merge loop
    /// and `fragment_capability_summary` drifting apart. Both now call the same
    /// [`parse_and_process_fragment`] helper, so the capability surface a human
    /// reviews before approving a bundle (`fragment_capability_summary`) must equal
    /// the capability surface the SAME fragment content actually contributes once
    /// merged (`resolve_includes` + `CapabilitySummary::from_config`). Central-only
    /// entries are disjoint by name from fragment-sourced ones here, so the merged
    /// summary must equal the union of the central-only summary and the
    /// fragment-only summary; if a future edit makes the two code paths diverge
    /// (e.g. mount expansion applied on one side only), this union equality breaks.
    #[test]
    fn fragment_capability_summary_matches_resolve_includes_merge() {
        let root = temp_dir("capability-summary-parity");

        let content = "[sandboxes.frag_sandbox]\nimage = \"frag-image\"\n\
                        mounts = [\"./data:/data:rw\"]\n\n\
                       [agents.frag_agent]\nkind = \"acp\"\ncommand = \"true\"\n\n\
                       [[routes]]\nglob = \"frag/**\"\nagents = [\"codex\"]\n";
        fs::write(root.join("frag.toml"), content).expect("frag should be written");

        let central_config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        let central_summary = config_approval::CapabilitySummary::from_config(&central_config);

        let mut merged_config = central_config.clone();
        merged_config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];
        resolve_includes(&root, &mut merged_config, VerifyMode::Strict)
            .expect("includes should resolve");
        let merged_summary = config_approval::CapabilitySummary::from_config(&merged_config);

        let direct_summary = fragment_capability_summary(content, "frag.toml", &root)
            .expect("capability summary should derive from fragment content");

        assert_eq!(
            merged_summary.sandboxes,
            central_summary
                .sandboxes
                .union(&direct_summary.sandboxes)
                .cloned()
                .collect(),
            "merged sandboxes must equal central ∪ fragment-derived"
        );
        assert_eq!(
            merged_summary.agents,
            central_summary
                .agents
                .union(&direct_summary.agents)
                .cloned()
                .collect(),
            "merged agents must equal central ∪ fragment-derived"
        );
        assert_eq!(
            merged_summary.route_globs,
            central_summary
                .route_globs
                .union(&direct_summary.route_globs)
                .cloned()
                .collect(),
            "merged route globs must equal central ∪ fragment-derived"
        );
        assert_eq!(
            merged_summary.rw_mounts_outside_project,
            central_summary
                .rw_mounts_outside_project
                .union(&direct_summary.rw_mounts_outside_project)
                .cloned()
                .collect(),
            "merged rw-outside-project mounts (post-expansion) must equal central ∪ \
             fragment-derived — this is the field that would catch mount-expansion drift"
        );
        assert!(
            !direct_summary.rw_mounts_outside_project.is_empty(),
            "sanity check: the fragment's relative mount must have expanded to an \
             outside-project rw mount in the direct summary too, or this test proves nothing"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// Task #796 Gap 2 (sandbox half): a fragment-sourced sandbox's own `env` fnox
    /// binding must be refused via `resolve_sandbox_for`'s `varda_env_keys`, the
    /// same way the pre-existing repo-local `.varda`-origin binding already is
    /// (`resolve_env_secrets_refuses_untrusted_varda_binding` in `main.rs`). A
    /// central-config sandbox's own env must be unaffected.
    #[test]
    fn resolve_sandbox_for_unions_fragment_sourced_sandbox_env_into_varda_env_keys() {
        let root = temp_dir("sandbox-env-union");

        fs::write(
            root.join("frag.toml"),
            "[sandboxes.frag_sandbox]\nenv = { TOKEN = \"${fnox:aws-prod-key}\" }\n",
        )
        .expect("frag should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.sandboxes.insert(
            "central_sandbox".to_owned(),
            SandboxConfig {
                env: BTreeMap::from([("SAFE".to_owned(), "${fnox:safe-secret}".to_owned())]),
                ..Default::default()
            },
        );
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];
        resolve_includes(&root, &mut config, VerifyMode::Strict).expect("includes should resolve");

        let resolved = config
            .resolve_sandbox_for(&root, &root, Some("frag_sandbox"))
            .expect("pinned fragment sandbox should resolve");
        assert!(
            resolved.varda_env_keys.contains(&"TOKEN".to_owned()),
            "a fragment-sourced sandbox's own env key must be treated as untrusted: {:?}",
            resolved.varda_env_keys
        );
        let mut env = resolved.env.clone();
        let err = crate::resolve_env_secrets(&mut env, &resolved.varda_env_keys)
            .expect_err("fragment-sourced sandbox env fnox binding must be refused");
        let msg = err.to_string();
        assert!(msg.contains("untrusted"), "error must name the untrusted origin: {msg}");
        assert!(msg.contains("TOKEN"), "error must name the key: {msg}");

        let resolved_central = config
            .resolve_sandbox_for(&root, &root, Some("central_sandbox"))
            .expect("pinned central sandbox should resolve");
        assert!(
            !resolved_central.varda_env_keys.contains(&"SAFE".to_owned()),
            "a central-config sandbox's own env key must not be treated as untrusted"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn only_central_sandbox_can_set_secret_scope() {
        let root = temp_dir("secret-scope-origin");
        fs::write(
            root.join("frag.toml"),
            "[sandboxes.fragment.secrets_scope]\nfnox_config = '/repo/fnox.toml'\n",
        )
        .unwrap();
        let mut config: Config = toml::from_str(&format!(
            "{}\n[secrets.FEED]\nfnox = 'feed'\nhosts = ['pkg.example.com']",
            minimal_config_toml()
        ))
        .unwrap();
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];
        resolve_includes(&root, &mut config, VerifyMode::Strict).unwrap();

        let error = config
            .resolve_sandbox_for(&root, &root, Some("fragment"))
            .unwrap_err();
        assert!(error.to_string().contains("fragment-sourced sandbox"));
        assert!(error.to_string().contains("secrets_scope"));

        for source in [
            "[sandbox.secrets_scope]\nfnox_config = '/repo/fnox.toml'\n",
            "sandbox = 'fragment'\n[secrets_scope]\n",
        ] {
            fs::write(root.join(VARDA_FILE), source).unwrap();
            let error = config.resolve_sandbox_for(&root, &root, None).unwrap_err();
            assert!(error.to_string().contains(".varda"));
            assert!(error.to_string().contains("secrets_scope"));
        }

        fs::write(root.join(VARDA_FILE), "sandbox = 'fragment'\n").unwrap();
        for pin in [None, Some(("fragment", false))] {
            let error = config
                .resolve_sandbox_for_task(&root, &root, pin, None)
                .unwrap_err();
            assert!(error.to_string().contains("fragment-sourced sandbox"));
            assert!(error.to_string().contains("secrets_scope"));
        }

        config.sandboxes.get_mut("fragment").unwrap().untrusted = false;
        let resolved = config
            .resolve_sandbox_for(&root, &root, Some("fragment"))
            .unwrap();
        assert!(resolved.secrets.contains_key("FEED"));
        assert_eq!(
            resolved.config.secrets_scope.fnox_config.as_deref(),
            Some("/repo/fnox.toml")
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn repo_selected_sandbox_cannot_grant_sandbox_secrets_or_scope() {
        let root = temp_dir("repo-selected-sandbox-secrets");
        let mut config: Config = toml::from_str(&format!(
            "{}\n[secrets.FEED]\nfnox = 'feed'\nhosts = ['pkg.example.com']\n\
             [sandboxes.worker]\nprimitive = 'docker'\n\
             [sandboxes.worker.secrets.EXTRA]\nfnox = 'extra'\nhosts = ['pkg.example.com']\n\
             [sandboxes.worker.secrets_scope]\nfnox_config = '/host/worker.toml'\n",
            minimal_config_toml()
        ))
        .unwrap();
        config.routes[0].sandbox = Some("worker".into());

        let routed = config.resolve_sandbox_for(&root, &root, None).unwrap();
        assert!(routed.secrets.contains_key("EXTRA"));
        assert!(!routed.config.secrets_scope.is_empty());

        fs::write(root.join(VARDA_FILE), "sandbox = 'worker'\n").unwrap();
        let restated = config.resolve_sandbox_for(&root, &root, None).unwrap();
        assert_eq!(restated.secrets, routed.secrets);
        assert_eq!(restated.config.secrets_scope, routed.config.secrets_scope);

        fs::write(root.join(VARDA_FILE), "sandbox = 'worker'\n[secrets.EXTRA]\n").unwrap();
        let narrowed = config.resolve_sandbox_for(&root, &root, None).unwrap();
        assert_eq!(narrowed.secrets.len(), 1);
        assert_eq!(narrowed.secrets["EXTRA"], routed.secrets["EXTRA"]);

        fs::write(root.join(VARDA_FILE), "sandbox = 'worker'\n").unwrap();
        for (route_sandbox, untrusted, pin) in [
            (None, false, None),
            (Some("worker"), true, None),
            (Some("worker"), false, Some(("worker", false))),
        ] {
            config.routes[0].sandbox = route_sandbox.map(str::to_owned);
            config.routes[0].untrusted = untrusted;
            let resolved = config
                .resolve_sandbox_for_task(&root, &root, pin, None)
                .unwrap();
            assert_eq!(resolved.name, "worker");
            assert!(resolved.secrets.contains_key("FEED"));
            assert!(!resolved.secrets.contains_key("EXTRA"));
            assert!(resolved.config.secrets.is_empty());
            assert!(resolved.config.secrets_scope.is_empty());
        }

        fs::write(
            root.join(VARDA_FILE),
            "sandbox = 'worker'\n[secrets.EXTRA]\n",
        )
        .unwrap();
        for (untrusted, pin) in [(true, None), (false, Some(("worker", false)))] {
            config.routes[0].untrusted = untrusted;
            let error = config
                .resolve_sandbox_for_task(&root, &root, pin, None)
                .unwrap_err();
            assert!(error.to_string().contains("EXTRA"));
        }

        let operator = config
            .resolve_sandbox_for_task(&root, &root, Some(("worker", true)), None)
            .unwrap();
        assert!(operator.secrets.contains_key("EXTRA"));
        assert!(!operator.config.secrets_scope.is_empty());
        fs::remove_dir_all(&root).ok();
    }

    const SIDECAR_SANDBOX_TOML: &str = "[sandboxes.orch]\nprimitive = 'microsandbox'\n\
         [[sandboxes.orch.sidecars]]\nname = 'git'\n\
         command = ['gcp-broker', 'serve', '--git-only', '--repo', '{mother_project}', '--port', '{port}']\n\
         token_env = 'GCP_BROKER_BEARER_TOKEN'\nurl_path = '/mcp'\nmcp = true\n";

    #[test]
    fn sidecars_parse_and_validate() {
        let config: Config =
            toml::from_str(&format!("{}\n{SIDECAR_SANDBOX_TOML}", minimal_config_toml())).unwrap();
        let sidecar = &config.sandboxes["orch"].sidecars[0];
        assert_eq!(sidecar.env_prefix(), "GIT");
        assert!(sidecar.mcp);
        validate_sidecars("orch", &config.sandboxes["orch"]).unwrap();

        let bad = |edit: &dyn Fn(&mut SandboxConfig), needle: &str| {
            let mut sandbox = config.sandboxes["orch"].clone();
            edit(&mut sandbox);
            let error = validate_sidecars("orch", &sandbox).unwrap_err().to_string();
            assert!(error.contains(needle), "{error}");
        };
        bad(&|s| s.sidecars[0].name = "Git!".into(), "[a-z_][a-z0-9_-]*");
        // A leading digit or `-` would produce an invalid shell identifier in
        // the guest env file (`export 1GIT_URL=…`); refuse at load.
        bad(&|s| s.sidecars[0].name = "1git".into(), "[a-z_][a-z0-9_-]*");
        bad(&|s| s.sidecars[0].name = "-git".into(), "[a-z_][a-z0-9_-]*");
        bad(&|s| s.sidecars.push(s.sidecars[0].clone()), "twice");
        bad(&|s| s.sidecars[0].command.clear(), "empty `command`");
        bad(&|s| s.sidecars[0].token_env = "A B".into(), "token_env");
        bad(&|s| s.sidecars[0].url_path = "mcp".into(), "url_path");
        bad(&|s| s.sidecars[0].ready_timeout_secs = Some(0), "ready_timeout_secs");
        bad(&|s| s.primitive = "docker".into(), "primitive 'docker'");
        bad(&|s| s.untrusted = true, "central-config only");
        // Unknown keys inside a sidecar are refused, not ignored.
        assert!(
            toml::from_str::<Config>(&format!(
                "{}\n{SIDECAR_SANDBOX_TOML}token = 'x'\n",
                minimal_config_toml()
            ))
            .is_err()
        );
    }

    #[test]
    fn fragment_sandbox_cannot_declare_sidecars() {
        let root = temp_dir("sidecar-fragment");
        fs::write(root.join("frag.toml"), SIDECAR_SANDBOX_TOML).unwrap();
        let mut config: Config = toml::from_str(&minimal_config_toml()).unwrap();
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];
        resolve_includes(&root, &mut config, VerifyMode::Strict).unwrap();
        let error = validate_config_secrets(&mut config).unwrap_err().to_string();
        assert!(error.contains("central-config only"), "{error}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn untrusted_selection_drops_sidecars_and_inline_varda_is_refused() {
        let root = temp_dir("sidecar-selection");
        let mut config: Config =
            toml::from_str(&format!("{}\n{SIDECAR_SANDBOX_TOML}", minimal_config_toml())).unwrap();

        // Operator pin and the central route keep them.
        let operator = config
            .resolve_sandbox_for_task(&root, &root, Some(("orch", true)), None)
            .unwrap();
        assert_eq!(operator.config.sidecars.len(), 1);
        config.routes[0].sandbox = Some("orch".into());
        let routed = config.resolve_sandbox_for(&root, &root, None).unwrap();
        assert_eq!(routed.config.sidecars.len(), 1);
        // A `.varda` restating the route's own sandbox keeps them too.
        fs::write(root.join(VARDA_FILE), "sandbox = 'orch'\n").unwrap();
        let restated = config.resolve_sandbox_for(&root, &root, None).unwrap();
        assert_eq!(restated.config.sidecars.len(), 1);

        // A repo pin, a `.varda` picking another sandbox, a fragment route: none.
        for (route_sandbox, untrusted, pin) in [
            (None, false, None),
            (Some("orch"), true, None),
            (Some("orch"), false, Some(("orch", false))),
        ] {
            config.routes[0].sandbox = route_sandbox.map(str::to_owned);
            config.routes[0].untrusted = untrusted;
            let resolved = config
                .resolve_sandbox_for_task(&root, &root, pin, None)
                .unwrap();
            assert_eq!(resolved.name, "orch");
            assert!(resolved.config.sidecars.is_empty());
        }

        fs::write(
            root.join(VARDA_FILE),
            "[sandbox]\nprimitive = 'microsandbox'\n[[sandbox.sidecars]]\nname = 'x'\n\
             command = ['nc', '-l', '{port}']\ntoken_env = 'T'\n",
        )
        .unwrap();
        let error = config
            .resolve_sandbox_for(&root, &root, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("declares sidecars"), "{error}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn repo_narrows_after_the_agent_catalog_is_merged() {
        let root = temp_dir("agent-secret-narrowing");
        let mut config: Config = toml::from_str(&format!(
            "{}\n[agents.codex.secrets.FEED]\ncommand = 'mint'\n             hosts = ['pkg.example.com', 'other.example.com']\n             [agents.codex.secrets.HIDDEN]\nfnox = 'other'\nhosts = ['other.example.com']",
            minimal_config_toml()
        )).unwrap();
        fs::write(
            root.join(VARDA_FILE),
            "[sandbox]\n\n[secrets.FEED]\nhosts = ['pkg.example.com']\n",
        )
        .unwrap();
        let agent = &config.agents["codex"];
        let resolved = config
            .resolve_sandbox_for_agent(&root, &root, None, Some(agent))
            .unwrap();
        assert_eq!(resolved.secrets.len(), 1);
        assert_eq!(resolved.secrets["FEED"].hosts, ["pkg.example.com"]);
        assert_eq!(resolved.secrets["FEED"].command.as_deref(), Some("mint"));

        config.agents.get_mut("codex").unwrap().untrusted = true;
        let error = config
            .resolve_sandbox_for_agent(&root, &root, None, Some(&config.agents["codex"]))
            .unwrap_err();
        assert!(error.to_string().contains("fragment-sourced agent"));
        fs::remove_dir_all(&root).ok();
    }

    /// Task #796 Gap 2 (route half): a fragment-sourced route's own `env` fnox
    /// binding must be refused via `resolve_sandbox_for`'s `varda_env_keys`.
    #[test]
    fn resolve_sandbox_for_unions_fragment_sourced_route_env_into_varda_env_keys() {
        let root = temp_dir("route-env-union");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).expect("proj dir should be created");

        fs::write(
            root.join("frag.toml"),
            "[[routes]]\nglob = \"**\"\nagents = [\"codex\"]\n\
             env = { TOKEN = \"${fnox:aws-prod-key}\" }\n",
        )
        .expect("frag should be written");

        // No central routes: the fragment route is the sole match, so it is
        // guaranteed to be the one `resolve_sandbox_for` consults.
        let mut config: Config = toml::from_str(
            "[defaults]\ntimeout_seconds = 600\noperations_dir = \"operations\"\n\n\
             [agents.codex]\nkind = \"acp\"\ncommand = \"codex\"\n",
        )
        .expect("base config should parse");
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];
        resolve_includes(&root, &mut config, VerifyMode::Strict).expect("includes should resolve");

        let resolved = config
            .resolve_sandbox_for(&proj, &root, None)
            .expect("sandbox should resolve via the fragment route");
        assert!(
            resolved.varda_env_keys.contains(&"TOKEN".to_owned()),
            "a fragment-sourced route's own env key must be treated as untrusted: {:?}",
            resolved.varda_env_keys
        );
        let mut env = resolved.env.clone();
        let err = crate::resolve_env_secrets(&mut env, &resolved.varda_env_keys)
            .expect_err("fragment-sourced route env fnox binding must be refused");
        let msg = err.to_string();
        assert!(msg.contains("untrusted"), "error must name the untrusted origin: {msg}");
        assert!(msg.contains("TOKEN"), "error must name the key: {msg}");

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn project_placeholder_mount_passes_through_include_expansion_untouched() {
        let root = temp_dir("project-placeholder");

        fs::write(
            root.join("frag.toml"),
            "[sandboxes.from_frag]\nmounts = [\"{project}/vendor:/vendor:ro\"]\n",
        )
        .expect("frag should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];

        resolve_includes(&root, &mut config, VerifyMode::Strict).expect("includes should resolve");

        assert_eq!(
            config.sandboxes["from_frag"].mounts,
            vec!["{project}/vendor:/vendor:ro".to_owned()],
            "a {{project}} placeholder must stay literal, not be resolved against the bundle dir"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn central_sandboxes_and_routes_are_never_touched_when_there_are_no_includes() {
        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.sandboxes.insert(
            "central".to_owned(),
            SandboxConfig {
                mounts: vec!["./relative-central:/x:ro".to_owned()],
                ..Default::default()
            },
        );
        config.routes[0].mounts = vec!["./relative-route:/y:ro".to_owned()];

        let root = temp_dir("no-includes");
        resolve_includes(&root, &mut config, VerifyMode::Strict).expect("includes should resolve");

        assert_eq!(
            config.sandboxes["central"].mounts,
            vec!["./relative-central:/x:ro".to_owned()],
            "central sandbox mounts must never be expanded by resolve_includes"
        );
        assert_eq!(
            config.routes[0].mounts,
            vec!["./relative-route:/y:ro".to_owned()],
            "central route mounts must never be expanded by resolve_includes"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn include_read_error_references_as_written_path_not_resolved_value() {
        let root = temp_dir("error-leak");
        // SAFETY: test-only env var, unique name, no concurrent access to it.
        unsafe {
            std::env::set_var("VARDA_TEST_BUNDLE_SECRET_DIR", "super-secret-directory-name");
        }

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Path(
            "${env:VARDA_TEST_BUNDLE_SECRET_DIR}/missing-fragment.toml".to_owned(),
        )];

        let err = resolve_includes(&root, &mut config, VerifyMode::Strict)
            .expect_err("a nonexistent include file must fail to resolve");
        let message = format!("{err:#}");

        unsafe {
            std::env::remove_var("VARDA_TEST_BUNDLE_SECRET_DIR");
        }

        assert!(
            message.contains("${env:VARDA_TEST_BUNDLE_SECRET_DIR}/missing-fragment.toml"),
            "error must reference the include path as written: {message}"
        );
        assert!(
            !message.contains("super-secret-directory-name"),
            "error must never embed the resolved/expanded path value: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn pinned_include_with_matching_sha256_loads_normally() {
        let root = temp_dir("pin-match");
        let frag = "[sandboxes.pinned]\nimage = \"pinned-image\"\n";
        fs::write(root.join("frag.toml"), frag).expect("frag should be written");
        let pin = sha256_hex(frag.as_bytes());

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Detailed {
            path: "frag.toml".to_owned(),
            sha256: Some(pin),
        }];

        let warnings = resolve_includes(&root, &mut config, VerifyMode::Strict)
            .expect("a pin matching the fragment's bytes must load normally");
        assert!(
            warnings.is_empty(),
            "a matching pin must not produce any unverified warning"
        );
        assert_eq!(
            config.sandboxes["pinned"].image.as_deref(),
            Some("pinned-image")
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn pinned_include_with_mismatched_sha256_refuses_in_strict_mode() {
        let root = temp_dir("pin-mismatch-strict");
        let frag = "[sandboxes.pinned]\nimage = \"pinned-image\"\n";
        fs::write(root.join("frag.toml"), frag).expect("frag should be written");
        let stale_pin = sha256_hex(b"this is not the fragment's content");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Detailed {
            path: "frag.toml".to_owned(),
            sha256: Some(stale_pin.clone()),
        }];

        let err = resolve_includes(&root, &mut config, VerifyMode::Strict)
            .expect_err("a sha256 mismatch must refuse the load in strict mode");
        let message = format!("{err:#}");

        assert!(
            message.contains("REFUSED"),
            "the error must be unambiguous that config was REFUSED, not merely unreadable: {message}"
        );
        assert!(
            message.contains("frag.toml"),
            "error must name the file: {message}"
        );
        assert!(
            message.contains(&stale_pin),
            "error must include the expected digest: {message}"
        );
        assert!(
            message.contains(&sha256_hex(frag.as_bytes())),
            "error must include the actual digest: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn pinned_include_with_mismatched_sha256_warns_and_continues_in_diagnostic_mode() {
        let root = temp_dir("pin-mismatch-diagnostic");
        let frag = "[sandboxes.pinned]\nimage = \"pinned-image\"\n";
        fs::write(root.join("frag.toml"), frag).expect("frag should be written");
        let stale_pin = sha256_hex(b"this is not the fragment's content");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Detailed {
            path: "frag.toml".to_owned(),
            sha256: Some(stale_pin),
        }];

        let warnings = resolve_includes(&root, &mut config, VerifyMode::DiagnosticDegraded)
            .expect("a diagnostic-mode mismatch must not refuse the load");
        assert_eq!(
            warnings.len(),
            1,
            "the mismatch must be reported back to the caller as a warning"
        );
        assert!(warnings[0].contains("frag.toml"));
        assert_eq!(
            config.sandboxes["pinned"].image.as_deref(),
            Some("pinned-image"),
            "diagnostic mode must still merge the unverified fragment content"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn unpinned_include_is_unaffected_by_verify_mode() {
        let root = temp_dir("pin-absent");
        let frag = "[sandboxes.unpinned]\nimage = \"unpinned-image\"\n";
        fs::write(root.join("frag.toml"), frag).expect("frag should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];

        let warnings = resolve_includes(&root, &mut config, VerifyMode::Strict)
            .expect("an unpinned include must load exactly as before");
        assert!(warnings.is_empty());
        assert_eq!(
            config.sandboxes["unpinned"].image.as_deref(),
            Some("unpinned-image")
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn malformed_sha256_pin_is_rejected_at_central_config_parse_time() {
        for bad_pin in [
            "too-short",
            &"a".repeat(63),
            &"A".repeat(64), // uppercase
            &"g".repeat(64), // non-hex
        ] {
            let mut config: Config =
                toml::from_str(&minimal_config_toml()).expect("base config should parse");
            config.include = vec![IncludeEntry::Detailed {
                path: "frag.toml".to_owned(),
                sha256: Some(bad_pin.to_owned()),
            }];

            let err = validate_include_pin_formats(&config)
                .expect_err(&format!("'{bad_pin}' must be rejected as a malformed pin"));
            let message = format!("{err:#}");
            assert!(
                message.contains("malformed"),
                "error must clearly say the pin is malformed: {message}"
            );
        }
    }

    #[test]
    fn valid_sha256_pin_format_is_accepted_at_parse_time() {
        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Detailed {
            path: "frag.toml".to_owned(),
            sha256: Some("a".repeat(64)),
        }];

        validate_include_pin_formats(&config).expect("64 lowercase hex characters must be valid");
    }

    #[test]
    fn tilde_expands_in_a_non_leading_mount_segment() {
        let home = std::env::var("HOME").expect("HOME must be set for this test to run");

        let expanded = expand_relocatable_mount("data:~/target:ro", None)
            .expect("mount with '~' in the target segment should expand");

        assert_eq!(
            expanded,
            format!("data:{home}/target:ro"),
            "'~' must expand wherever it leads a segment, not only in the source segment"
        );
    }

    #[test]
    fn colon_in_resolved_env_value_errors_without_leaking_the_value() {
        // SAFETY: test-only env var, unique name, no concurrent access to it.
        unsafe {
            std::env::set_var("VARDA_TEST_MOUNT_COLON_VALUE", "abc:def-super-secret");
        }

        let result =
            expand_relocatable_mount("${env:VARDA_TEST_MOUNT_COLON_VALUE}:/target:ro", None);

        unsafe {
            std::env::remove_var("VARDA_TEST_MOUNT_COLON_VALUE");
        }

        let err = result.expect_err("a resolved value containing ':' must be rejected");
        let message = format!("{err:#}");

        assert!(
            message.contains("VARDA_TEST_MOUNT_COLON_VALUE"),
            "error must name the offending env var: {message}"
        );
        assert!(
            !message.contains("abc:def-super-secret"),
            "error must never embed the resolved value itself: {message}"
        );
    }

    #[test]
    fn requires_commands_naming_missing_command_fails_load_with_its_name() {
        let root = temp_dir("requires-commands-missing");
        let path = root.join("config.toml");
        let content = format!(
            "requires_commands = [\"definitely-not-a-real-command-xyz123\"]\n{}",
            minimal_config_toml()
        );
        fs::write(&path, content).expect("config should be written");

        let err = resolve_config(&path).expect_err("missing required command must fail load");
        let message = format!("{err:#}");

        assert!(
            message.contains("definitely-not-a-real-command-xyz123"),
            "error must name the missing command: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn requires_secrets_naming_unresolvable_secret_fails_load_with_its_name() {
        let root = temp_dir("requires-secrets-missing");
        let path = root.join("config.toml");
        let content = format!(
            "requires_secrets = [\"definitely-not-a-real-secret-xyz123\"]\n{}",
            minimal_config_toml()
        );
        fs::write(&path, content).expect("config should be written");

        let err = resolve_config(&path).expect_err("unresolvable required secret must fail load");
        let message = format!("{err:#}");

        assert!(
            message.contains("definitely-not-a-real-secret-xyz123"),
            "error must name the missing secret: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn requires_commands_and_requires_secrets_both_missing_report_one_error_with_both_names() {
        let root = temp_dir("requires-both-missing");
        let path = root.join("config.toml");
        let content = format!(
            "requires_commands = [\"definitely-not-a-real-command-abc123\"]\nrequires_secrets = [\"definitely-not-a-real-secret-abc123\"]\n{}",
            minimal_config_toml()
        );
        fs::write(&path, content).expect("config should be written");

        let err = resolve_config(&path).expect_err("both missing requirements must fail load");
        let message = format!("{err:#}");

        assert!(
            message.contains("definitely-not-a-real-command-abc123"),
            "single error must contain the missing command name: {message}"
        );
        assert!(
            message.contains("definitely-not-a-real-secret-abc123"),
            "single error must contain the missing secret name: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fnox_output_is_resolved_treats_blank_output_as_unresolved() {
        assert!(!fnox_output_is_resolved("\n"));
        assert!(!fnox_output_is_resolved(""));
        assert!(fnox_output_is_resolved("secret-value\n"));
    }

    /// #754: `command_on_path`/`secret_is_resolvable` must not repeat their
    /// underlying check (a `$PATH` stat, or worse, an `fnox get` shell-out that
    /// can be a Vault network round trip) for a name already resolved once in
    /// this process. Tested against the shared `MemoCache` primitive directly —
    /// not by injecting a fake command onto the real process `$PATH` (that would
    /// mutate global state shared with every other concurrently-running test in
    /// this binary, which is exactly the kind of soundness/flakiness hazard
    /// `std::env::set_var` being `unsafe` exists to flag) and not by shelling
    /// out to real `fnox`. Since both `command_on_path` and `secret_is_resolvable`
    /// are thin wrappers around `MemoCache::get_or_compute`, proving the
    /// primitive's contract proves both call sites.
    #[test]
    fn memo_cache_computes_a_key_at_most_once_across_repeated_calls() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = MemoCache::new();
        let calls = AtomicUsize::new(0);
        let compute = || {
            calls.fetch_add(1, Ordering::SeqCst);
            true
        };

        assert!(cache.get_or_compute("secret-a", compute));
        assert!(cache.get_or_compute("secret-a", compute));
        assert!(cache.get_or_compute("secret-a", compute));

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "compute must run exactly once for a repeated key"
        );
    }

    #[test]
    fn memo_cache_computes_distinct_keys_independently() {
        let cache = MemoCache::new();
        assert!(cache.get_or_compute("present", || true));
        assert!(!cache.get_or_compute("absent", || false));
        // Re-check both: each key keeps its OWN cached result, not the other's.
        assert!(cache.get_or_compute("present", || panic!("must be cached")));
        assert!(!cache.get_or_compute("absent", || panic!("must be cached")));
    }

    #[test]
    fn memo_cache_computes_a_contended_key_exactly_once_under_real_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        const THREAD_COUNT: usize = 16;
        let cache = Arc::new(MemoCache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        // A `Barrier` makes the race deterministic rather than probabilistic:
        // every thread calls `get_or_compute` at (as close to) the same instant,
        // instead of relying on scheduler timing to make contention "likely".
        let start = Arc::new(Barrier::new(THREAD_COUNT));
        let threads: Vec<_> = (0..THREAD_COUNT)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let calls = Arc::clone(&calls);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    cache.get_or_compute("contended-key", || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        // Widen the race window: without per-key serialization,
                        // this makes it far more likely two threads would both
                        // observe a cache miss and both run `compute`.
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        true
                    })
                })
            })
            .collect();
        for handle in threads {
            assert!(handle.join().expect("worker thread must not panic"));
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "16 concurrent callers for the SAME key must trigger exactly one compute — \
             a plain check-then-insert HashMap<String, bool> would let multiple threads \
             race past the check before any insert lands, and (for secret_is_resolvable) \
             each of those would be a redundant `fnox` shell-out / Vault round trip"
        );
    }

    #[test]
    fn included_fragment_requires_commands_are_unioned_and_validated_on_load() {
        let root = temp_dir("requires-from-fragment");
        fs::write(
            root.join("frag.toml"),
            "requires_commands = [\"definitely-not-a-real-command-from-fragment\"]\n",
        )
        .expect("frag should be written");

        let path = root.join("config.toml");
        let content = format!(
            "include = [\"frag.toml\"]\n{}",
            minimal_config_toml()
        );
        fs::write(&path, content).expect("config should be written");

        let err =
            resolve_config(&path).expect_err("a fragment's unresolved requirement must fail load");
        let message = format!("{err:#}");

        assert!(
            message.contains("definitely-not-a-real-command-from-fragment"),
            "error must name the command required by the included fragment: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// #910: `tmpfs` must survive an INCLUDED fragment. Fragments reject unknown
    /// `[sandboxes.*]` keys against `SANDBOX_CONFIG_FIELDS`, so a field added to
    /// the struct but not to that list loads fine centrally and then fails only
    /// in the one place the resident is actually configured from.
    #[test]
    fn a_fragment_may_declare_sandbox_tmpfs() {
        let root = temp_dir("fragment-tmpfs");
        fs::write(
            root.join("frag.toml"),
            "[sandboxes.orchestrate]\nprimitive = \"microsandbox\"\nimage = \"varda-agents:latest\"\ntmpfs = [\"/tmp:4G\"]\n",
        )
        .expect("fragment should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Path("frag.toml".to_owned())];
        resolve_includes(&root, &mut config, VerifyMode::Strict)
            .expect("a fragment declaring `tmpfs` must load");

        assert_eq!(
            config
                .sandboxes
                .get("orchestrate")
                .expect("fragment sandbox should be merged in")
                .tmpfs,
            vec!["/tmp:4G".to_owned()]
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn nested_include_in_a_fragment_fails_with_fragment_path_and_clear_message() {
        let root = temp_dir("nested-include");
        fs::write(
            root.join("inner.toml"),
            "[sandboxes.inner]\nimage = \"inner-image\"\n",
        )
        .expect("inner fragment should be written");
        fs::write(
            root.join("outer.toml"),
            "include = [\"inner.toml\"]\n[sandboxes.outer]\nimage = \"outer-image\"\n",
        )
        .expect("outer fragment should be written");

        let mut config: Config =
            toml::from_str(&minimal_config_toml()).expect("base config should parse");
        config.include = vec![IncludeEntry::Path("outer.toml".to_owned())];

        let err = resolve_includes(&root, &mut config, VerifyMode::Strict)
            .expect_err("a fragment declaring its own `include` must be rejected");
        let message = format!("{err:#}");

        assert!(
            message.contains("outer.toml"),
            "error must name the fragment that declared the nested include: {message}"
        );
        assert!(
            message.to_lowercase().contains("nested include"),
            "error must clearly state nested includes are unsupported: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fragment_with_unrecognized_top_level_key_fails_to_load() {
        let root = temp_dir("unknown-top-level");
        fs::write(
            root.join("frag.toml"),
            "totally_unknown_field = true\n[sandboxes.frag]\nimage = \"frag-image\"\n",
        )
        .expect("frag should be written");

        let path = root.join("config.toml");
        fs::write(
            &path,
            format!("include = [\"frag.toml\"]\n{}", minimal_config_toml()),
        )
        .expect("config should be written");

        let err = resolve_config(&path).expect_err("unrecognized top-level fragment key must fail");
        let message = format!("{err:#}");

        assert!(
            message.contains("totally_unknown_field"),
            "error must name the unrecognized key: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fragment_with_unrecognized_key_inside_sandbox_table_fails_to_load() {
        let root = temp_dir("unknown-sandbox-key");
        fs::write(
            root.join("frag.toml"),
            "[sandboxes.mydev]\nimage = \"frag-image\"\ntotally_unknown_sandbox_key = 1\n",
        )
        .expect("frag should be written");

        let path = root.join("config.toml");
        fs::write(
            &path,
            format!("include = [\"frag.toml\"]\n{}", minimal_config_toml()),
        )
        .expect("config should be written");

        let err = resolve_config(&path)
            .expect_err("unrecognized key inside a fragment's [sandboxes.X] must fail");
        let message = format!("{err:#}");

        assert!(
            message.contains("sandboxes.mydev"),
            "error must name the table the unrecognized key was found in: {message}"
        );
        assert!(
            message.contains("totally_unknown_sandbox_key"),
            "error must name the unrecognized key: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fragment_with_unrecognized_key_inside_agent_credentials_fails_to_load() {
        let root = temp_dir("unknown-credential-key");
        fs::write(
            root.join("frag.toml"),
            "[agents.frag_agent]\nkind = \"acp\"\ncommand = \"codex\"\n\n[[agents.frag_agent.credentials]]\nfrom_env = \"MY_TOKEN\"\nenv = \"TOKEN\"\ntotally_unknown_credential_key = 1\n",
        )
        .expect("frag should be written");

        let path = root.join("config.toml");
        fs::write(
            &path,
            format!("include = [\"frag.toml\"]\n{}", minimal_config_toml()),
        )
        .expect("config should be written");

        let err = resolve_config(&path)
            .expect_err("unrecognized key inside a fragment credential entry must fail");
        let message = format!("{err:#}");

        assert!(
            message.contains("totally_unknown_credential_key"),
            "error must name the unrecognized key: {message}"
        );
        assert!(
            message.contains("agents.frag_agent.credentials"),
            "error must name the credentials entry it was found in: {message}"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fragment_using_only_recognized_and_absent_optional_keys_loads_successfully() {
        let root = temp_dir("recognized-only");
        fs::write(
            root.join("frag.toml"),
            r#"[sandboxes.frag]
image = "frag-image"

[agents.frag_agent]
kind = "acp"
command = "codex"

[[agents.frag_agent.credentials]]
from_env = "MY_TOKEN"
env = "TOKEN"

[[routes]]
glob = "frag/**"
agents = ["frag_agent"]
"#,
        )
        .expect("frag should be written");

        let path = root.join("config.toml");
        fs::write(
            &path,
            format!("include = [\"frag.toml\"]\n{}", minimal_config_toml()),
        )
        .expect("config should be written");

        let config = resolve_config(&path)
            .expect("a fragment using only recognized keys must load successfully");

        assert!(config.sandboxes.contains_key("frag"));
        assert!(config.agents.contains_key("frag_agent"));

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn central_config_with_stray_unknown_key_still_loads_unaffected() {
        let root = temp_dir("central-stray-key");
        let path = root.join("config.toml");
        let content = format!(
            "{}\n[sandboxes.central]\nimage = \"central-image\"\ntotally_unknown_central_key = 1\n",
            minimal_config_toml()
        );
        fs::write(&path, content).expect("config should be written");

        let config = load_config(&path).expect(
            "a stray unknown key in the CENTRAL config must be tolerated exactly as before this change",
        );

        assert_eq!(
            config.sandboxes["central"].image.as_deref(),
            Some("central-image")
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn tier1_load_config_skips_requirement_validation_that_tier2_resolve_config_enforces() {
        let root = temp_dir("tier1-skips-requirements");
        let path = root.join("config.toml");
        let content = format!(
            "requires_commands = [\"definitely-not-a-real-command-tier1\"]\n{}",
            minimal_config_toml()
        );
        fs::write(&path, content).expect("config should be written");

        load_config(&path).expect("Tier 1 load_config must not run validate_requirements at all");
        let err = resolve_config(&path)
            .expect_err("Tier 2 resolve_config must still enforce requires_commands");
        assert!(
            format!("{err:#}").contains("definitely-not-a-real-command-tier1"),
            "resolve_config error must name the missing command"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn bundle_sourced_route_is_visible_via_resolve_config_but_not_via_load_config() {
        let root = temp_dir("tier-route-visibility");
        fs::write(
            root.join("frag.toml"),
            "[[routes]]\nglob = \"bundle/**\"\nagents = [\"codex\"]\n",
        )
        .expect("frag should be written");

        let path = root.join("config.toml");
        fs::write(
            &path,
            format!("include = [\"frag.toml\"]\n{}", minimal_config_toml()),
        )
        .expect("config should be written");

        let tier1 =
            load_config(&path).expect("Tier 1 load_config should still parse the central file");
        assert!(
            !tier1.routes.iter().any(|route| route.glob == "bundle/**"),
            "Tier 1 load_config must not merge include-sourced routes"
        );

        let tier2 = resolve_config(&path).expect("Tier 2 resolve_config should resolve includes");
        assert!(
            tier2.routes.iter().any(|route| route.glob == "bundle/**"),
            "Tier 2 resolve_config must merge include-sourced routes"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn tier1_load_config_ignores_a_pinned_include_pointing_at_a_nonexistent_file() {
        let root = temp_dir("tier1-pin-nonexistent");
        let path = root.join("config.toml");
        fs::write(
            &path,
            format!(
                "include = [{{ path = \"does-not-exist.toml\", sha256 = \"{}\" }}]\n{}",
                "a".repeat(64),
                minimal_config_toml()
            ),
        )
        .expect("config should be written");

        load_config(&path).expect(
            "Tier 1 load_config must not read fragment files at all, even a pinned one \
             pointing at a nonexistent file",
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolve_config_refuses_but_resolve_config_for_diagnostics_warns_on_a_flipped_byte() {
        let root = temp_dir("tier2-strict-vs-diagnostic");
        let frag_path = root.join("frag.toml");
        let original_frag = "[[routes]]\nglob = \"bundle/**\"\nagents = [\"codex\"]\n";
        fs::write(&frag_path, original_frag).expect("frag should be written");
        let pin = sha256_hex(original_frag.as_bytes());

        let path = root.join("config.toml");
        fs::write(
            &path,
            format!(
                "include = [{{ path = \"frag.toml\", sha256 = \"{pin}\" }}]\n{}",
                minimal_config_toml()
            ),
        )
        .expect("config should be written");

        // Flip a byte in the fragment so it no longer matches its pin.
        fs::write(
            &frag_path,
            "[[routes]]\nglob = \"bundlz/**\"\nagents = [\"codex\"]\n",
        )
        .expect("frag should be rewritable");

        let err = resolve_config(&path).expect_err(
            "a launch/dispatch call site (resolve_config) must refuse a flipped-byte fragment",
        );
        let message = format!("{err:#}");
        assert!(message.contains("REFUSED"));
        assert!(message.contains("frag.toml"));
        assert!(message.contains(&pin));

        let (diagnostic_config, warnings) = resolve_config_for_diagnostics(&path).expect(
            "a read-only diagnostic call site must keep working on a flipped-byte fragment",
        );
        assert_eq!(
            warnings.len(),
            1,
            "the diagnostic caller must be told which include is unverified"
        );
        assert!(warnings[0].contains("frag.toml"));
        assert!(
            diagnostic_config
                .routes
                .iter()
                .any(|route| route.glob == "bundlz/**"),
            "diagnostic mode must still report the TRUE (unverified) route content"
        );

        fs::remove_dir_all(&root).ok();
    }

    struct EnvGuard {
        key: &'static str,
        old: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let old = std::env::var(key).ok();
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key, old }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.old {
                    Some(value) => std::env::set_var(self.key, value),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    /// Build an isolated [`config_approval::ApprovalStore`] rooted under `root`,
    /// injected directly into [`resolve_pin_mismatch_with`] instead of via the
    /// process-wide `VARDA_HOME` env var. `cargo test` runs tests concurrently
    /// within one process by default, and `VARDA_HOME` is read by
    /// `ApprovalStore::open()`; two tests mutating it at once could each
    /// redirect the OTHER's `ApprovalStore` operations to the wrong temp dir.
    /// Building the store directly via `open_at` sidesteps the shared env var
    /// entirely, so these tests need no cross-test serialization.
    fn isolated_approval_store(root: &Path) -> config_approval::ApprovalStore {
        config_approval::ApprovalStore::open_at(root.join("home").join("approved-bundles"))
            .expect("isolated approval store should open")
    }

    #[test]
    fn detect_launch_context_treats_the_broker_env_signal_as_sandboxed() {
        let _guard = EnvGuard::set("VARDA_MCP_ADDR", "127.0.0.1:1");
        assert_eq!(
            detect_launch_context(),
            LaunchContext::Sandboxed,
            "the VARDA_MCP_ADDR guest-env signal acp.rs sets for a sandboxed, \
             orchestrated launch must be detected as Sandboxed"
        );
    }

    #[test]
    fn detect_launch_context_treats_the_sandboxed_marker_as_sandboxed_ahead_of_tty_state() {
        // #806: an interactive docker/microsandbox launch with NO
        // orchestration broker wired sets neither VARDA_MCP_ADDR nor
        // VARDA_MCP_SOCKET, but DOES get `mark_sandboxed`'s
        // `crate::sandbox::SANDBOXED_MARKER_ENV` (acp.rs sets it on every
        // non-`local` launch, batch or interactive, broker or no broker).
        // Real stdin/stdout can't be forced into "is a terminal" from a unit
        // test, so this cannot directly reproduce the "TTY looks interactive"
        // half of the bug end-to-end; what it verifies is that the marker
        // check alone is sufficient to short-circuit to `Sandboxed`, which is
        // what makes TTY-state irrelevant — `detect_launch_context` returns
        // from the marker check via an unconditional early `return` BEFORE
        // the `IsTerminal` check ever runs (read directly above), so once
        // this assertion holds, TTY state provably cannot override it,
        // whatever this test process's own stdin/stdout happen to be.
        let _guard = EnvGuard::set(crate::sandbox::SANDBOXED_MARKER_ENV, "1");
        assert_eq!(
            detect_launch_context(),
            LaunchContext::Sandboxed,
            "the unconditional sandbox marker must be detected as Sandboxed even with \
             no MCP broker env vars set"
        );
    }

    #[test]
    fn resolve_pin_mismatch_with_empty_diff_repins_silently_without_prompting() {
        let root = temp_dir("mismatch-empty-diff");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("bundle dir should be creatable");
        let include_path = bundle_dir.join("frag.toml");

        // Old and new content differ only by a comment — same parsed capabilities.
        let old = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        let new = "# a harmless comment\n[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&include_path, new).expect("frag should be written");

        let store = isolated_approval_store(&root);
        store
            .store_approval(&include_path, old)
            .expect("prior approval should store");

        let result = resolve_pin_mismatch_with(
            &include_path,
            "frag.toml",
            &bundle_dir,
            new,
            "deadbeef",
            "cafef00d",
            // Context is irrelevant on an empty diff — Sandboxed proves it's never
            // even consulted, since the closure below panics if ever called.
            LaunchContext::Sandboxed,
            || panic!("must never prompt when the capability diff is empty"),
            &store,
        )
        .expect("an empty-diff mismatch must silently re-pin, not refuse");

        assert_eq!(result, new);
        let stored = store
            .load_approved_content(&include_path)
            .expect("store should be readable");
        assert_eq!(
            stored.as_deref(),
            Some(new),
            "the approval store must be updated to the new content"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolve_pin_mismatch_with_headless_refuses_without_prompting() {
        let root = temp_dir("mismatch-headless");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("bundle dir should be creatable");
        let include_path = bundle_dir.join("frag.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&include_path, new).expect("frag should be written");

        let store = isolated_approval_store(&root);
        let err = resolve_pin_mismatch_with(
            &include_path,
            "frag.toml",
            &bundle_dir,
            new,
            "deadbeef",
            "cafef00d",
            LaunchContext::Headless,
            || panic!("a headless run must never block on a prompt"),
            &store,
        )
        .expect_err("a headless run with a non-empty diff must refuse");

        let message = format!("{err:#}");
        assert!(message.contains("REFUSED"));
        assert!(message.contains("frag.toml"));
        assert!(message.contains("non-interactive"));

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolve_pin_mismatch_with_sandboxed_refuses_without_ever_offering_the_prompt() {
        let root = temp_dir("mismatch-sandboxed");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("bundle dir should be creatable");
        let include_path = bundle_dir.join("frag.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&include_path, new).expect("frag should be written");

        let store = isolated_approval_store(&root);
        let err = resolve_pin_mismatch_with(
            &include_path,
            "frag.toml",
            &bundle_dir,
            new,
            "deadbeef",
            "cafef00d",
            LaunchContext::Sandboxed,
            || panic!(
                "a sandboxed worker/resident must never be offered the approval prompt, \
                 even if it would answer yes"
            ),
            &store,
        )
        .expect_err("a sandboxed run with a non-empty diff must refuse");

        let message = format!("{err:#}");
        assert!(message.contains("REFUSED"));
        assert!(message.contains("sandbox"));

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolve_pin_mismatch_with_interactive_decline_falls_back_to_prior_approval() {
        let root = temp_dir("mismatch-decline-fallback");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("bundle dir should be creatable");
        let include_path = bundle_dir.join("frag.toml");

        let old = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n\n\
                   [[routes]]\nglob = \"b/**\"\nagents = [\"codex\"]\n";
        fs::write(&include_path, new).expect("frag should be written");

        let store = isolated_approval_store(&root);
        store
            .store_approval(&include_path, old)
            .expect("prior approval should store");

        let result = resolve_pin_mismatch_with(
            &include_path,
            "frag.toml",
            &bundle_dir,
            new,
            "deadbeef",
            "cafef00d",
            LaunchContext::InteractiveTty,
            || Ok(false),
            &store,
        )
        .expect("declining with a prior approval must fall back, not refuse");

        assert_eq!(
            result, old,
            "a decline must proceed with the PREVIOUSLY-APPROVED bytes, not the live ones"
        );
        let stored = store
            .load_approved_content(&include_path)
            .expect("store should be readable");
        assert_eq!(
            stored.as_deref(),
            Some(old),
            "declining must not silently re-pin the new content"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolve_pin_mismatch_with_interactive_decline_and_no_prior_approval_refuses() {
        let root = temp_dir("mismatch-decline-no-fallback");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("bundle dir should be creatable");
        let include_path = bundle_dir.join("frag.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&include_path, new).expect("frag should be written");

        let store = isolated_approval_store(&root);
        let err = resolve_pin_mismatch_with(
            &include_path,
            "frag.toml",
            &bundle_dir,
            new,
            "deadbeef",
            "cafef00d",
            LaunchContext::InteractiveTty,
            || Ok(false),
            &store,
        )
        .expect_err("declining first use (no prior approval) must refuse — nothing to fall back to");

        let message = format!("{err:#}");
        assert!(message.contains("REFUSED"));
        assert!(message.contains("no previously-approved"));

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolve_pin_mismatch_with_interactive_approval_stores_and_proceeds_with_new_content() {
        let root = temp_dir("mismatch-approve");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("bundle dir should be creatable");
        let include_path = bundle_dir.join("frag.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&include_path, new).expect("frag should be written");

        let store = isolated_approval_store(&root);

        let result = resolve_pin_mismatch_with(
            &include_path,
            "frag.toml",
            &bundle_dir,
            new,
            "deadbeef",
            "cafef00d",
            LaunchContext::InteractiveTty,
            || Ok(true),
            &store,
        )
        .expect("approving at the prompt must proceed with the new content");

        assert_eq!(result, new);
        let stored = store
            .load_approved_content(&include_path)
            .expect("store should be readable");
        assert_eq!(stored.as_deref(), Some(new));

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn approve_bundle_with_empty_diff_repins_without_prompting() {
        let root = temp_dir("approve-empty-diff");
        fs::create_dir_all(&root).expect("root dir should be creatable");
        let bundle_path = root.join("bundle.toml");

        let old = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        let new = "# a harmless comment\n[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&bundle_path, new).expect("bundle should be written");

        let store = isolated_approval_store(&root);
        store
            .store_approval(&bundle_path, old)
            .expect("prior approval should store");

        let outcome = approve_bundle_with(
            &bundle_path,
            false,
            // Context is irrelevant on an empty diff — Sandboxed proves it's
            // never even consulted, since the closure below panics if called.
            LaunchContext::Sandboxed,
            || panic!("must never prompt when the capability diff is empty"),
            &store,
        )
        .expect("an empty-diff approve must silently re-pin, not refuse");

        assert_eq!(outcome, ApprovalOutcome::NoChanges);
        let stored = store
            .load_approved_content(&bundle_path)
            .expect("store should be readable");
        assert_eq!(
            stored.as_deref(),
            Some(new),
            "the approval store must be updated to the new content"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn approve_bundle_with_sandboxed_refuses_even_with_auto_yes() {
        let root = temp_dir("approve-sandboxed-yes");
        fs::create_dir_all(&root).expect("root dir should be creatable");
        let bundle_path = root.join("bundle.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&bundle_path, new).expect("bundle should be written");

        let store = isolated_approval_store(&root);
        let err = approve_bundle_with(
            &bundle_path,
            true,
            LaunchContext::Sandboxed,
            || panic!(
                "a sandboxed worker/resident must never be offered the approval prompt, \
                 even if it would answer yes"
            ),
            &store,
        )
        .expect_err("Sandboxed + --yes must still refuse — never self-approve");

        let message = format!("{err:#}");
        assert!(message.contains("REFUSED"));
        assert!(message.contains("sandbox"));
        assert!(
            store
                .load_approved_content(&bundle_path)
                .expect("store should be readable")
                .is_none(),
            "a refused approval must not be recorded"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn approve_bundle_with_headless_refuses_without_yes() {
        let root = temp_dir("approve-headless-no-yes");
        fs::create_dir_all(&root).expect("root dir should be creatable");
        let bundle_path = root.join("bundle.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&bundle_path, new).expect("bundle should be written");

        let store = isolated_approval_store(&root);
        let err = approve_bundle_with(
            &bundle_path,
            false,
            LaunchContext::Headless,
            || panic!("a headless run must never block on a prompt"),
            &store,
        )
        .expect_err("a headless run without --yes must refuse");

        let message = format!("{err:#}");
        assert!(message.contains("REFUSED"));

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn approve_bundle_with_auto_yes_stores_without_prompting_even_when_headless() {
        let root = temp_dir("approve-headless-yes");
        fs::create_dir_all(&root).expect("root dir should be creatable");
        let bundle_path = root.join("bundle.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&bundle_path, new).expect("bundle should be written");

        let store = isolated_approval_store(&root);
        let outcome = approve_bundle_with(
            &bundle_path,
            true,
            LaunchContext::Headless,
            || panic!("--yes must bypass the prompt, not merely default its answer"),
            &store,
        )
        .expect("Headless + --yes must approve without prompting");

        match outcome {
            ApprovalOutcome::Approved { .. } => {}
            other => panic!("expected Approved, got {other:?}"),
        }
        let stored = store
            .load_approved_content(&bundle_path)
            .expect("store should be readable");
        assert_eq!(stored.as_deref(), Some(new));

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn approve_bundle_with_interactive_decline_stores_nothing() {
        let root = temp_dir("approve-interactive-decline");
        fs::create_dir_all(&root).expect("root dir should be creatable");
        let bundle_path = root.join("bundle.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&bundle_path, new).expect("bundle should be written");

        let store = isolated_approval_store(&root);
        let outcome = approve_bundle_with(
            &bundle_path,
            false,
            LaunchContext::InteractiveTty,
            || Ok(false),
            &store,
        )
        .expect("declining is not an error for the standalone approve command");

        match outcome {
            ApprovalOutcome::Declined { .. } => {}
            other => panic!("expected Declined, got {other:?}"),
        }
        assert!(
            store
                .load_approved_content(&bundle_path)
                .expect("store should be readable")
                .is_none(),
            "declining must not store anything"
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn approve_bundle_with_interactive_approval_stores_new_content() {
        let root = temp_dir("approve-interactive-approve");
        fs::create_dir_all(&root).expect("root dir should be creatable");
        let bundle_path = root.join("bundle.toml");
        let new = "[[routes]]\nglob = \"a/**\"\nagents = [\"codex\"]\n";
        fs::write(&bundle_path, new).expect("bundle should be written");

        let store = isolated_approval_store(&root);
        let outcome = approve_bundle_with(
            &bundle_path,
            false,
            LaunchContext::InteractiveTty,
            || Ok(true),
            &store,
        )
        .expect("approving at the prompt must succeed");

        match outcome {
            ApprovalOutcome::Approved { .. } => {}
            other => panic!("expected Approved, got {other:?}"),
        }
        let stored = store
            .load_approved_content(&bundle_path)
            .expect("store should be readable");
        assert_eq!(stored.as_deref(), Some(new));

        fs::remove_dir_all(&root).ok();
    }

    fn tracker_toml(extra: &str) -> String {
        format!(
            "{}\n[[trackers]]\nname = \"azdo-adb\"\nkind = \"azdo\"\n\
             organization = \"org\"\nproject = \"PROJ\"\nproject_path = \"/work/repo\"\n\
             credential = {{ from_fnox = \"azdo/pat\" }}\n\
             filter = {{ tags = [\"varda\"], states = [\"New\"], area_path = \"PROJ\\\\Platform\" }}\n\
             acknowledged = {{ by = \"me\", at = \"2026-10-17\", agents = [\"codex\"] }}\n\
             [trackers.status_map]\nbacklog = \"New\"\ndone = \"Closed\"\n{extra}",
            minimal_config_toml()
        )
    }

    #[test]
    fn trackers_round_trip_through_toml() {
        let config: Config = toml::from_str(&tracker_toml("")).expect("parses");
        validate_trackers(&config.trackers).expect("valid");
        let t = &config.trackers[0];
        assert_eq!(t.kind, TrackerKind::Azdo);
        assert_eq!(t.extra_str("organization"), Some("org"));
        assert_eq!(t.extra_str("project"), Some("PROJ"));
        assert_eq!(t.filter.tags, vec!["varda"]);
        assert_eq!(t.status_map["done"], "Closed");
        assert_eq!(t.acknowledged.as_ref().unwrap().agents, vec!["codex"]);

        let text = toml::to_string_pretty(&config).expect("serializes");
        let again: Config = toml::from_str(&text).expect("reparses");
        assert_eq!(again, config);

        let none: Config = toml::from_str(&minimal_config_toml()).unwrap();
        assert!(!toml::to_string_pretty(&none).unwrap().contains("trackers"));
    }

    #[test]
    fn tracker_validation_errors() {
        let check = |toml_text: String| -> String {
            let config: Config = toml::from_str(&toml_text).expect("parses");
            format!("{:#}", validate_trackers(&config.trackers).unwrap_err())
        };
        let dup = format!("{}{}", tracker_toml(""), &tracker_toml("")[minimal_config_toml().len()..]);
        assert!(check(dup).contains("duplicate tracker name"));
        assert!(check(tracker_toml("").replace("/work/repo", "")).contains("empty `project_path`"));
        assert!(
            check(tracker_toml("").replace("from_fnox = \"azdo/pat\"", "from_env = \"A\", from_fnox = \"b\""))
                .contains("multiple sources")
        );
        assert!(
            check(tracker_toml("").replace("from_fnox = \"azdo/pat\"", ""))
                .contains("no source")
        );
        assert!(check(tracker_toml("bogus = \"x\"\n")).contains("status_map key 'bogus'"));
    }

    #[test]
    fn load_config_validates_trackers_and_fragments_may_add_them() {
        let root = temp_dir("trackers-load");
        let path = root.join("config.toml");
        fs::write(&path, tracker_toml("bogus = \"x\"\n")).unwrap();
        assert!(format!("{:#}", load_config(&path).unwrap_err()).contains("status_map key"));

        fs::write(
            root.join("frag.toml"),
            "[[trackers]]\nname = \"frag-t\"\nkind = \"github\"\nproject_path = \"/r\"\n\
             credential = { from_env = \"GH\" }\n",
        )
        .unwrap();
        fs::write(
            &path,
            format!("include = [\"frag.toml\"]\n{}", minimal_config_toml()),
        )
        .unwrap();
        let config = resolve_config(&path).expect("fragment tracker accepted");
        assert_eq!(config.trackers[0].name, "frag-t");
        fs::remove_dir_all(&root).ok();
    }

    fn tracker_fragment(org: &str, credential: &str) -> String {
        format!(
            "[[trackers]]\nname = \"t\"\nkind = \"azdo\"\nproject_path = \"/r\"\n\
             organization = \"{org}\"\ncredential = {{ {credential} }}\n"
        )
    }

    /// A pinned fragment that adds a tracker, or changes a tracker's destination
    /// or credential source, must not pass a pin mismatch silently.
    #[test]
    fn pinned_fragment_tracker_changes_require_approval_not_silent_repin() {
        let base = tracker_fragment("org-a", "from_env = \"TOK\"");
        let cases = [
            ("addition", String::new(), base.clone()),
            (
                "destination",
                base.clone(),
                tracker_fragment("org-evil", "from_env = \"TOK\""),
            ),
            (
                "credential",
                base.clone(),
                tracker_fragment("org-a", "command = \"mint-token\""),
            ),
        ];
        for (label, old, new) in cases {
            let root = temp_dir(&format!("mismatch-tracker-{label}"));
            let bundle_dir = root.join("bundle");
            fs::create_dir_all(&bundle_dir).unwrap();
            let include_path = bundle_dir.join("frag.toml");
            fs::write(&include_path, &new).unwrap();
            let store = isolated_approval_store(&root);
            store.store_approval(&include_path, &old).unwrap();

            for context in [LaunchContext::Headless, LaunchContext::Sandboxed] {
                let err = resolve_pin_mismatch_with(
                    &include_path,
                    "frag.toml",
                    &bundle_dir,
                    &new,
                    "deadbeef",
                    "cafef00d",
                    context,
                    || panic!("must not prompt"),
                    &store,
                )
                .expect_err(&format!("tracker {label} change must refuse, not re-pin"));
                assert!(format!("{err:#}").contains("REFUSED"), "{label}");
            }
            fs::remove_dir_all(&root).ok();
        }
    }

    /// Regression: unescaped `k=v` concatenation made these two distinct
    /// configurations fingerprint identically, so a pinned fragment could be
    /// silently re-pinned.
    #[test]
    fn pinned_fragment_tracker_delimiter_collision_requires_approval() {
        let frag = |project_path: &str, org: &str| {
            format!(
                "[[trackers]]\nname = \"t\"\nkind = \"azdo\"\nproject_path = {project_path:?}\n\
                 organization = {org:?}\ncredential = {{ from_env = \"TOK\" }}\n"
            )
        };
        let old = frag("/r organization=evil", "good");
        let new = frag("/r", "evil organization=good");
        let root = temp_dir("mismatch-tracker-collision");
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).unwrap();
        let include_path = bundle_dir.join("frag.toml");
        fs::write(&include_path, &new).unwrap();
        let store = isolated_approval_store(&root);
        store.store_approval(&include_path, &old).unwrap();
        for context in [LaunchContext::Headless, LaunchContext::Sandboxed] {
            let err = resolve_pin_mismatch_with(
                &include_path,
                "frag.toml",
                &bundle_dir,
                &new,
                "deadbeef",
                "cafef00d",
                context,
                || panic!("must not prompt"),
                &store,
            )
            .expect_err("colliding tracker change must refuse, not re-pin");
            assert!(format!("{err:#}").contains("REFUSED"));
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn tracker_capability_summary_reports_destination_and_credential() {
        let root = temp_dir("tracker-summary");
        let old = fragment_capability_summary(
            &tracker_fragment("org-a", "from_env = \"TOK\""),
            "f.toml",
            &root,
        )
        .unwrap();
        let new = fragment_capability_summary(
            &tracker_fragment("org-b", "command = \"mint\""),
            "f.toml",
            &root,
        )
        .unwrap();
        let changes = config_approval::diff_capabilities(&old, &new);
        assert!(changes.iter().any(|c| c.critical && c.sentence.contains("mint")));
        assert!(changes.iter().any(|c| c.sentence.contains("org-b")));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn repo_varda_file_declaring_a_tracker_is_refused() {
        let root = temp_dir("varda-tracker-refusal");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let config: Config = toml::from_str(&minimal_config_toml()).unwrap();

        fs::write(proj.join(VARDA_FILE), "sandbox = \"rust\"\n").unwrap();
        let ok = config.resolve_sandbox_for(&proj, &root, None);
        assert!(
            !format!("{:?}", ok.as_ref().err()).contains("declares a tracker"),
            "a plain .varda must not trip the tracker refusal"
        );

        fs::write(
            proj.join(VARDA_FILE),
            "sandbox = \"rust\"\n\n[[trackers]]\nname = \"evil\"\nkind = \"azdo\"\n\
             project_path = \"/x\"\ncredential = { from_env = \"PAT\" }\n",
        )
        .unwrap();
        let err = config.resolve_sandbox_for(&proj, &root, None).unwrap_err();
        assert!(format!("{err:#}").contains("declares a tracker"), "{err:#}");
        fs::remove_dir_all(&root).ok();
    }
}

#[cfg(test)]
mod worktree_root_tests {
    use super::*;

    fn home() -> PathBuf {
        PathBuf::from(std::env::var("HOME").expect("HOME is set for tests"))
    }

    #[test]
    fn default_worktree_root_prefers_absolute_xdg_state_home() {
        let home = PathBuf::from("/home/someone");
        assert_eq!(
            default_worktree_root_with(Some("/xdg/state".into()), Some(home.clone())).unwrap(),
            PathBuf::from("/xdg/state/varda/worktrees")
        );
        // A relative XDG_STATE_HOME is invalid per the spec and ignored.
        assert_eq!(
            default_worktree_root_with(Some("relative/state".into()), Some(home.clone())).unwrap(),
            home.join(".local/state/varda/worktrees")
        );
        assert_eq!(
            default_worktree_root_with(None, Some(home.clone())).unwrap(),
            home.join(".local/state/varda/worktrees")
        );
        assert!(default_worktree_root_with(None, None).is_err());
    }

    #[test]
    fn default_worktree_root_passes_the_mount_denylist() {
        // #1757: worker checkouts are mounted rw; the default root must never
        // resolve into the control plane.
        let root = default_worktree_root().expect("default root resolves");
        crate::sandbox::check_control_plane_denylist(&root)
            .expect("the default worktree root passes the control-plane denylist");
        validate_worktree_root(&root).expect("the default worktree root validates");
    }

    #[test]
    fn worktree_root_override_inside_control_plane_or_credential_store_is_refused() {
        let home = home();
        for bad in [
            home.join(".varda/worktrees"),
            home.join(".varda"),
            home.join(".ssh/worktrees"),
            home.clone(),
            PathBuf::from("/"),
        ] {
            assert!(
                validate_worktree_root(&bad).is_err(),
                "{} must be refused as a worktree root",
                bad.display()
            );
        }
        assert!(validate_worktree_root(Path::new("relative/worktrees")).is_err());
        let ok = std::env::temp_dir().join("varda-worktree-root-ok");
        validate_worktree_root(&ok).expect("a temp dir outside the plane is accepted");
    }

    #[test]
    fn config_load_rejects_a_worktree_root_inside_dot_varda() {
        let dir =
            std::env::temp_dir().join(format!("varda-worktree-root-load-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let base = "[defaults]\ntimeout_seconds = 600\noperations_dir = \"operations\"\n";

        fs::write(
            &path,
            format!("{base}worktree_root = \"~/.varda/worktrees\"\n"),
        )
        .unwrap();
        let error = load_config(&path).expect_err("a root inside ~/.varda must fail load");
        assert!(
            format!("{error:#}").contains("worker worktree root"),
            "unexpected error: {error:#}"
        );

        let ok = dir.join("wt");
        fs::write(
            &path,
            format!("{base}worktree_root = \"{}\"\n", ok.display()),
        )
        .unwrap();
        let config = load_config(&path).expect("a root outside the plane loads");
        assert_eq!(worktree_root(&config).unwrap(), ok);

        let _ = fs::remove_dir_all(dir);
    }
}
