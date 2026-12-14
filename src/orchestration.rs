//! Orchestration M8 — host-side broker policy for gated sub-task spawning.
//!
//! A "master" agent task running inside a sandbox (docker/microVM) may need to
//! decompose work and have sub-agents complete subtasks. It must NOT gain host
//! access to do so — that would defeat the sandbox. The master can only *request*
//! a subtask through the narrow MCP broker (`create_task` + `run_subtask`); the trusted host
//! control plane (varda, outside every sandbox) validates the request against
//! policy and, if permitted, runs each subtask in its OWN sibling sandbox.
//!
//! This module is the **host-side** policy engine. It is deliberately pure
//! (no I/O, no process spawning): it decides whether a spawn request is allowed
//! and records accepted spawns against depth / fan-out / global-budget caps. The
//! wiring that exposes `run_subtask` into a sandbox and launches the sibling box
//! lives in the run path; this engine is what that wiring must consult before it
//! spawns anything.
//!
//! ## Isolation invariants (MANDATORY — see README "Nested orchestration")
//! These hold for the broker AND the base sandbox; violating any makes the
//! sandbox theater:
//! 1. Never mount the docker socket (`/var/run/docker.sock`) into any agent box.
//! 2. Never mount `~/.varda` (or install the `varda` binary) into an agent box.
//! 3. No `--privileged` / no docker-in-docker for agent boxes. Sub-sandboxes are
//!    **siblings spawned by the host**, never nested inside the master.
//! 4. Spawning is reachable ONLY through the gated `run_subtask` MCP tool
//!    mediated by this host-side policy — never via host process access, the
//!    docker socket, or a mounted control plane.
//! 5. Every spawn is bounded by depth + fan-out + global child budget; exceeding a
//!    bound is a hard error ([`SpawnDenied`]), never a silent cap.
//!
//! Invariants 1 and 2 are enforced at the mount layer (see
//! [`crate::sandbox::check_control_plane_denylist`]). Invariant 5 is enforced here.

// The pure policy engine ([`SpawnLedger`]/[`OrchestrationPolicy`]) is consumed by
// the live [`SpawnBroker`] below, which mediates the `run_subtask` MCP tool and
// hands accepted spawns to a host [`SubtaskLauncher`]. The run path exposes that
// broker over the sandbox-visible Unix-socket MCP transport in `mcp_transport`.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use globset::Glob;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::agent::{parse_blocked_commands, parse_files_touched};
use crate::config::MaxSeconds;
use crate::git::{self, WorkerCheckout, WorkerHarvest};
use crate::redact::redact_secrets;
use crate::task::TaskStatus;

/// Merge-back tool: harvest a wave of finished workers' isolated worktrees and
/// integrate each `wip/<slug>` branch onto the resident's integration worktree,
/// surfacing per-worker conflicts (resolver queue) and G5 manifest flags. This is
/// the host-side step-5 wiring (WORKFLOW.md); it never trusts recap TEXT — only
/// the structured `files_touched` and the launcher-recorded `WorkerCheckout`
/// cross into it (G4).
pub const INTEGRATE_SUBTASKS_TOOL: &str = "integrate_subtasks";

/// Launcher-side registry mapping an accepted subtask id to the isolated
/// [`WorkerCheckout`] the launcher created for it (worktree host path + `wip/`
/// branch). The launcher is the ONLY component that knows a worker's worktree
/// path, so it records it here; the broker's `integrate_subtasks` tool reads it
/// back to run the host-side merge. Shared (`Arc<Mutex<_>>`) so the detached
/// launcher and the broker observe the same map. A subtask absent from the map
/// ran WITHOUT isolation (non-git mother → shared-mount degrade), so it has no
/// branch to integrate and `integrate_subtasks` skips it.
///
/// A registry built with [`WorkerRegistry::persistent`] also stores each entry
/// as its own JSON file in a directory (#1239), so a RELAUNCHED resident can
/// still integrate the workers a previous root run spawned but never merged.
/// One file per entry, written via a unique temp file + rename, means two
/// residents never overwrite each other's registrations.
///
/// Ownership bounds teardown: [`drain`](Self::drain) yields only checkouts THIS
/// instance recorded, or adopted by looking them up via [`get`](Self::get)
/// (which only `integrate_subtasks` does, after awaiting the worker). Entries
/// merely loaded from disk — possibly a concurrent resident's live workers —
/// are never torn down by this run. An entry's file is deleted only via
/// [`forget`](Self::forget), after its clone has actually been removed.
#[derive(Debug, Clone, Default)]
pub struct WorkerRegistry {
    entries: Arc<Mutex<BTreeMap<SubtaskId, WorkerCheckout>>>,
    owned: Arc<Mutex<BTreeSet<SubtaskId>>>,
    store_dir: Option<PathBuf>,
}

impl WorkerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry backed by one file per entry in `store_dir`. Unreadable
    /// entries and entries whose clone no longer exists are skipped on load.
    pub fn persistent(store_dir: PathBuf) -> Self {
        let mut entries = BTreeMap::new();
        if let Ok(dir) = std::fs::read_dir(&store_dir) {
            for entry in dir.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Some(id) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned)
                else {
                    continue;
                };
                match std::fs::read(&path)
                    .map_err(anyhow::Error::from)
                    .and_then(|bytes| Ok(serde_json::from_slice::<WorkerCheckout>(&bytes)?))
                {
                    Ok(checkout) if checkout.path.exists() => {
                        entries.insert(id, checkout);
                    }
                    Ok(_) => {}
                    Err(error) => eprintln!(
                        "warning: ignoring unreadable worker registry entry {}: {error:#}",
                        path.display()
                    ),
                }
            }
        }
        Self {
            entries: Arc::new(Mutex::new(entries)),
            owned: Arc::default(),
            store_dir: Some(store_dir),
        }
    }

    fn entry_file(&self, id: &str) -> Option<PathBuf> {
        let safe: String = id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        self.store_dir.as_ref().map(|dir| dir.join(format!("{safe}.json")))
    }

    fn persist_entry(&self, id: &str, checkout: &WorkerCheckout) {
        let Some(file) = self.entry_file(id) else {
            return;
        };
        let write = || -> anyhow::Result<()> {
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = file.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
            std::fs::write(&tmp, serde_json::to_vec_pretty(checkout)?)?;
            std::fs::rename(&tmp, &file)?;
            Ok(())
        };
        if let Err(error) = write() {
            eprintln!(
                "warning: failed to persist worker registry entry {}: {error:#}",
                file.display()
            );
        }
    }

    /// Record the isolated checkout the launcher created for `id`.
    pub fn record(&self, id: SubtaskId, checkout: WorkerCheckout) {
        self.persist_entry(&id, &checkout);
        self.owned
            .lock()
            .expect("worker registry mutex poisoned")
            .insert(id.clone());
        self.entries
            .lock()
            .expect("worker registry mutex poisoned")
            .insert(id, checkout);
    }

    /// The checkout recorded for `id`, if the worker got an isolated worktree.
    /// Looking an entry up adopts it into this run's ownership, so a relaunched
    /// resident that integrates a previous run's worker also tears it down.
    pub fn get(&self, id: &str) -> Option<WorkerCheckout> {
        let found = self
            .entries
            .lock()
            .expect("worker registry mutex poisoned")
            .get(id)
            .cloned();
        if found.is_some() {
            self.owned
                .lock()
                .expect("worker registry mutex poisoned")
                .insert(id.to_owned());
        }
        found
    }

    /// Remove and return every checkout OWNED by this root run, keyed by id.
    /// Their on-disk entries are untouched: teardown calls
    /// [`forget`](Self::forget) once a clone is really gone and
    /// [`record`](Self::record)s back the ones it keeps, so a crash mid-teardown
    /// loses no recovery information.
    pub fn drain(&self) -> Vec<(SubtaskId, WorkerCheckout)> {
        let owned = std::mem::take(&mut *self.owned.lock().expect("worker registry mutex poisoned"));
        let mut entries = self.entries.lock().expect("worker registry mutex poisoned");
        owned
            .into_iter()
            .filter_map(|id| entries.remove(&id).map(|checkout| (id, checkout)))
            .collect()
    }

    /// Delete `id`'s on-disk entry (after its clone has been removed).
    pub fn forget(&self, id: &str) {
        if let Some(file) = self.entry_file(id) {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// Identifier of a task in the spawn tree. The root master task has some id; each
/// accepted subtask gets its own. Used to attribute fan-out and depth.
pub type SubtaskId = String;

/// Host-side policy governing which spawns a sandboxed master may request and how
/// many. All caps are **hard**: exceeding one is a [`SpawnDenied`] error, never a
/// silent truncation (invariant 5).
///
/// Deny always beats allow. An empty allow-list means "allow any (subject to the
/// deny-list)"; a non-empty allow-list means "allow ONLY these".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestrationPolicy {
    /// Master switch. When false, every spawn request is denied — a sandboxed
    /// master cannot spawn at all. This is the safe default.
    #[serde(default)]
    pub enabled: bool,
    /// Maximum tree depth. The root master is depth 0; a subtask it spawns is
    /// depth 1, and so on. A request whose resulting child depth exceeds this is
    /// rejected. Prevents recursive fork-bombing. Example: 2.
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    /// Maximum direct children a single parent may have LIVE (recorded but not
    /// yet observed terminal) at once. A CONCURRENCY cap, not a lifetime one:
    /// `SpawnLedger::release` frees a slot the first time `await_subtask`/
    /// `await_subtasks` sees that child reach a terminal status, so a parent
    /// whose prior children have all settled can spawn a fresh full wave (#716).
    /// Use `global_child_budget` for a true lifetime/cost ceiling.
    #[serde(default = "default_max_fanout")]
    pub max_fanout: u32,
    /// Global cap on the total number of subtasks spawned across the WHOLE tree,
    /// for one root run. The ultimate fork-bomb backstop. Unlike `max_fanout`
    /// this is a true monotonic lifetime tally — never decremented by a child
    /// reaching a terminal status.
    #[serde(default = "default_global_child_budget")]
    pub global_child_budget: u32,
    /// Agents the master may spawn. Empty ⇒ any (minus `deny_agents`).
    #[serde(default)]
    pub allow_agents: Vec<String>,
    /// Agents the master may never spawn. Wins over `allow_agents`.
    #[serde(default)]
    pub deny_agents: Vec<String>,
    /// Route globs the master may target. Empty ⇒ any (minus `deny_routes`).
    #[serde(default)]
    pub allow_routes: Vec<String>,
    /// Route globs the master may never target. Wins over `allow_routes`.
    #[serde(default)]
    pub deny_routes: Vec<String>,
    /// Sandbox names a subtask may run in. Empty ⇒ any (minus `deny_sandboxes`).
    /// NOTE: `"local"` (no isolation) should be denied here so a spawned subtask
    /// cannot escape the box; the run path additionally clamps this.
    #[serde(default)]
    pub allow_sandboxes: Vec<String>,
    /// Sandbox names a subtask may never run in. Wins over `allow_sandboxes`.
    /// `"local"` belongs here by default.
    #[serde(default = "default_deny_sandboxes")]
    pub deny_sandboxes: Vec<String>,
    /// If set, spawns landing at this child depth require explicit human approval
    /// before the host will launch them (e.g. `Some(1)` gates the first level).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_approval_at_depth: Option<u32>,
    /// Sandbox a broker-spawned subtask runs in when it does not request one
    /// explicitly. WITHOUT this a spawn falls through to the *route's* sandbox —
    /// on the orchestrate route that is the LLM-only resident box, so a worker
    /// can't fetch crates / build / reach non-Anthropic model APIs (the failure
    /// that stranded subtasks #642/#649/#636). Point it at the worker sandbox so
    /// spawns land where real work can happen, without the resident having to
    /// pass `sandbox=` on every call. An explicit request still wins over this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_worker_sandbox: Option<String>,
}

fn default_max_depth() -> u32 {
    2
}
fn default_max_fanout() -> u32 {
    4
}
fn default_global_child_budget() -> u32 {
    16
}
fn default_deny_sandboxes() -> Vec<String> {
    vec!["local".to_owned()]
}

impl OrchestrationPolicy {
    /// True when this policy equals the safe default (spawning disabled, `local`
    /// denied). Used by config serde to omit the `[orchestration]` table when it
    /// carries nothing but defaults, so a plain `config.toml` round-trips clean.
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

impl Default for OrchestrationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_depth: default_max_depth(),
            max_fanout: default_max_fanout(),
            global_child_budget: default_global_child_budget(),
            allow_agents: Vec::new(),
            deny_agents: Vec::new(),
            allow_routes: Vec::new(),
            deny_routes: Vec::new(),
            allow_sandboxes: Vec::new(),
            deny_sandboxes: default_deny_sandboxes(),
            require_approval_at_depth: None,
            default_worker_sandbox: None,
        }
    }
}

/// The sandbox a broker spawn should pin onto its subtask: an explicit `sandbox=`
/// request wins; otherwise the route's configured `default_worker_sandbox`;
/// otherwise `None` (fall through to normal route resolution). Pure so the
/// precedence is unit-testable without a live launcher. See #636.
pub fn spawn_sandbox_override(
    requested: Option<&str>,
    policy: &OrchestrationPolicy,
) -> Option<String> {
    requested
        .map(str::to_owned)
        .or_else(|| policy.default_worker_sandbox.clone())
}

/// Validate the EFFECTIVE agent/sandbox a launcher is about to use — i.e. after
/// resolving any fallback (`self.fallback_agent`, [`spawn_sandbox_override`]) —
/// against the same `allow_agents`/`deny_agents`/`allow_sandboxes`/
/// `deny_sandboxes` policy that [`SpawnLedger::authorize`] enforces on an
/// EXPLICIT `req.agent`/`req.sandbox`. `authorize` only sees a value the caller
/// supplied; a caller-omitted field resolves to a fallback further down the
/// launch path that `authorize` never observes, so without this check a
/// configured `default_worker_sandbox` (or fallback agent) could silently
/// bypass `deny_sandboxes`/`deny_agents`. Call this AFTER fallback resolution
/// and BEFORE the host actually launches the subtask.
pub fn check_effective_placement(
    policy: &OrchestrationPolicy,
    agent: &str,
    sandbox: Option<&str>,
) -> Result<(), SpawnDenied> {
    if !list_allows(&policy.allow_agents, &policy.deny_agents, agent) {
        return Err(SpawnDenied::AgentNotAllowed {
            agent: agent.to_owned(),
        });
    }
    if let Some(sandbox) = sandbox
        && !list_allows(&policy.allow_sandboxes, &policy.deny_sandboxes, sandbox)
    {
        return Err(SpawnDenied::SandboxNotAllowed {
            sandbox: sandbox.to_owned(),
        });
    }
    Ok(())
}

/// A spawn request as it arrives from the sandboxed master through the broker.
/// `route`/`agent`/`sandbox` are the *requested* placement; the host resolves and
/// re-validates them — the master never picks the actual host command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnRequest {
    /// Requested route glob, if the master named one.
    pub route: Option<String>,
    /// Requested agent, if the master named one.
    pub agent: Option<String>,
    /// Requested sandbox name, if the master named one.
    pub sandbox: Option<String>,
    /// Set true only after a human approved this specific spawn (satisfies
    /// `require_approval_at_depth`).
    pub approved: bool,
}

/// Context of the requester: which task is asking and how deep it already sits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnContext {
    /// Id of the requesting (parent) task.
    pub parent_id: SubtaskId,
    /// Depth of the requesting task in the tree (root master = 0).
    pub parent_depth: u32,
}

/// Why a spawn was refused. Every variant is a HARD error surfaced to the master
/// (invariant 5): the broker never silently caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnDenied {
    /// Orchestration is disabled by policy; no spawns allowed.
    Disabled,
    /// Resulting child depth would exceed `max_depth`.
    DepthExceeded { attempted: u32, max: u32 },
    /// The parent already has `max_fanout` children.
    FanoutExceeded { parent: SubtaskId, max: u32 },
    /// The global child budget for this run is exhausted.
    BudgetExceeded { spent: u32, budget: u32 },
    /// The requested agent is not permitted.
    AgentNotAllowed { agent: String },
    /// The requested route is not permitted.
    RouteNotAllowed { route: String },
    /// The requested sandbox is not permitted (e.g. `local`, which escapes).
    SandboxNotAllowed { sandbox: String },
    /// This spawn depth requires human approval that was not granted.
    ApprovalRequired { depth: u32 },
}

impl std::fmt::Display for SpawnDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnDenied::Disabled => {
                write!(f, "sub-task spawning is disabled by orchestration policy")
            }
            SpawnDenied::DepthExceeded { attempted, max } => write!(
                f,
                "spawn denied: child depth {attempted} exceeds max_depth {max} (recursion cap)"
            ),
            SpawnDenied::FanoutExceeded { parent, max } => write!(
                f,
                "spawn denied: parent '{parent}' already has max_fanout {max} children"
            ),
            SpawnDenied::BudgetExceeded { spent, budget } => write!(
                f,
                "spawn denied: global child budget exhausted ({spent}/{budget} spent)"
            ),
            SpawnDenied::AgentNotAllowed { agent } => {
                write!(
                    f,
                    "spawn denied: agent '{agent}' is not permitted by policy"
                )
            }
            SpawnDenied::RouteNotAllowed { route } => {
                write!(
                    f,
                    "spawn denied: route '{route}' is not permitted by policy"
                )
            }
            SpawnDenied::SandboxNotAllowed { sandbox } => write!(
                f,
                "spawn denied: sandbox '{sandbox}' is not permitted by policy (a subtask must run in an isolating sibling box, never `local`)"
            ),
            SpawnDenied::ApprovalRequired { depth } => write!(
                f,
                "spawn denied: spawns at depth {depth} require human approval"
            ),
        }
    }
}

impl std::error::Error for SpawnDenied {}

/// An accepted spawn: what the host should launch, plus the assigned child depth.
/// Returned by [`SpawnLedger::authorize`]; the caller records it via
/// [`SpawnLedger::record`] once the sibling sandbox is actually launched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnGrant {
    /// Depth the child will occupy (parent_depth + 1).
    pub child_depth: u32,
}

/// Mutable book-keeping across one root run: how many children each parent has and
/// how many total spawns have happened, so depth / fan-out / budget can be checked.
#[derive(Debug, Clone, Default)]
pub struct SpawnLedger {
    global_spawned: u32,
    children: BTreeMap<SubtaskId, u32>,
}

impl SpawnLedger {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Total subtasks spawned so far this run.
    #[cfg(test)]
    pub fn global_spawned(&self) -> u32 {
        self.global_spawned
    }

    /// How many direct children `parent` has spawned so far.
    pub fn children_of(&self, parent: &str) -> u32 {
        self.children.get(parent).copied().unwrap_or(0)
    }

    /// Validate a spawn against the policy and the current ledger WITHOUT mutating
    /// state. Returns the [`SpawnGrant`] to launch, or a hard [`SpawnDenied`].
    ///
    /// Check order (fail closed, cheapest structural caps first):
    /// disabled → depth → fan-out → global budget → agent → route → sandbox →
    /// approval. Deny-lists always beat allow-lists.
    pub fn authorize(
        &self,
        policy: &OrchestrationPolicy,
        ctx: &SpawnContext,
        req: &SpawnRequest,
    ) -> Result<SpawnGrant, SpawnDenied> {
        if !policy.enabled {
            return Err(SpawnDenied::Disabled);
        }

        let child_depth = ctx.parent_depth + 1;
        if child_depth > policy.max_depth {
            return Err(SpawnDenied::DepthExceeded {
                attempted: child_depth,
                max: policy.max_depth,
            });
        }

        if self.children_of(&ctx.parent_id) + 1 > policy.max_fanout {
            return Err(SpawnDenied::FanoutExceeded {
                parent: ctx.parent_id.clone(),
                max: policy.max_fanout,
            });
        }

        if self.global_spawned + 1 > policy.global_child_budget {
            return Err(SpawnDenied::BudgetExceeded {
                spent: self.global_spawned,
                budget: policy.global_child_budget,
            });
        }

        if let Some(agent) = &req.agent
            && !list_allows(&policy.allow_agents, &policy.deny_agents, agent)
        {
            return Err(SpawnDenied::AgentNotAllowed {
                agent: agent.clone(),
            });
        }

        if let Some(route) = &req.route
            && !glob_list_allows(&policy.allow_routes, &policy.deny_routes, route)
        {
            return Err(SpawnDenied::RouteNotAllowed {
                route: route.clone(),
            });
        }

        if let Some(sandbox) = &req.sandbox
            && !list_allows(&policy.allow_sandboxes, &policy.deny_sandboxes, sandbox)
        {
            return Err(SpawnDenied::SandboxNotAllowed {
                sandbox: sandbox.clone(),
            });
        }

        if let Some(gate_depth) = policy.require_approval_at_depth
            && child_depth == gate_depth
            && !req.approved
        {
            return Err(SpawnDenied::ApprovalRequired { depth: child_depth });
        }

        Ok(SpawnGrant { child_depth })
    }

    /// Record an accepted spawn reservation against the caller (parent) and the
    /// global budget. Call this only after [`authorize`](Self::authorize)
    /// succeeded; if the sibling sandbox then fails to launch, roll it back with
    /// [`unrecord`](Self::unrecord) so the ledger reflects reality.
    pub fn record(&mut self, parent: &str) {
        *self.children.entry(parent.to_owned()).or_insert(0) += 1;
        self.global_spawned += 1;
    }

    /// Roll back one recorded spawn for `parent` (both its fan-out tally and the
    /// global budget). Used by the live broker when an authorized spawn is
    /// recorded but the host then fails to launch the sibling box, so a failed
    /// attempt never permanently consumes budget. Saturates at zero.
    pub fn unrecord(&mut self, parent: &str) {
        if let Some(count) = self.children.get_mut(parent)
            && *count > 0
        {
            *count -= 1;
            self.global_spawned = self.global_spawned.saturating_sub(1);
        }
    }

    /// Free one of `parent`'s fan-out slots because a previously recorded child
    /// has reached a terminal status (done/failed/needs_user/review). Unlike
    /// [`unrecord`](Self::unrecord) this does NOT touch `global_spawned`: that
    /// counter is the true lifetime/cost ceiling ([`OrchestrationPolicy::global_child_budget`])
    /// and must stay monotonic. `max_fanout` instead tracks CONCURRENT children —
    /// a parent that has spawned and fully settled `max_fanout` children can spawn
    /// `max_fanout` more (#716). The caller (the live broker, on first observing a
    /// child terminal via `await_subtask`/`await_subtasks`) is responsible for
    /// calling this exactly once per child. Saturates at zero.
    pub fn release(&mut self, parent: &str) {
        if let Some(count) = self.children.get_mut(parent)
            && *count > 0
        {
            *count -= 1;
        }
    }

    /// Convenience: authorize and, on success, record in one step. Returns the
    /// grant so the caller knows the child depth.
    pub fn authorize_and_record(
        &mut self,
        policy: &OrchestrationPolicy,
        ctx: &SpawnContext,
        req: &SpawnRequest,
    ) -> Result<SpawnGrant, SpawnDenied> {
        let grant = self.authorize(policy, ctx, req)?;
        self.record(&ctx.parent_id);
        Ok(grant)
    }
}

/// Exact allow/deny decision for a plain-string value (agent, sandbox). Deny wins;
/// an empty allow-list means "allow all not denied".
fn list_allows(allow: &[String], deny: &[String], value: &str) -> bool {
    if deny.iter().any(|d| d == value) {
        return false;
    }
    allow.is_empty() || allow.iter().any(|a| a == value)
}

/// Glob allow/deny decision (routes). Deny wins; empty allow-list means "allow all
/// not denied". A malformed glob never matches (fails closed on the allow side).
fn glob_list_allows(allow: &[String], deny: &[String], value: &str) -> bool {
    if deny.iter().any(|g| glob_matches(g, value)) {
        return false;
    }
    allow.is_empty() || allow.iter().any(|g| glob_matches(g, value))
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    match Glob::new(pattern) {
        Ok(g) => g.compile_matcher().is_match(value),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Live broker — the `run_subtask` MCP tool + host-mediated sibling launch.
//
// The broker is the ONLY thing a sandboxed master can reach across the boundary
// (invariant 4). It owns the [`SpawnLedger`] and a depth registry (lineage), and
// on every tool call it consults [`SpawnLedger::authorize_and_record`] BEFORE it
// asks the host to launch anything. The actual launch is delegated to a host
// [`SubtaskLauncher`], which reuses the normal run path to start each subtask in
// its OWN sibling sandbox — never nested, never with the docker socket or
// `~/.varda` in reach (invariants 1–3). This module never spawns a process
// itself; it decides, records lineage, and calls the launcher.
// ---------------------------------------------------------------------------

/// The ONLY tool that launches anything: run an EXISTING task (by id) in its own
/// sibling sandbox. Creation is a separate, launch-free step
/// ([`CREATE_TASK_TOOL`]), so every launched task is a real board entry and a
/// master can never wrap an existing task's body into a duplicate (task #645).
/// See [`SpawnBroker::run_subtask`].
pub const RUN_SUBTASK_TOOL: &str = "run_subtask";
/// Collect-side read-back tools (result plumbing). A master launches with
/// [`RUN_SUBTASK_TOOL`], then blocks on one of these to harvest the child's
/// terminal status and recap once the host STATE store records them.
pub const AWAIT_SUBTASK_TOOL: &str = "await_subtask";
pub const SUBTASK_RESULT_TOOL: &str = "subtask_result";
/// Host-computed unified diff of a finished subtask's worktree — the reviewer's
/// window into the reviewed worker's actual changes (which it cannot reach itself).
pub const SUBTASK_DIFF_TOOL: &str = "subtask_diff";
/// Wave primitive: block until EVERY listed subtask reaches a terminal status.
pub const AWAIT_SUBTASKS_TOOL: &str = "await_subtasks";
/// Task control-plane read/write tools (task #640): let a sandboxed agent see
/// and update its OWN project's tasks without any `~/.varda` mount. See
/// [`TaskControlPlane`] for the gating.
pub const LIST_TASKS_TOOL: &str = "list_tasks";
pub const GET_TASK_TOOL: &str = "get_task";
pub const SET_TASK_STATUS_TOOL: &str = "set_task_status";
/// Mint a NEW task on the caller's own board WITHOUT launching it (task
/// #717) — the missing "file this for later" primitive, and the create half of
/// the create -> run split (#645). Unlike [`RUN_SUBTASK_TOOL`], nothing is
/// launched, so this
/// consumes no fan-out and no child budget: recording a finding must be cheap
/// enough that an agent never weighs it against doing its actual work.
pub const CREATE_TASK_TOOL: &str = "create_task";
/// Re-pin a task's assignee/sandbox, re-bound it, or append to its brief, written
/// through to the repo DEFINITION and the operations copy (task #1579). Scoped to
/// the caller's lineage (or, for the root, its project); never widens isolation
/// beyond the orchestration policy and central config.
pub const UPDATE_TASK_TOOL: &str = "update_task";
/// Run the route's `verify` commands on the HOST in a subtask's checkout, bounded
/// by a timeout, and return the exit code and an output tail (task #1580): the
/// resident must not build in its box (a Linux build in the rw workspace corrupts
/// the macOS `target/`).
pub const VERIFY_SUBTASK_TOOL: &str = "verify_subtask";
/// Default and ceiling for one `verify_subtask` run. The ceiling matches
/// [`DEFAULT_MAX_WAIT`]: no broker call blocks longer than an `await_subtask`.
const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const MAX_VERIFY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Tail of a subtask's latest session log (`operations/runs/<session>.log`),
/// secrets redacted like recaps (task #1581): the real log, which a budget
/// verdict at the ceiling (#662) replaces in the recap.
pub const SUBTASK_LOG_TOOL: &str = "subtask_log";
/// Liveness of a subtask from the sandbox primitive's own view (task #1582):
/// box state (`msb ls` is the truth, not the task file), host processes, and
/// seconds since the session log last grew.
pub const SUBTASK_STATUS_TOOL: &str = "subtask_status";
/// Tear down a subtask's box and mark the task failed with a reason (task #1582).
pub const CANCEL_SUBTASK_TOOL: &str = "cancel_subtask";
/// Upper bound on a `cancel_subtask` reason recorded in the task's recap.
const MAX_CANCEL_REASON_BYTES: usize = 2048;
/// Ask the human a question about the caller's OWN task (task #1583): the task
/// goes `needs_user`, the user is notified, and the call blocks until they answer
/// with `varda task resume` or the timeout passes.
pub const REQUEST_USER_TOOL: &str = "request_user";
/// Default and ceiling for one `request_user` wait. The ceiling matches
/// [`DEFAULT_MAX_WAIT`] so no broker call blocks longer than an await.
const DEFAULT_REQUEST_USER_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_REQUEST_USER_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_QUESTION_BYTES: usize = 4096;
/// Default and ceiling for how many trailing output lines a tool returns.
const DEFAULT_TAIL_LINES: usize = 80;
const MAX_TAIL_LINES: usize = 500;
/// Upper bound on one `update_task` body addendum, so a runaway resident cannot
/// balloon a committed task definition.
const MAX_BODY_ADDENDUM_BYTES: usize = 16 * 1024;
/// Upper bound on one replaceable brief section (`update_task` `section`, task
/// #1633): the resident's state and current instructions are a summary, not a log.
const MAX_SECTION_BYTES: usize = 8 * 1024;

/// Tool error returned by `await_subtask*`/`subtask_result` when no collect
/// channel is wired ([`NoSubtaskResults`]): the pre-collect stub semantics,
/// short-circuited so an unwired broker reports at once rather than polling to
/// the [`SpawnBroker::max_wait`] ceiling.
const RESULTS_UNAVAILABLE: &str =
    "not available on this channel: sub-task results flow back through varda memory";

/// Default poll cadence for `await_subtask*`: how often the broker re-reads a
/// child's status while blocking. Task-spec range is 1–2s; 1s keeps a wave
/// responsive without hammering the STATE store.
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Absolute ceiling on a single `await_subtask*` call. A wedged child that never
/// reaches a terminal status must not hang the master forever, so the collect
/// channel gives up after this and returns a timeout error (never a silent
/// success). 30 minutes comfortably outlasts a normal headless subtask run.
const DEFAULT_MAX_WAIT: Duration = Duration::from_secs(30 * 60);

/// A terminal status is one a subtask run has actually settled on: the runner
/// writes exactly `Done`/`Failed`/`NeedsUser`/`Review` when a headless run ends
/// (`runner::run_task`). `Ready`/`Running`/`Backlog` mean "still in flight", so
/// the collect channel keeps polling.
fn is_terminal(status: TaskStatus) -> bool {
    matches!(
        status,
        TaskStatus::Done | TaskStatus::Failed | TaskStatus::NeedsUser | TaskStatus::Review
    )
}

/// The host-side seam the collect channel reads through: resolve a subtask id to
/// its current terminal status and (once finished) its recap TEXT. The broker is
/// pure and has no handle to the `~/.varda` STATE store, so the run path injects a
/// concrete implementation (see `main::VardaSubtaskResults`) that resolves ids via
/// the `task::` helpers. Kept read-only and object-safe so one impl can serve both
/// the sandboxed broker and the resident host.
pub trait SubtaskResults: Send + Sync {
    /// Current status of `id`: [`SubtaskStatus::Found`] if resolved (terminal or
    /// not — caller checks [`is_terminal`]), or [`SubtaskStatus::Unresolved`] if
    /// the id could not be resolved to a task (unknown id, an ambiguous
    /// duplicate, or a failed state load). The two must never collapse into the
    /// same `None` the way they used to (#653): an unresolved id is a genuine
    /// failure and `await_subtask*` must surface it as a tool error at once,
    /// never silently retry it as "still running" until `max_wait`.
    fn status(&self, id: &str) -> SubtaskStatus;
    /// Most recent recap TEXT for `id`, or `None` if the task is unknown or has
    /// not yet produced a recap.
    fn recap(&self, id: &str) -> Option<String>;
    /// Unified diff of the finished subtask's WORKING-TREE changes — the worker's
    /// actual output — computed HOST-side from its worktree. This is what a
    /// cross-reviewer inspects: it cannot `git diff` the reviewed worker itself
    /// (that worker's uncommitted changes live in its own out-of-tree worktree,
    /// which is never mounted into another box — M8/#578), so the host hands it the
    /// diff text. `None` when unavailable; default: none.
    fn diff(&self, _id: &str) -> Option<String> {
        None
    }
    /// Whether a real collect channel is wired. A wired provider leaves the
    /// default `true`; the no-op [`NoSubtaskResults`] overrides to `false` so
    /// `await_subtask*`/`subtask_result` short-circuit INSTANTLY with the "not
    /// available on this channel" error instead of polling every id to the
    /// [`SpawnBroker::max_wait`] ceiling (30 min) before timing out. This
    /// preserves the pre-collect stub semantics for an unwired broker.
    fn is_available(&self) -> bool {
        true
    }
}

/// Default results seam: no collect channel wired. `status`/`recap` always return
/// `None` and `is_available` is `false`, so `await_subtask*`/`subtask_result`
/// short-circuit INSTANTLY with the "not available on this channel" error instead
/// of polling to the ceiling — preserving the pre-collect behaviour until the run
/// path injects a real [`SubtaskResults`] via [`SpawnBroker::with_results`].
struct NoSubtaskResults;

impl SubtaskResults for NoSubtaskResults {
    fn status(&self, _id: &str) -> SubtaskStatus {
        SubtaskStatus::Unresolved(RESULTS_UNAVAILABLE.to_owned())
    }
    fn recap(&self, _id: &str) -> Option<String> {
        None
    }
    fn is_available(&self) -> bool {
        false
    }
}

/// Outcome of resolving a subtask id's current status through [`SubtaskResults`].
/// See [`SubtaskResults::status`] for why the two variants must stay distinct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubtaskStatus {
    Found(TaskStatus),
    Unresolved(String),
}

/// Outcome of blocking on one or more subtasks via `await_subtask*`. Distinguishes
/// three cases that previously collapsed into a single `None` (#653): a healthy
/// settle (`Ready`), the `max_wait` ceiling elapsing on a still-in-flight child
/// (`TimedOut`), and a RESOLUTION failure — unknown id, ambiguous duplicate id,
/// or a failed state load (`Unresolved`) — which must reach the master as a
/// prompt tool error, never be silently retried as if the child were merely
/// still working.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AwaitOutcome<T> {
    Ready(T),
    TimedOut,
    Unresolved(String),
}

// ---------------------------------------------------------------------------
// Task control-plane read/write tools — `list_tasks` / `get_task` /
// `set_task_status`. Same host-mediation shape as the spawn/collect tools
// above: a sandboxed agent has no mount of `~/.varda` (M8), so it can only
// SEE or UPDATE its own project's tasks by asking the host through this
// narrow, scoped seam. See `SpawnBroker::list_tasks`/`get_task`/
// `set_task_status` for the gating; `TaskControlPlane` is the host-side I/O
// the run path injects (`main::VardaTaskControlPlane`, backed by `task::`).
// ---------------------------------------------------------------------------

/// Redacted task-board entry returned by `list_tasks`. Only the fields a
/// caller needs to see its project's board — never a host filesystem path,
/// recap, run log, or credential (M8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaskListEntry {
    pub id: u64,
    pub slug: String,
    pub status: String,
    pub title: String,
    pub assignee: Option<String>,
}

/// Redacted task detail returned by `get_task`: the definition body plus its
/// status/assignee. Deliberately excludes recaps, run-log paths, and session
/// ids/logs — those are host filesystem paths that would leak the
/// control-plane layout through the broker (see
/// `TaskFrontmatter::sanitized_for_prompt`, the same redaction principle
/// applied here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaskDetail {
    pub id: u64,
    pub slug: String,
    pub status: String,
    pub title: String,
    pub assignee: Option<String>,
    pub body: String,
}

/// Result of `create_task`: the minted task's id and slug — nothing else,
/// since this is a fire-and-forget "file it" primitive (task #717) and the
/// caller can always follow up with `get_task` if it needs more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreatedTask {
    pub id: u64,
    pub slug: String,
}

/// One `update_task` request (task #1579). Every field is optional; an unset
/// field is left alone. Only the cooperative bounds are offered — never `egress`,
/// `mounts`, or `secrets`, which widen isolation and stay operator-only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskUpdate {
    pub assignee: Option<String>,
    pub sandbox: Option<String>,
    pub idle_timeout: Option<u64>,
    pub max_seconds: Option<MaxSeconds>,
    pub max_continuations: Option<u32>,
    pub max_tool_calls: Option<u64>,
    /// Text appended to the task's brief (the DEFINITION body when one exists).
    pub body_addendum: Option<String>,
    /// A replaceable `##` section of the brief to set (task #1633).
    pub section: Option<SectionUpdate>,
}

/// Set or replace one `## <heading>` section of a brief (task #1633). Only the
/// [`crate::task::REPLACEABLE_SECTIONS`] are accepted, and only on the caller's
/// own (resident) task, so the standing brief stays immutable from the box.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SectionUpdate {
    pub heading: String,
    pub content: String,
}

impl TaskUpdate {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Result of `update_task`: which fields were written and whether the repo
/// DEFINITION was updated alongside the operations copy. No host paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdatedTask {
    pub id: u64,
    pub updated: Vec<String>,
    pub definition_updated: bool,
}

/// Result of `verify_subtask` (task #1580). No host paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub passed: bool,
    /// Exit code of the last command run; `None` when it timed out or was killed.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// The last command was killed for flooding output (log over 16 MiB).
    pub output_capped: bool,
    pub commands_run: Vec<String>,
    pub output_tail: String,
}

/// Raw (unredacted) log tail from [`SubtaskHost::log_tail`]; the broker redacts
/// it before it crosses the boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubtaskLog {
    /// Session id of the log read (its file stem), when known.
    pub session_id: Option<String>,
    /// How many sessions the task has logged; the tail is from the latest.
    pub sessions: usize,
    /// True when the log holds more lines than were returned.
    pub truncated: bool,
    pub tail: String,
}

/// `subtask_status` result (task #1582). The host fills everything but
/// `run_live`, which only the broker's spawn state knows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SubtaskLiveness {
    /// Task status from the state store (what `task inspect` shows).
    pub status: String,
    /// Sandbox primitive of the task's latest session (`microsandbox`, `docker`,
    /// `local`), when resolvable.
    pub primitive: Option<String>,
    /// Provider box name of the latest session (`varda-sbx-<session>`).
    pub box_name: Option<String>,
    /// Provider-reported box state (`running`, `stopped`, ...); `absent` when the
    /// provider has no record of it; `None` when there is no box to ask about.
    pub box_state: Option<String>,
    /// Why the box state could not be read, when it could not.
    pub box_state_error: Option<String>,
    /// Host processes whose command line names the box (the provider client
    /// driving it). Empty when none are alive.
    pub host_pids: Vec<u32>,
    /// Seconds since the latest session log was last written.
    pub seconds_since_output: Option<u64>,
    /// Whether this broker's run of the subtask is still in flight in-process
    /// (`None` when this broker never ran it).
    pub run_live: Option<bool>,
}

/// `request_user` result (task #1583).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserAnswer {
    pub answered: bool,
    pub timed_out: bool,
    /// The user's answer; empty when they resumed the task without writing one.
    pub answer: Option<String>,
}

/// `cancel_subtask` result (task #1582).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CancelOutcome {
    pub previous_status: String,
    /// Box torn down (`None` when the task had no box, e.g. `local` or never ran).
    pub box_name: Option<String>,
    /// Teardown commands that failed (best effort, like a session's own teardown).
    pub teardown_errors: Vec<String>,
    /// Whether this broker aborted its in-process run of the subtask.
    pub run_aborted: bool,
}

/// Host-side seam for the resident's host tools that act on one subtask
/// (`verify_subtask`, ...). The broker has already applied the lineage gate;
/// implementations resolve `id` ONLY within `project` (the caller's own project,
/// host-known) and must bound every call. Each method defaults to unavailable so
/// an unwired broker reports at once.
pub trait SubtaskHost: Send + Sync {
    /// Run the task's route `verify` commands in its checkout, killed at `timeout`.
    fn verify(
        &self,
        _project: &Path,
        _id: &str,
        _timeout: Duration,
        _tail_lines: usize,
    ) -> Result<VerifyReport, String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }

    /// Last `tail_lines` lines of the task's latest session log, UNREDACTED (the
    /// broker redacts). Must read a bounded amount of the file.
    fn log_tail(&self, _project: &Path, _id: &str, _tail_lines: usize) -> Result<SubtaskLog, String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }

    /// Liveness from the sandbox primitive (`run_live` left `None`). Every probe
    /// must be bounded.
    fn liveness(&self, _project: &Path, _id: &str) -> Result<SubtaskLiveness, String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }

    /// Tear down the task's box (bounded) and mark it `failed`, recording
    /// `reason`. Refuses a task that already settled.
    fn cancel(&self, _project: &Path, _id: &str, _reason: &str) -> Result<CancelOutcome, String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }
    /// Open a question for the user on task `id` (must be running): record it,
    /// set the task `needs_user`, notify, and mark the request pending until
    /// `deadline_secs` from now.
    fn ask_user(&self, _project: &Path, _id: &str, _question: &str, _deadline_secs: u64) -> Result<(), String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }

    /// The answer, once the user has resumed the task; `None` while it is still
    /// waiting. Must not block.
    fn user_answer(&self, _project: &Path, _id: &str) -> Result<Option<String>, String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }

    /// Close the pending request. Without an answer (timeout, error) the task
    /// goes back to `running`, since its agent carries on.
    fn end_user_request(&self, _project: &Path, _id: &str, _answered: bool) {}
}

/// Default [`SubtaskHost`]: nothing wired.
struct NoSubtaskHost;

impl SubtaskHost for NoSubtaskHost {}

/// Host-side seam the task control-plane tools read/write through. The
/// broker never touches `~/.varda` itself — it calls this trait, and the run
/// path injects a concrete impl (`main::VardaTaskControlPlane`) that wraps
/// the `task::` helpers. Every method is scoped by the CALLER'S OWN
/// `project_path`, which the broker resolves itself from how it was wired
/// (never attacker-supplied) — see [`SpawnBroker::with_task_control_plane`].
pub trait TaskControlPlane: Send + Sync {
    /// The tasks belonging to `project_path`, optionally filtered by status.
    fn list_tasks(&self, project_path: &Path, status: Option<TaskStatus>) -> Vec<TaskListEntry>;
    /// One task by id, scoped to `project_path`. `None` if `id` does not
    /// belong to that project (including a real id from ANOTHER project —
    /// this is how cross-project reads are refused).
    fn get_task(&self, project_path: &Path, id: u64) -> Option<TaskDetail>;
    /// Write a new status for `id`, scoped to `project_path`. Callers MUST
    /// have already validated the transition (see
    /// [`validate_self_status_transition`]) — this is the low-level write,
    /// not a gate. `Err` carries a human-readable reason (e.g. unknown id).
    fn set_task_status(&self, project_path: &Path, id: u64, status: TaskStatus) -> Result<(), String>;
    /// Mint a NEW task in `project_path`, WITHOUT launching it (task #717).
    /// `status` is the initial status to write — callers MUST have already
    /// validated it is `Backlog` or `Ready` (see [`SpawnBroker::create_task`]);
    /// this is the low-level write, not a gate. `Err` carries a
    /// human-readable reason.
    fn create_task(
        &self,
        project_path: &Path,
        title: &str,
        body: Option<&str>,
        assignee: Option<&str>,
        sandbox: Option<&str>,
        status: TaskStatus,
    ) -> Result<CreatedTask, String>;
    /// Apply `update` to task `id` in `project_path`, writing DEFINITION-owned
    /// fields and the body addendum through to the repo definition (task
    /// #1579). Callers MUST have already authorized the caller and checked the
    /// orchestration policy (see [`SpawnBroker::update_task`]); implementations
    /// still enforce what only the host knows (headless-capable agent, a
    /// configured and centrally declared sandbox, not running). Default:
    /// unavailable.
    fn update_task(
        &self,
        _project_path: &Path,
        _id: u64,
        _update: &TaskUpdate,
    ) -> Result<UpdatedTask, String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }
}

/// Default control-plane seam: no host wiring. Used until the run path
/// injects a real impl via [`SpawnBroker::with_task_control_plane`], mirroring
/// [`NoSubtaskResults`].
struct NoTaskControlPlane;

impl TaskControlPlane for NoTaskControlPlane {
    fn list_tasks(&self, _project_path: &Path, _status: Option<TaskStatus>) -> Vec<TaskListEntry> {
        Vec::new()
    }
    fn get_task(&self, _project_path: &Path, _id: u64) -> Option<TaskDetail> {
        None
    }
    fn set_task_status(&self, _project_path: &Path, _id: u64, _status: TaskStatus) -> Result<(), String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }
    fn create_task(
        &self,
        _project_path: &Path,
        _title: &str,
        _body: Option<&str>,
        _assignee: Option<&str>,
        _sandbox: Option<&str>,
        _status: TaskStatus,
    ) -> Result<CreatedTask, String> {
        Err(RESULTS_UNAVAILABLE.to_owned())
    }
}

/// Validate a `set_task_status` request BEFORE it reaches the control-plane
/// write. Two rules, both hard (never a silent no-op):
///
/// 1. Guests may only land on a TERMINAL self-report status: `done`,
///    `needs_user`, or `failed`. `backlog`/`ready`/`running`/`review` are
///    host-managed transitions a guest may never assert.
/// 2. The task must currently be `running`. In particular `review -> done`
///    is a human review gate: forbidden here rather than allowed-with-a-flag,
///    so a self-marked completion can never be confused with a reviewed one
///    (task #640's chosen option — simpler than threading an
///    "agent-asserted" bit through the frontmatter/CLI for the same
///    guarantee: a guest simply cannot move a task out of `review`).
fn validate_self_status_transition(current: TaskStatus, requested: TaskStatus) -> Result<(), String> {
    if !matches!(
        requested,
        TaskStatus::Done | TaskStatus::NeedsUser | TaskStatus::Failed
    ) {
        return Err(format!(
            "set_task_status denied: guests may only set 'done', 'needs_user', or 'failed' (not '{}')",
            requested.as_str()
        ));
    }
    match current {
        TaskStatus::Running => Ok(()),
        TaskStatus::Review => Err(
            "set_task_status denied: task is in 'review' — review -> done is a human-only gate \
             and cannot be self-asserted by a guest agent"
                .to_owned(),
        ),
        other => Err(format!(
            "set_task_status denied: task is '{}', not 'running' — set_task_status only closes \
             out an in-flight run",
            other.as_str()
        )),
    }
}

/// The host-side seam that actually launches an AUTHORIZED subtask in its own
/// sibling sandbox. The broker calls this ONLY after
/// [`SpawnLedger::authorize_and_record`] has succeeded, passing the assigned
/// child depth. Implementations reuse the normal run path; they MUST NOT nest
/// inside the caller's sandbox (invariant 3).
pub trait SubtaskLauncher {
    /// Run an EXISTING task (identified by `task_id`) in its own sibling sandbox —
    /// the `run_subtask` path. No task doc is created (that is `create_task`'s
    /// job); the host resolves the id to its existing task, RE-VALIDATES that
    /// task's own placement (route/agent/sandbox) through normal route resolution
    /// (the id is caller-supplied and never trusted), and normalizes its status so any prior state is runnable without a separate
    /// "prepare the task" tool. Implementations MUST refuse to re-run a task that
    /// is already executing in-process (a live [`JoinHandle`]) so a second run can
    /// never orphan the first. `grant` carries the authorized child depth so
    /// lineage is recorded identically to a fresh spawn. Returns the task id.
    fn run_existing(
        &mut self,
        task_id: &str,
        grant: &SpawnGrant,
    ) -> anyhow::Result<SubtaskId>;
}

/// Why a `run_subtask` call failed, distinguishing a policy denial (a hard
/// [`SpawnDenied`], surfaced verbatim to the master) from an unknown-lineage
/// spoof attempt and a host-side launch failure.
#[derive(Debug)]
pub enum BrokerError {
    /// The policy engine rejected the spawn. Surfaced to the caller unchanged.
    Denied(SpawnDenied),
    /// The calling task id is not in the lineage registry — it was never spawned
    /// through this broker, so its depth is unknown and it may not spawn. Closes
    /// the "claim a shallow depth to dodge the recursion cap" spoof: the caller
    /// never supplies its own depth, the broker looks it up.
    UnknownParent(SubtaskId),
    /// The policy allowed the spawn but the host failed to launch the sibling box.
    /// The ledger is rolled back so the failed attempt does not consume budget.
    Launch(String),
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BrokerError::Denied(d) => write!(f, "{d}"),
            BrokerError::UnknownParent(id) => write!(
                f,
                "spawn denied: caller '{id}' was not spawned through this broker (unknown lineage)"
            ),
            BrokerError::Launch(msg) => write!(f, "subtask launch failed: {msg}"),
        }
    }
}

impl std::error::Error for BrokerError {}

#[derive(Debug, Default)]
struct SpawnTreeState {
    ledger: SpawnLedger,
    /// Task id → depth in the tree. The root master is registered at depth 0 (or
    /// at its inherited depth for a spawned subtask run); each accepted child is
    /// registered at its granted depth so future brokers resolve depth correctly.
    depths: BTreeMap<SubtaskId, u32>,
    /// Child task id → id of the parent that spawned it. Populated alongside
    /// `depths` on every accepted launch; consulted by `release_fanout` so a
    /// child observed terminal via `await_subtask`/`await_subtasks` frees its
    /// slot against the RIGHT parent's fan-out tally (#716).
    child_parent: BTreeMap<SubtaskId, SubtaskId>,
    /// Child task ids whose fan-out slot has already been released because they
    /// were observed terminal at least once. Guards `release_fanout` so a
    /// repeated `await_subtask` on an already-settled child never double-frees
    /// the same slot.
    released: BTreeSet<SubtaskId>,
    /// Detached child runs still owned by this root orchestration run. The run
    /// path drains these on normal completion before tearing down the broker
    /// socket, or aborts them when the parent run itself errors/cancels.
    handles: BTreeMap<SubtaskId, JoinHandle<()>>,
}

/// Shared spawn tree state for one root orchestration run. Clone and pass this
/// handle to every descendant broker so `max_depth`, `max_fanout`, and
/// `global_child_budget` compose across generations.
#[derive(Debug, Clone, Default)]
pub struct SharedSpawnState(Arc<Mutex<SpawnTreeState>>);

impl SharedSpawnState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_handle(&self, id: SubtaskId, handle: JoinHandle<()>) {
        self.0
            .lock()
            .expect("spawn state mutex poisoned")
            .handles
            .insert(id, handle);
    }

    pub fn drain_handles(&self) -> Vec<(SubtaskId, JoinHandle<()>)> {
        std::mem::take(&mut self.0.lock().expect("spawn state mutex poisoned").handles)
            .into_iter()
            .collect()
    }

    /// Whether a LIVE (not-yet-finished) detached run exists for `id` in this root
    /// run. The `run_subtask` path consults this to refuse re-running a task that
    /// is currently executing in-process, which would clobber its [`JoinHandle`]
    /// and orphan the running child. A finished-but-undrained handle is NOT live:
    /// a completed or crashed prior run may be safely re-run.
    pub fn has_live_handle(&self, id: &str) -> bool {
        self.0
            .lock()
            .expect("spawn state mutex poisoned")
            .handles
            .get(id)
            .is_some_and(|handle| !handle.is_finished())
    }

    /// Whether `id` is the ROOT of this spawn tree: registered by a broker
    /// (`depths`) but never launched as anyone's child (`child_parent`). That is
    /// the orchestrator session that owns the broker (the resident). It is never
    /// in `handles` — it is not a detached child — so `has_live_handle` alone
    /// would let `run_subtask` "re-run" it and rewrite its own task state (#1623).
    pub fn is_tree_root(&self, id: &str) -> bool {
        let state = self.0.lock().expect("spawn state mutex poisoned");
        state.depths.contains_key(id) && !state.child_parent.contains_key(id)
    }

    /// Register `id` as a broker root at `depth` (what
    /// [`SpawnBroker::with_shared_state`] does for the run that owns the broker).
    pub fn register_root(&self, id: impl Into<SubtaskId>, depth: u32) {
        self.0
            .lock()
            .expect("spawn state mutex poisoned")
            .depths
            .insert(id.into(), depth);
    }

    /// Whether this root run owns a detached run for `id` at all (live or not).
    pub fn has_handle(&self, id: &str) -> bool {
        self.0
            .lock()
            .expect("spawn state mutex poisoned")
            .handles
            .contains_key(id)
    }

    /// Abort this root run's in-flight detached run of `id`. Returns whether a
    /// live run was aborted. The handle stays registered so the run path still
    /// drains it.
    pub fn abort_handle(&self, id: &str) -> bool {
        let state = self.0.lock().expect("spawn state mutex poisoned");
        match state.handles.get(id) {
            Some(handle) if !handle.is_finished() => {
                handle.abort();
                true
            }
            _ => false,
        }
    }

    #[cfg(test)]
    pub fn handle_count(&self) -> usize {
        self.0
            .lock()
            .expect("spawn state mutex poisoned")
            .handles
            .len()
    }
}

/// The live broker: policy + shared ledger/lineage registry + a host launcher.
/// All brokers for one root run share [`SharedSpawnState`], so the lineage map is
/// the real spawn tree the `max_depth` cap is enforced against.
pub struct SpawnBroker<L: SubtaskLauncher> {
    policy: OrchestrationPolicy,
    state: SharedSpawnState,
    launcher: Mutex<L>,
    /// Collect-side seam (id → status/recap). Defaults to [`NoSubtaskResults`];
    /// the run path swaps in a real impl via [`SpawnBroker::with_results`].
    results: Box<dyn SubtaskResults>,
    /// How often `await_subtask*` re-reads a child's status while blocking.
    poll_interval: Duration,
    /// Absolute ceiling on one `await_subtask*` call before it times out.
    max_wait: Duration,
    /// Launcher-side registry of isolated worker checkouts (subtask id →
    /// worktree/branch). Populated as the launcher creates worktrees; read by
    /// `integrate_subtasks` to run the host-side merge-back. Empty until wired.
    worker_registry: WorkerRegistry,
    /// The resident's own integration worktree — its mounted workspace root.
    /// `integrate_subtasks` commits + merges each worker branch onto the branch
    /// checked out here. `None` disables merge-back (the tool reports unavailable),
    /// keeping the resident purely advisory until the run path wires it.
    integration_worktree: Option<PathBuf>,
    /// Task control-plane seam (task #640). Defaults to [`NoTaskControlPlane`];
    /// the run path swaps in a real impl via
    /// [`SpawnBroker::with_task_control_plane`].
    task_control_plane: Box<dyn TaskControlPlane>,
    /// The CALLER'S OWN project, scoping every `list_tasks`/`get_task`/
    /// `set_task_status` call. `None` until wired — the tools then behave as
    /// unavailable rather than reading/writing an arbitrary project.
    task_control_plane_project: Option<PathBuf>,
    /// Host tools acting on one subtask (task #1580+). Defaults to
    /// [`NoSubtaskHost`]; wired via [`SpawnBroker::with_subtask_host`].
    subtask_host: Box<dyn SubtaskHost>,
}

impl<L: SubtaskLauncher> SpawnBroker<L> {
    /// Create a broker for a root run. `root_id` is the master task id; it is
    /// registered at depth 0 so its spawns land at depth 1.
    #[cfg(test)]
    pub fn new(policy: OrchestrationPolicy, root_id: impl Into<SubtaskId>, launcher: L) -> Self {
        Self::with_shared_state(policy, root_id, 0, SharedSpawnState::new(), launcher)
    }

    /// Create a broker for a descendant run, sharing the root run's ledger and
    /// lineage state. `root_depth` must be the depth granted by the parent broker.
    pub fn with_shared_state(
        policy: OrchestrationPolicy,
        root_id: impl Into<SubtaskId>,
        root_depth: u32,
        state: SharedSpawnState,
        launcher: L,
    ) -> Self {
        state.register_root(root_id, root_depth);
        Self {
            policy,
            state,
            launcher: Mutex::new(launcher),
            results: Box::new(NoSubtaskResults),
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_wait: DEFAULT_MAX_WAIT,
            worker_registry: WorkerRegistry::new(),
            integration_worktree: None,
            task_control_plane: Box::new(NoTaskControlPlane),
            task_control_plane_project: None,
            subtask_host: Box::new(NoSubtaskHost),
        }
    }

    /// Wire the merge-back capability: the launcher-side [`WorkerRegistry`] the
    /// tool harvests worktrees from, and the resident's `integration_worktree`
    /// (its mounted workspace) each worker branch is merged onto. Until this is
    /// called, `integrate_subtasks` reports "not available on this channel".
    /// Builder style, mirroring [`with_results`](Self::with_results).
    pub fn with_integration(
        mut self,
        worker_registry: WorkerRegistry,
        integration_worktree: PathBuf,
    ) -> Self {
        self.worker_registry = worker_registry;
        self.integration_worktree = Some(integration_worktree);
        self
    }

    /// Wire the task control-plane capability (task #640): the host-side
    /// [`TaskControlPlane`] impl plus the CALLER'S OWN `project_path`, which
    /// scopes every `list_tasks`/`get_task`/`set_task_status` call. Until this
    /// is called those tools report "not available on this channel". Builder
    /// style, mirroring [`with_results`](Self::with_results).
    pub fn with_task_control_plane(
        mut self,
        control_plane: impl TaskControlPlane + 'static,
        project_path: PathBuf,
    ) -> Self {
        self.task_control_plane = Box::new(control_plane);
        self.task_control_plane_project = Some(project_path);
        self
    }

    /// Wire the host tools that act on one subtask ([`SubtaskHost`]). They are
    /// scoped to the project set by
    /// [`with_task_control_plane`](Self::with_task_control_plane) and report
    /// unavailable without it. Builder style.
    pub fn with_subtask_host(mut self, host: impl SubtaskHost + 'static) -> Self {
        self.subtask_host = Box::new(host);
        self
    }

    /// Inject the collect-side [`SubtaskResults`] seam. Consumes and returns the
    /// broker (builder style) so wiring reads
    /// `SpawnBroker::with_shared_state(..).with_results(host_impl)`. Until this is
    /// called the broker uses [`NoSubtaskResults`] and the read-back tools report
    /// "not available on this channel".
    pub fn with_results(mut self, results: impl SubtaskResults + 'static) -> Self {
        self.results = Box::new(results);
        self
    }

    /// Override the blocking poll cadence and absolute timeout for
    /// `await_subtask*`. Builder style; used by tests to keep the never-terminal
    /// bound check fast, and available to the run path to cap by a caller's
    /// `max_seconds` when desired.
    #[cfg(test)]
    pub fn with_poll_timing(mut self, poll_interval: Duration, max_wait: Duration) -> Self {
        self.poll_interval = poll_interval;
        self.max_wait = max_wait;
        self
    }

    /// Total subtasks spawned so far this run (for observability/tests).
    #[cfg(test)]
    pub fn global_spawned(&self) -> u32 {
        self.state
            .0
            .lock()
            .expect("spawn state mutex poisoned")
            .ledger
            .global_spawned()
    }

    /// How many of `parent`'s children are currently live (recorded but not yet
    /// observed terminal) — for observability/tests.
    #[cfg(test)]
    pub fn children_of(&self, parent: &str) -> u32 {
        self.state
            .0
            .lock()
            .expect("spawn state mutex poisoned")
            .ledger
            .children_of(parent)
    }

    /// Depth of a known task, or `None` if it was never registered.
    #[cfg(test)]
    pub fn depth_of(&self, id: &str) -> Option<u32> {
        self.state
            .0
            .lock()
            .expect("spawn state mutex poisoned")
            .depths
            .get(id)
            .copied()
    }

    /// Handle one `run_subtask` request from `parent_id`: run an EXISTING task
    /// (chosen by `task_id`) in its own sibling sandbox, instead of minting a fresh
    /// task from a brief. This is the anti-duplication path — a master that already
    /// planned a task runs it directly rather than re-describing it into a second
    /// doc. Lineage + depth/fan-out/budget are enforced HERE (via
    /// [`gated_launch`]) because this is the call that consumes a slot;
    /// `create_task` consumes none. The launcher re-validates the existing task's own
    /// route/agent/sandbox (the definitive placement enforcement) and normalizes
    /// its status, so any prior state is runnable with no separate "prepare" tool.
    pub fn run_subtask(
        &self,
        parent_id: &str,
        task_id: &str,
    ) -> Result<SubtaskId, BrokerError> {
        // The structural gate needs no requested placement: the launcher re-resolves
        // and re-validates the existing task's own route/agent/sandbox (route
        // resolution is the definitive placement enforcement).
        // Depth, fan-out and budget are all the ledger reads from the request here.
        let req = SpawnRequest {
            route: None,
            agent: None,
            sandbox: None,
            approved: false,
        };
        self.gated_launch(parent_id, &req, |grant| {
            self.launcher
                .lock()
                .expect("subtask launcher mutex poisoned")
                .run_existing(task_id, grant)
        })
    }

    /// The launch gate behind `run_subtask`: resolve the caller's depth (lineage guard — the caller never supplies its own
    /// depth), run the SAME [`SpawnLedger::authorize_and_record`] structural gate,
    /// then invoke `launch` to actually start the child. On a launch failure the
    /// ledger reservation is rolled back so a failed attempt never permanently
    /// consumes fan-out / global budget.
    fn gated_launch(
        &self,
        parent_id: &str,
        req: &SpawnRequest,
        launch: impl FnOnce(&SpawnGrant) -> anyhow::Result<SubtaskId>,
    ) -> Result<SubtaskId, BrokerError> {
        let grant = {
            let mut state = self.state.0.lock().expect("spawn state mutex poisoned");
            let parent_depth = state
                .depths
                .get(parent_id)
                .copied()
                .ok_or_else(|| BrokerError::UnknownParent(parent_id.to_owned()))?;
            let ctx = SpawnContext {
                parent_id: parent_id.to_owned(),
                parent_depth,
            };
            state
                .ledger
                .authorize_and_record(&self.policy, &ctx, req)
                .map_err(BrokerError::Denied)?
        };

        match launch(&grant) {
            Ok(child_id) => {
                let mut state = self.state.0.lock().expect("spawn state mutex poisoned");
                state.depths.insert(child_id.clone(), grant.child_depth);
                state
                    .child_parent
                    .insert(child_id.clone(), parent_id.to_owned());
                Ok(child_id)
            }
            Err(e) => {
                // The host failed to launch: undo the ledger record so the failed
                // attempt does not consume fan-out / global budget.
                self.state
                    .0
                    .lock()
                    .expect("spawn state mutex poisoned")
                    .ledger
                    .unrecord(parent_id);
                Err(BrokerError::Launch(e.to_string()))
            }
        }
    }

    /// Block until `id` reaches a terminal status, polling the injected
    /// [`SubtaskResults`] every [`Self::poll_interval`]. Returns the terminal
    /// status, or `None` if the [`Self::max_wait`] ceiling elapses first (a wedged
    /// child) or no collect channel is wired. Never blocks past the cap. An
    /// unwired provider short-circuits at once (no polling) — callers translate
    /// that `None` into the [`RESULTS_UNAVAILABLE`] error via `is_available`.
    fn await_subtask(&self, id: &str) -> AwaitOutcome<TaskStatus> {
        if !self.results.is_available() {
            return AwaitOutcome::Unresolved(RESULTS_UNAVAILABLE.to_owned());
        }
        let start = Instant::now();
        loop {
            match self.results.status(id) {
                SubtaskStatus::Found(status) if is_terminal(status) => {
                    self.release_fanout(id);
                    return AwaitOutcome::Ready(status);
                }
                SubtaskStatus::Found(_) => {}
                // A resolution failure is never "still running" — surface it at
                // once rather than polling a dead id to `max_wait` (#653).
                SubtaskStatus::Unresolved(reason) => return AwaitOutcome::Unresolved(reason),
            }
            if start.elapsed() >= self.max_wait {
                return AwaitOutcome::TimedOut;
            }
            std::thread::sleep(self.poll_interval);
        }
    }

    /// Free `id`'s fan-out slot against its recorded parent, exactly once. Called
    /// by `await_subtask`/`await_subtasks` the first time `id` is observed
    /// terminal, so `max_fanout` bounds CONCURRENT children rather than a
    /// lifetime tally (#716) — a parent whose prior children have all settled can
    /// spawn a fresh full wave. Idempotent: a repeated await on an already-settled
    /// child is a no-op here (guarded by `state.released`).
    fn release_fanout(&self, id: &str) {
        let mut state = self.state.0.lock().expect("spawn state mutex poisoned");
        if !state.released.insert(id.to_owned()) {
            return;
        }
        if let Some(parent) = state.child_parent.get(id).cloned() {
            state.ledger.release(&parent);
        }
    }

    /// Block until EVERY id reaches a terminal status; return `(id, status)` for
    /// each once all are settled. This is the wave primitive. Mirrors
    /// [`Self::await_subtask`]'s three-way outcome: a single unresolved id fails
    /// the whole wave immediately rather than polling every other id to the
    /// ceiling behind it.
    fn await_subtasks(&self, ids: &[String]) -> AwaitOutcome<Vec<(String, TaskStatus)>> {
        if !self.results.is_available() {
            return AwaitOutcome::Unresolved(RESULTS_UNAVAILABLE.to_owned());
        }
        let start = Instant::now();
        loop {
            let mut settled = Vec::with_capacity(ids.len());
            for id in ids {
                match self.results.status(id) {
                    SubtaskStatus::Found(status) if is_terminal(status) => {
                        self.release_fanout(id);
                        settled.push((id.clone(), status));
                    }
                    SubtaskStatus::Found(_) => {}
                    SubtaskStatus::Unresolved(reason) => {
                        return AwaitOutcome::Unresolved(format!("subtask '{id}': {reason}"));
                    }
                }
            }
            if settled.len() == ids.len() {
                return AwaitOutcome::Ready(settled);
            }
            if start.elapsed() >= self.max_wait {
                return AwaitOutcome::TimedOut;
            }
            std::thread::sleep(self.poll_interval);
        }
    }

    /// Harvest a finished subtask's result: its status plus the files-touched /
    /// blocked-commands parsed from its recap (mirroring `runner::run_task`) and
    /// the raw recap text. `None` if the child is unknown or has produced no recap
    /// yet. This never blocks — the master is expected to `await_subtask` first.
    fn subtask_result(&self, id: &str) -> Option<Value> {
        let recap = redact_secrets(&self.results.recap(id)?);
        let files_touched: Vec<String> = parse_files_touched(&recap)
            .into_iter()
            .map(|p| p.display().to_string())
            .collect();
        let blocked_commands = parse_blocked_commands(&recap);
        let status = match self.results.status(id) {
            SubtaskStatus::Found(status) => Some(status.as_str()),
            SubtaskStatus::Unresolved(_) => None,
        };
        Some(json!({
            "subtask_id": id,
            "status": status,
            "files_touched": files_touched,
            "blocked_commands": blocked_commands,
            "recap": recap,
        }))
    }

    /// Host-side merge-back (WORKFLOW.md step 5): for each finished subtask id,
    /// harvest its isolated [`WorkerCheckout`] from the launcher registry, parse
    /// its `files_touched` HOST-side from the recap (structured fields only —
    /// never the recap text, G4), and run [`git::integrate_worker_branches`]
    /// against the resident's `integration_worktree`. Returns per-worker
    /// `{subtask_id, branch, committed, clean, conflicted_files,
    /// dependency_manifests}` so the resident routes conflicts to a resolver and
    /// surfaces the G5 flag. Never resolves, never pushes (G2/G3).
    ///
    /// A subtask absent from the registry ran WITHOUT isolation (non-git mother →
    /// shared-mount degrade); it is reported as `skipped` so the resident knows no
    /// branch was integrated for it. This never blocks — the master `await`s
    /// first.
    ///
    /// CLEANUP OWNERSHIP: this tool does
    /// NOT remove worktrees or delete `wip/<slug>` branches. Deleting a branch at
    /// integration time would destroy the very reviewable unit the isolation
    /// exists to produce — the resident routes conflicts to a resolver and the
    /// human reviews per-branch diffs AFTER merge-back. So the checkout and its
    /// branch outlive integration; teardown belongs to the run-path lifecycle
    /// (after cross-review / at root-run completion), reusing
    /// [`git::remove_worker_worktree`] with `delete_branch = true` only once the
    /// branch is no longer needed for review. Root-run teardown deletes every
    /// registered checkout once all spawned workers have joined on a SUCCESSFUL
    /// root run. On a failed root run, workers are aborted and checkouts are
    /// deliberately left in place — un-integrated work is exactly what a human
    /// needs to recover after an infra-level failure, so cleanup does not run on
    /// that path. Worker branches live only in the independent clones, so
    /// deleting each clone also deletes its `wip/` branch. The registry
    /// therefore keeps each entry for the whole root run rather than draining
    /// it here.
    fn integrate_subtasks(&self, ids: &[String]) -> anyhow::Result<Value> {
        let integration_worktree = self
            .integration_worktree
            .as_ref()
            .expect("integrate_subtasks called without an integration worktree wired");

        // Harvest structured inputs ONLY (G4): the launcher-recorded checkout and
        // the recap-parsed files_touched. The recap TEXT never crosses into the
        // merge. A subtask with no recorded checkout is skipped (shared-mount).
        let mut harvested: Vec<(String, WorkerHarvest)> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        for id in ids {
            let Some(checkout) = self.worker_registry.get(id) else {
                skipped.push(id.clone());
                continue;
            };
            let files_touched: Vec<PathBuf> = self
                .results
                .recap(id)
                .map(|recap| parse_files_touched(&recap))
                .unwrap_or_default();
            harvested.push((
                id.clone(),
                WorkerHarvest {
                    checkout,
                    files_touched,
                },
            ));
        }

        let workers: Vec<WorkerHarvest> = harvested.iter().map(|(_, w)| w.clone()).collect();
        let integrations =
            git::integrate_worker_branches(integration_worktree, &workers, "merge worker")?;

        let mut results = Vec::with_capacity(integrations.len() + skipped.len());
        for ((id, _), integration) in harvested.iter().zip(integrations.iter()) {
            let (clean, conflicted_files) = match &integration.merge {
                Some(outcome) => (
                    Some(outcome.clean),
                    outcome.conflicted_files.clone(),
                ),
                None => (None, Vec::new()),
            };
            let manifests: Vec<String> = integration
                .dependency_manifests
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            results.push(json!({
                "subtask_id": id,
                "branch": integration.branch,
                "committed": integration.commit_outcome.has_commit(),
                "clean": clean,
                "conflicted_files": conflicted_files,
                "dependency_manifests": manifests,
            }));
        }
        for id in skipped {
            results.push(json!({
                "subtask_id": id,
                "skipped": true,
                "reason": "no isolated worktree recorded (ran on the shared mount)",
            }));
        }
        Ok(json!({ "integrations": results }))
    }

    /// `list_tasks`: the caller's OWN project's tasks, optionally filtered by
    /// status. Empty (never an error) when the control plane is unwired or
    /// the project is empty — `list_tasks` is advisory, unlike the write
    /// path, so there is nothing to refuse here.
    fn list_tasks(&self, status: Option<TaskStatus>) -> Vec<TaskListEntry> {
        let Some(project) = &self.task_control_plane_project else {
            return Vec::new();
        };
        self.task_control_plane.list_tasks(project, status)
    }

    /// `get_task`: one task by id, scoped to the caller's OWN project. `None`
    /// both when the control plane is unwired AND when `id` belongs to a
    /// different project — the caller cannot distinguish "doesn't exist" from
    /// "not yours", which is the point (no project-existence oracle).
    fn get_task(&self, id: u64) -> Option<TaskDetail> {
        let project = self.task_control_plane_project.as_ref()?;
        self.task_control_plane.get_task(project, id)
    }

    /// `set_task_status`: the write side that closes the status-drift loop.
    /// Two structural gates run BEFORE the control-plane write, both hard
    /// errors (never a silent no-op):
    ///
    /// 1. Role-scoped (task #687) — `parent_id` (the id of the task that owns
    ///    this broker channel; host-known, never attacker-supplied) must
    ///    either equal `id` (self-close, always allowed), or `parent_id` must
    ///    be the ROOT/orchestrator of this broker's spawn tree — registered
    ///    at depth 0 in [`SpawnTreeState::depths`] (see
    ///    [`SpawnBroker::with_shared_state`]) — in which case it may settle
    ///    ANY task id within the single project this broker is scoped to
    ///    (`task_control_plane_project` already scopes the whole
    ///    list_tasks/get_task/set_task_status surface to one project, so no
    ///    additional project check is needed here). An ordinary spawned
    ///    worker (depth >= 1) stays self-only — it may not settle a
    ///    sibling's or unrelated task's status even if it has spawned
    ///    subtasks of its own; role, not lineage, gates the broad grant. See
    ///    [`Self::caller_may_settle`].
    /// 2. [`validate_self_status_transition`] — target must be a terminal
    ///    self-report status and the task must currently be `running`.
    ///    `review -> done` stays refused for everyone, including the root.
    fn set_task_status(&self, parent_id: &str, id: u64, status: TaskStatus) -> Result<(), String> {
        let project = self
            .task_control_plane_project
            .as_ref()
            .ok_or_else(|| RESULTS_UNAVAILABLE.to_owned())?;
        if !self.caller_may_settle(parent_id, id) {
            return Err(format!(
                "set_task_status denied: caller '{parent_id}' may only set the status of its own \
                 task, or (if it is the root/orchestrator) any task in its project, not '{id}'"
            ));
        }
        let current = self
            .task_control_plane
            .get_task(project, id)
            .ok_or_else(|| format!("set_task_status denied: task '{id}' not found in this project"))?;
        let current_status: TaskStatus = current.status.parse().map_err(|_| {
            format!(
                "set_task_status denied: task '{id}' has an unrecognized status '{}'",
                current.status
            )
        })?;
        validate_self_status_transition(current_status, status)?;
        self.task_control_plane.set_task_status(project, id, status)
    }

    /// `create_task`: mint a NEW task on the caller's OWN project board
    /// WITHOUT launching it (task #717) — the missing "file this for later"
    /// primitive. Unlike `run_subtask`, nothing is launched
    /// here, so it consumes no fan-out and no child budget. Two gates, both
    /// structural:
    ///
    /// 1. Always scoped to `task_control_plane_project` — the CALLER'S OWN
    ///    project, resolved host-side and never attacker-supplied. There is
    ///    no `project` argument on the tool surface at all, so a guest
    ///    cannot even ASK to file into another project.
    /// 2. `status` must be `Backlog` or `Ready` — never a terminal status
    ///    and never `Running`, so a guest can never fabricate a task that
    ///    LOOKS already finished, blocked, or in flight.
    fn create_task(
        &self,
        title: &str,
        body: Option<&str>,
        assignee: Option<&str>,
        sandbox: Option<&str>,
        status: TaskStatus,
    ) -> Result<CreatedTask, String> {
        let project = self
            .task_control_plane_project
            .as_ref()
            .ok_or_else(|| RESULTS_UNAVAILABLE.to_owned())?;
        if !matches!(status, TaskStatus::Backlog | TaskStatus::Ready) {
            return Err(format!(
                "create_task denied: status must be 'backlog' or 'ready' (not '{}') — a guest \
                 may not file a task that already looks finished or in flight",
                status.as_str()
            ));
        }
        self.task_control_plane
            .create_task(project, title, body, assignee, sandbox, status)
    }

    /// `update_task` (task #1579): re-pin, re-bound, or extend the brief of a
    /// task. Gates, all hard errors:
    ///
    /// 1. Lineage — the caller must be the ROOT of this spawn tree (then any task
    ///    in its project, which the control plane scopes), or `id` must be one of
    ///    the caller's own descendants. A worker cannot re-pin itself or a
    ///    sibling.
    /// 2. Policy — a requested assignee/sandbox must pass the SAME
    ///    `allow_*`/`deny_*` lists a spawn does, so the resident can never move a
    ///    task to `local` (denied by default) or any sandbox the operator denied.
    /// 3. Host — the control plane re-checks the agent is headless-capable, the
    ///    sandbox is centrally declared (not from an untrusted fragment), and the
    ///    task is not running; it never records an operator secret grant.
    fn update_task(&self, parent_id: &str, id: u64, update: &TaskUpdate) -> Result<UpdatedTask, String> {
        let project = self
            .task_control_plane_project
            .as_ref()
            .ok_or_else(|| RESULTS_UNAVAILABLE.to_owned())?;
        if update.is_empty() {
            return Err("update_task: nothing to update".to_owned());
        }
        if !self.caller_may_manage(parent_id, &id.to_string()) {
            return Err(format!(
                "update_task denied: task '{id}' is not in caller '{parent_id}'s lineage \
                 (only the root/orchestrator may update any task in its project)"
            ));
        }
        if let Some(agent) = update.assignee.as_deref()
            && !list_allows(&self.policy.allow_agents, &self.policy.deny_agents, agent)
        {
            return Err(format!("update_task denied: {}", SpawnDenied::AgentNotAllowed {
                agent: agent.to_owned(),
            }));
        }
        if let Some(sandbox) = update.sandbox.as_deref()
            && !list_allows(&self.policy.allow_sandboxes, &self.policy.deny_sandboxes, sandbox)
        {
            return Err(format!("update_task denied: {}", SpawnDenied::SandboxNotAllowed {
                sandbox: sandbox.to_owned(),
            }));
        }
        if update
            .body_addendum
            .as_ref()
            .is_some_and(|text| text.len() > MAX_BODY_ADDENDUM_BYTES)
        {
            return Err(format!(
                "update_task denied: body_addendum exceeds {MAX_BODY_ADDENDUM_BYTES} bytes"
            ));
        }
        let own_task = parent_id.parse::<u64>().ok() == Some(id);
        // The caller's own brief only grows by appending if we let it: per-relaunch
        // decisions go in a replaceable section or `.varda/INBOX.md` (task #1633).
        if own_task && update.body_addendum.is_some() {
            return Err(
                "update_task denied: body_addendum may not extend your own brief; replace \
                 the `Current state` or `Current instructions` section with `section` instead"
                    .to_owned(),
            );
        }
        if let Some(section) = &update.section {
            if !(own_task && self.caller_is_root(parent_id)) {
                return Err(format!(
                    "update_task denied: `section` is allowed only on the caller's own resident \
                     task, not task '{id}'"
                ));
            }
            if section.heading.contains('\n')
                || crate::task::replaceable_section_base(&section.heading).is_none()
            {
                return Err(format!(
                    "update_task denied: section {:?} is not replaceable; only {} may be set \
                     (the standing brief is immutable from the box)",
                    section.heading,
                    crate::task::REPLACEABLE_SECTIONS.join(" / ")
                ));
            }
            if section.content.len() > MAX_SECTION_BYTES {
                return Err(format!(
                    "update_task denied: section content exceeds {MAX_SECTION_BYTES} bytes"
                ));
            }
            crate::task::validate_section_content(&section.content)
                .map_err(|reason| format!("update_task denied: {reason}"))?;
        }
        self.task_control_plane.update_task(project, id, update)
    }

    /// The caller's project plus the lineage gate shared by the host subtask
    /// tools: `Err` when unwired or when `id` is outside the caller's lineage.
    fn host_tool_scope(&self, tool: &str, parent_id: &str, id: &str) -> Result<&Path, String> {
        let project = self
            .task_control_plane_project
            .as_deref()
            .ok_or_else(|| RESULTS_UNAVAILABLE.to_owned())?;
        if !self.caller_may_manage(parent_id, id) {
            return Err(format!(
                "{tool} denied: task '{id}' is not in caller '{parent_id}'s lineage \
                 (only the root/orchestrator may act on any task in its project)"
            ));
        }
        Ok(project)
    }

    /// `verify_subtask` (task #1580): lineage-gated, then the host runs the
    /// route's `verify` commands in the subtask's checkout. `timeout` and
    /// `tail_lines` are clamped to their ceilings so no call can block past
    /// [`MAX_VERIFY_TIMEOUT`].
    fn verify_subtask(
        &self,
        parent_id: &str,
        id: &str,
        timeout: Option<Duration>,
        tail_lines: Option<usize>,
    ) -> Result<VerifyReport, String> {
        let project = self.host_tool_scope(VERIFY_SUBTASK_TOOL, parent_id, id)?;
        let timeout = timeout
            .unwrap_or(DEFAULT_VERIFY_TIMEOUT)
            .clamp(Duration::from_secs(1), MAX_VERIFY_TIMEOUT);
        let tail_lines = tail_lines.unwrap_or(DEFAULT_TAIL_LINES).clamp(1, MAX_TAIL_LINES);
        let mut report = self.subtask_host.verify(project, id, timeout, tail_lines)?;
        report.output_tail = redact_secrets(&report.output_tail);
        Ok(report)
    }

    /// `subtask_status` (task #1582): lineage-gated liveness from the sandbox
    /// primitive, plus whether this broker's in-process run is still in flight.
    fn subtask_status(&self, parent_id: &str, id: &str) -> Result<SubtaskLiveness, String> {
        let project = self.host_tool_scope(SUBTASK_STATUS_TOOL, parent_id, id)?;
        let mut liveness = self.subtask_host.liveness(project, id)?;
        liveness.run_live = self
            .state
            .has_handle(id)
            .then(|| self.state.has_live_handle(id));
        Ok(liveness)
    }

    /// `cancel_subtask` (task #1582). Stricter than the other host tools: only a
    /// caller's OWN descendants, never an arbitrary task in the project (that
    /// could be a human's interactive session), AND only while this broker has a
    /// live in-process run of it — a descendant that already settled and was later
    /// resumed by a human (or another resident) is not this broker's to tear down
    /// (#1611). Aborts the in-process run first (the abort propagates to the inner
    /// runner), then the host tears the box down and records the reason, refusing
    /// to clobber a status that settled meanwhile. The child's fan-out slot is
    /// released.
    fn cancel_subtask(&self, parent_id: &str, id: &str, reason: &str) -> Result<CancelOutcome, String> {
        let project = self
            .task_control_plane_project
            .as_deref()
            .ok_or_else(|| RESULTS_UNAVAILABLE.to_owned())?;
        if !self.is_descendant(parent_id, id) {
            return Err(format!(
                "cancel_subtask denied: task '{id}' is not a subtask spawned by caller '{parent_id}' \
                 (or by one of its descendants)"
            ));
        }
        let reason = reason.trim();
        if reason.is_empty() {
            return Err("cancel_subtask requires a non-empty `reason`".to_owned());
        }
        if reason.len() > MAX_CANCEL_REASON_BYTES {
            return Err(format!(
                "cancel_subtask: `reason` exceeds {MAX_CANCEL_REASON_BYTES} bytes"
            ));
        }
        // Only cancel a run THIS broker is actually executing. Lineage alone is
        // not enough: a descendant that settled and was later resumed by a human
        // (or another resident) still passes `is_descendant`, but its latest
        // session/box is no longer ours — tearing it down would kill someone
        // else's run (#1611). A live handle also guarantees the latest recorded
        // session is this broker's, since a second run cannot start while the
        // task is `running`.
        if !self.state.has_live_handle(id) {
            return Err(format!(
                "cancel_subtask: task '{id}' has no in-flight run in this broker; it may have \
                 already settled or be running outside this session (cancel only stops runs \
                 this broker launched)"
            ));
        }
        let run_aborted = self.state.abort_handle(id);
        let mut outcome = self.subtask_host.cancel(project, id, reason)?;
        outcome.run_aborted = run_aborted;
        self.release_fanout(id);
        Ok(outcome)
    }

    /// `request_user` (task #1583): ask the human about the caller's OWN task and
    /// block (polling every `poll_interval`) until they answer or `timeout`
    /// (clamped to [`MAX_REQUEST_USER_TIMEOUT`]) passes. A `task_id` naming any
    /// other task is refused: a caller can only pause itself.
    fn request_user(
        &self,
        parent_id: &str,
        task_id: Option<&str>,
        question: &str,
        timeout: Option<Duration>,
    ) -> Result<UserAnswer, String> {
        let project = self
            .task_control_plane_project
            .as_deref()
            .ok_or_else(|| RESULTS_UNAVAILABLE.to_owned())?;
        if let Some(task_id) = task_id
            && task_id != parent_id
        {
            return Err(format!(
                "request_user denied: caller '{parent_id}' may only ask about its own task, not '{task_id}'"
            ));
        }
        if parent_id.parse::<u64>().is_err() {
            return Err(format!("request_user: caller '{parent_id}' is not a numeric task id"));
        }
        let question = question.trim();
        if question.is_empty() {
            return Err("request_user requires a non-empty `question`".to_owned());
        }
        if question.len() > MAX_QUESTION_BYTES {
            return Err(format!("request_user: `question` exceeds {MAX_QUESTION_BYTES} bytes"));
        }
        let timeout = timeout
            .unwrap_or(DEFAULT_REQUEST_USER_TIMEOUT)
            .clamp(Duration::from_secs(1), MAX_REQUEST_USER_TIMEOUT);
        self.subtask_host
            .ask_user(project, parent_id, question, timeout.as_secs())?;
        let start = Instant::now();
        loop {
            match self.subtask_host.user_answer(project, parent_id) {
                Ok(Some(answer)) => {
                    self.subtask_host.end_user_request(project, parent_id, true);
                    return Ok(UserAnswer {
                        answered: true,
                        timed_out: false,
                        answer: Some(answer),
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    self.subtask_host.end_user_request(project, parent_id, false);
                    return Err(error);
                }
            }
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                self.subtask_host.end_user_request(project, parent_id, false);
                return Ok(UserAnswer {
                    answered: false,
                    timed_out: true,
                    answer: None,
                });
            }
            std::thread::sleep(self.poll_interval.min(timeout - elapsed));
        }
    }

    /// `subtask_log` (task #1581): lineage-gated tail of the subtask's latest
    /// session log, redacted with the same [`redact_secrets`] as recaps.
    fn subtask_log(
        &self,
        parent_id: &str,
        id: &str,
        tail_lines: Option<usize>,
    ) -> Result<SubtaskLog, String> {
        let project = self.host_tool_scope(SUBTASK_LOG_TOOL, parent_id, id)?;
        let tail_lines = tail_lines.unwrap_or(DEFAULT_TAIL_LINES).clamp(1, MAX_TAIL_LINES);
        let mut log = self.subtask_host.log_tail(project, id, tail_lines)?;
        log.tail = redact_secrets(&log.tail);
        Ok(log)
    }

    /// Whether `caller_id` is the ROOT of this broker's spawn tree (registered at
    /// depth 0 — the resident).
    fn caller_is_root(&self, caller_id: &str) -> bool {
        self.state
            .0
            .lock()
            .expect("spawn state mutex poisoned")
            .depths
            .get(caller_id)
            .is_some_and(|depth| *depth == 0)
    }

    /// Whether `target_id` descends from `caller_id` in the recorded spawn tree
    /// (child, grandchild, ...). Never true for `caller_id` itself. Bounded by the
    /// tree size, so a corrupted (cyclic) map cannot loop forever.
    fn is_descendant(&self, caller_id: &str, target_id: &str) -> bool {
        let state = self.state.0.lock().expect("spawn state mutex poisoned");
        let mut current = target_id;
        for _ in 0..=state.child_parent.len() {
            match state.child_parent.get(current) {
                Some(parent) if parent == caller_id => return true,
                Some(parent) => current = parent,
                None => return false,
            }
        }
        false
    }

    /// Lineage gate for the host-side subtask tools: the root may act on any task
    /// in its project (the control plane / host seam scopes it), anyone else only
    /// on its own descendants.
    fn caller_may_manage(&self, caller_id: &str, target_id: &str) -> bool {
        self.caller_is_root(caller_id) || self.is_descendant(caller_id, target_id)
    }

    /// Whether `caller_id` may settle `target_id`'s status: either the same
    /// id (self-close), or `caller_id` is the ROOT/orchestrator of this
    /// broker's spawn tree — registered at depth 0 in
    /// [`SpawnTreeState::depths`] — which may settle any task id within the
    /// single project this broker is scoped to (task #687, role-scoped: the
    /// resident is by construction the only depth-0/unspawned caller for a
    /// given project's broker).
    fn caller_may_settle(&self, caller_id: &str, target_id: u64) -> bool {
        caller_id.parse::<u64>().ok() == Some(target_id) || self.caller_is_root(caller_id)
    }

    /// The MCP `tools/list` manifest: the launch side (`run_subtask`), the
    /// collect-side read-backs (`await_subtask`,
    /// `await_subtasks`, `subtask_result`, `subtask_diff`), the integrate side
    /// (`integrate_subtasks`), and the task-board surface (`list_tasks`,
    /// `get_task`, `create_task`, `set_task_status`). Nothing else is
    /// advertised across the boundary.
    pub fn tool_manifest() -> Value {
        json!({
            "tools": [
                {
                    "name": RUN_SUBTASK_TOOL,
                    "description": "Request the host to run an EXISTING task (by id) in its own sibling sandbox. This is the only tool that launches work: to run something new, file it first with create_task, then run the returned id. Never re-describe an existing task into a new one — run it directly. Host-mediated and policy-gated (depth, fan-out and child budget are charged here); the task's own route/agent/sandbox are re-validated. A `backlog` task (filed, not released by a human) or a `done` task is refused; file your own new work with create_task(status=\"ready\"). Any other prior state is reset and runnable. Returns the task id or a denial reason.",
                    "inputSchema": {
                        "type": "object",
                        "required": ["task_id"],
                        "properties": {
                            "task_id": {"type": "string", "description": "Id of an existing task to run: ready, or a failed/needs_user/review/stale running one to re-run. Not backlog or done."}
                        }
                    }
                },
                {"name": AWAIT_SUBTASK_TOOL, "description": "Block until a spawned sub-task reaches a terminal status; returns {subtask_id, status}.", "inputSchema": {"type": "object", "required": ["subtask_id"], "properties": {"subtask_id": {"type": "string"}}}},
                {"name": AWAIT_SUBTASKS_TOOL, "description": "Block until ALL listed sub-tasks reach a terminal status; returns [{subtask_id, status}]. The wave primitive.", "inputSchema": {"type": "object", "required": ["subtask_ids"], "properties": {"subtask_ids": {"type": "array", "items": {"type": "string"}}}}},
                {"name": SUBTASK_RESULT_TOOL, "description": "Fetch a finished sub-task's result: {status, files_touched, blocked_commands, recap}.", "inputSchema": {"type": "object", "required": ["subtask_id"], "properties": {"subtask_id": {"type": "string"}}}},
                {"name": SUBTASK_DIFF_TOOL, "description": "Fetch the unified DIFF of a finished sub-task's working-tree changes (its actual code output), computed on the host. Use this to CROSS-REVIEW a worker: a reviewer cannot `git diff` the reviewed worker itself (its changes are uncommitted in an out-of-tree worktree that is never mounted into the reviewer's box), so get the diff here and hand it to the reviewer in the review brief. Empty string means no changes.", "inputSchema": {"type": "object", "required": ["subtask_id"], "properties": {"subtask_id": {"type": "string"}}}},
                {"name": INTEGRATE_SUBTASKS_TOOL, "description": "Merge a wave of finished sub-tasks' isolated worktree branches onto the integration workspace. Commits each worker's files_touched onto its wip/ branch host-side and 3-way merges it, returning per-worker {branch, committed, clean, conflicted_files, dependency_manifests}. A non-clean merge lists the conflicted files for a resolver; dependency_manifests flags Cargo.toml/package.json/lockfile changes (G5). Never pushes (G2/G3). Call after await_subtasks.", "inputSchema": {"type": "object", "required": ["subtask_ids"], "properties": {"subtask_ids": {"type": "array", "items": {"type": "string"}}}}},
                {"name": LIST_TASKS_TOOL, "description": "List YOUR OWN project's tasks: [{id, slug, status, title, assignee}]. Host-mediated; never crosses into another project. Use this (or `.varda/tasks/*.md` in the workspace) to discover work — there is no GitHub egress and no `varda` CLI inside the box.", "inputSchema": {"type": "object", "properties": {"status": {"type": "string", "description": "Optional status filter: backlog, ready, running, review, needs_user, failed, or done."}}}},
                {"name": GET_TASK_TOOL, "description": "Read one of your project's tasks by id: {id, slug, status, title, assignee, body}. Returns not-found for any id outside your own project (cross-project ids are never distinguishable from unknown ones).", "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer", "description": "Numeric task id."}}}},
                {"name": SET_TASK_STATUS_TOOL, "description": "Close out a task once it is finished: set its status to done, needs_user, or failed. Allowed for the caller's own task id; if the caller is the root/orchestrator of this run, also allowed for any task in its project — an ordinary spawned worker stays self-only. Only from 'running' — a task in 'review' is a human-only gate and cannot be self-marked done, even by the root.", "inputSchema": {"type": "object", "required": ["id", "status"], "properties": {"id": {"type": "integer", "description": "The caller's own task id, or (if the caller is the root/orchestrator) any task id in its project."}, "status": {"type": "string", "enum": ["done", "needs_user", "failed"]}}}},
                {"name": CREATE_TASK_TOOL, "description": "File a NEW task on YOUR OWN project's board WITHOUT launching it. Use this to record a finding, defect, or follow-up discovered mid-run (instead of burying it in a recap or handing it to a human in prose), or as step one of launching new work: create_task, then run_subtask on the returned id. Consumes no fan-out and no child budget. Always lands in your own project (there is no project argument); status is always backlog (default) or ready, never running or a terminal status. Returns {id, slug}.", "inputSchema": {"type": "object", "required": ["title"], "properties": {"title": {"type": "string", "description": "Short task title/name."}, "body": {"type": "string", "description": "Full task body/description — the finding, in full."}, "assignee": {"type": "string", "description": "Optional suggested assignee."}, "sandbox": {"type": "string", "description": "Optional suggested sandbox name."}, "status": {"type": "string", "enum": ["backlog", "ready"], "description": "Initial status; defaults to backlog."}}}},
                {"name": UPDATE_TASK_TOOL, "description": "Update a task in your lineage (or, as the root/orchestrator, any task in your project) so the next dispatch picks it up: re-pin its assignee (must be a headless-capable agent) or sandbox (a centrally configured sandbox the orchestration policy allows; never 'local'), set its cooperative bounds, and/or append text to its brief; on your own task, replace its `Current state` / `Current instructions` section instead. Written through to the repo definition and the operations copy, so it is not reverted at dispatch. Refused while the task is running for a sandbox change. Returns {id, updated, definition_updated}.", "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer", "description": "Numeric task id."}, "assignee": {"type": "string"}, "sandbox": {"type": "string"}, "idle_timeout": {"type": "integer", "minimum": 1, "description": "Seconds without output before the run is idle-stopped."}, "max_seconds": {"description": "Soft total ceiling in seconds, or \"none\".", "anyOf": [{"type": "integer", "minimum": 1}, {"type": "string", "enum": ["none"]}]}, "max_continuations": {"type": "integer", "minimum": 0}, "max_tool_calls": {"type": "integer", "minimum": 1}, "body_addendum": {"type": "string", "description": "Text appended to the task's brief (not allowed on your own task)."}, "section": {"type": "string", "description": "On your OWN task only: the `##` section to set or replace, created if missing: `Current state` or `Current instructions` (an optional short parenthesized suffix such as `(2026-12-04)` is kept in the heading). Everything else in your brief is read-only."}, "section_body": {"type": "string", "description": "New content of `section` (max 8 KiB, no # or ## headings). Required with `section`; empty clears it."}}}},
                {"name": VERIFY_SUBTASK_TOOL, "description": "Run the route's configured `verify` commands (e.g. cargo check/test) ON THE HOST in a subtask's checkout and return {passed, exit_code, timed_out, output_capped, commands_run, output_tail}. Use this instead of building in your own box. Bounded by `timeout_seconds` (default 1200, max 1800); a command flooding output (log over 16 MiB) is killed and reported as output_capped. Refused when the route has no `verify` configured, when the route comes from an included fragment, and for repo-only task definitions (no host state). Only for tasks in your lineage (the root: any task in its project).", "inputSchema": {"type": "object", "required": ["subtask_id"], "properties": {"subtask_id": {"type": "string"}, "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 1800}, "tail_lines": {"type": "integer", "minimum": 1, "maximum": 500}}}},
                {"name": SUBTASK_LOG_TOOL, "description": "Tail of a subtask's latest session log (the real agent output, which the recap may replace with a budget verdict), secrets redacted like recaps. Returns {subtask_id, session_id, sessions, truncated, tail}. Only for tasks in your lineage (the root: any task in its project).", "inputSchema": {"type": "object", "required": ["subtask_id"], "properties": {"subtask_id": {"type": "string"}, "tail_lines": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Lines from the end (default 80)."}}}},
                {"name": SUBTASK_STATUS_TOOL, "description": "Is a subtask alive? Asks the sandbox primitive itself (`msb ls` / the container engine), not the task file: returns {status, primitive, box_name, box_state, box_state_error, host_pids, seconds_since_output, run_live}. A quiet worker has a running box and a recent seconds_since_output; a dead one has an absent/stopped box or no live host process. Only for tasks in your lineage (the root: any task in its project).", "inputSchema": {"type": "object", "required": ["subtask_id"], "properties": {"subtask_id": {"type": "string"}}}},
                {"name": CANCEL_SUBTASK_TOOL, "description": "Cancel a subtask YOU spawned (or one of its descendants): stops its in-flight run, tears down its box, and marks the task failed with your reason (recorded in its recap). Refused for a task that already settled. Returns {previous_status, box_name, teardown_errors, run_aborted}.", "inputSchema": {"type": "object", "required": ["subtask_id", "reason"], "properties": {"subtask_id": {"type": "string"}, "reason": {"type": "string", "description": "Why it is cancelled (max 2048 bytes)."}}}},
                {"name": REQUEST_USER_TOOL, "description": "Ask the human a question about YOUR OWN task and wait for the answer. Your task is set needs_user, the user is notified (desktop + configured command), and this call blocks until they answer with `varda task resume <id>` or `timeout_seconds` passes (default 900, max 1800); on timeout your task goes back to running. Returns {answered, timed_out, answer}. Use it for a decision only the human can make, not for routine progress.", "inputSchema": {"type": "object", "required": ["question"], "properties": {"question": {"type": "string", "description": "The question, self-contained (max 4096 bytes)."}, "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 1800}}}}
            ]
        })
    }

    /// Dispatch one MCP JSON-RPC request arriving on the broker channel owned by
    /// `parent_id`. Handles `initialize`, `tools/list`, and `tools/call`; a
    /// `run_subtask` call is gated through [`SpawnBroker::run_subtask`] and a
    /// denial is returned as an MCP tool error (`isError: true`) carrying the
    /// [`SpawnDenied`] reason — never a silent cap. Returns the JSON-RPC response.
    pub fn handle_rpc(&self, parent_id: &str, request: &Value) -> Value {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" => rpc_result(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "varda-spawn-broker", "version": env!("CARGO_PKG_VERSION")},
                    "capabilities": {"tools": {}}
                }),
            ),
            "tools/list" => rpc_result(id, Self::tool_manifest()),
            "tools/call" => self.handle_tool_call(id, parent_id, request.get("params")),
            other => rpc_error(id, -32601, &format!("method not found: {other}")),
        }
    }

    fn handle_tool_call(&self, id: Value, parent_id: &str, params: Option<&Value>) -> Value {
        let Some(params) = params else {
            return rpc_error(id, -32602, "missing params");
        };
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params.get("arguments").cloned().unwrap_or(json!({}));
        match name {
            RUN_SUBTASK_TOOL => {
                let Some(task_id) = args.get("task_id").and_then(Value::as_str) else {
                    return rpc_error(id, -32602, "run_subtask requires a `task_id`");
                };
                match self.run_subtask(parent_id, task_id) {
                    Ok(child_id) => {
                        rpc_result(id, tool_text(&format!("subtask_id: {child_id}"), false))
                    }
                    Err(e) => rpc_result(id, tool_text(&e.to_string(), true)),
                }
            }
            AWAIT_SUBTASK_TOOL => {
                let Some(sid) = args.get("subtask_id").and_then(Value::as_str) else {
                    return rpc_error(id, -32602, "await_subtask requires a `subtask_id`");
                };
                if !self.results.is_available() {
                    return rpc_result(id, tool_text(RESULTS_UNAVAILABLE, true));
                }
                match self.await_subtask(sid) {
                    AwaitOutcome::Ready(status) => rpc_result(
                        id,
                        tool_text(
                            &json!({"subtask_id": sid, "status": status.as_str()}).to_string(),
                            false,
                        ),
                    ),
                    AwaitOutcome::TimedOut => rpc_result(
                        id,
                        tool_text(
                            &format!(
                                "await_subtask timed out after {}s waiting for subtask '{sid}' to finish",
                                self.max_wait.as_secs()
                            ),
                            true,
                        ),
                    ),
                    AwaitOutcome::Unresolved(reason) => rpc_result(
                        id,
                        tool_text(
                            &format!("await_subtask could not resolve subtask '{sid}': {reason}"),
                            true,
                        ),
                    ),
                }
            }
            AWAIT_SUBTASKS_TOOL => {
                let ids: Vec<String> = args
                    .get("subtask_ids")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                if ids.is_empty() {
                    return rpc_error(
                        id,
                        -32602,
                        "await_subtasks requires a non-empty `subtask_ids` array",
                    );
                }
                if !self.results.is_available() {
                    return rpc_result(id, tool_text(RESULTS_UNAVAILABLE, true));
                }
                match self.await_subtasks(&ids) {
                    AwaitOutcome::Ready(settled) => {
                        let payload: Vec<Value> = settled
                            .into_iter()
                            .map(|(sid, status)| json!({"subtask_id": sid, "status": status.as_str()}))
                            .collect();
                        rpc_result(id, tool_text(&json!(payload).to_string(), false))
                    }
                    AwaitOutcome::TimedOut => rpc_result(
                        id,
                        tool_text(
                            &format!(
                                "await_subtasks timed out after {}s; not all subtasks reached a terminal status",
                                self.max_wait.as_secs()
                            ),
                            true,
                        ),
                    ),
                    AwaitOutcome::Unresolved(reason) => rpc_result(
                        id,
                        tool_text(&format!("await_subtasks could not resolve a subtask: {reason}"), true),
                    ),
                }
            }
            SUBTASK_RESULT_TOOL => {
                let Some(sid) = args.get("subtask_id").and_then(Value::as_str) else {
                    return rpc_error(id, -32602, "subtask_result requires a `subtask_id`");
                };
                if !self.results.is_available() {
                    return rpc_result(id, tool_text(RESULTS_UNAVAILABLE, true));
                }
                match self.subtask_result(sid) {
                    Some(result) => rpc_result(id, tool_text(&result.to_string(), false)),
                    None => rpc_result(
                        id,
                        tool_text(
                            &format!(
                                "no result available for subtask '{sid}': unknown id or no recap yet"
                            ),
                            true,
                        ),
                    ),
                }
            }
            SUBTASK_DIFF_TOOL => {
                let Some(sid) = args.get("subtask_id").and_then(Value::as_str) else {
                    return rpc_error(id, -32602, "subtask_diff requires a `subtask_id`");
                };
                if !self.results.is_available() {
                    return rpc_result(id, tool_text(RESULTS_UNAVAILABLE, true));
                }
                match self.results.diff(sid) {
                    Some(diff) => rpc_result(id, tool_text(&diff, false)),
                    None => rpc_result(
                        id,
                        tool_text(
                            &format!(
                                "no diff available for subtask '{sid}': unknown id or its worktree \
                                 could not be read"
                            ),
                            true,
                        ),
                    ),
                }
            }
            INTEGRATE_SUBTASKS_TOOL => {
                let ids: Vec<String> = args
                    .get("subtask_ids")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                if ids.is_empty() {
                    return rpc_error(
                        id,
                        -32602,
                        "integrate_subtasks requires a non-empty `subtask_ids` array",
                    );
                }
                if self.integration_worktree.is_none() {
                    return rpc_result(id, tool_text(RESULTS_UNAVAILABLE, true));
                }
                match self.integrate_subtasks(&ids) {
                    Ok(result) => rpc_result(id, tool_text(&result.to_string(), false)),
                    Err(error) => rpc_result(
                        id,
                        tool_text(
                            &format!("integrate_subtasks failed: {error:#}"),
                            true,
                        ),
                    ),
                }
            }
            LIST_TASKS_TOOL => {
                let status = match str_arg(&args, "status").map(|s| s.parse::<TaskStatus>()) {
                    None => None,
                    Some(Ok(status)) => Some(status),
                    Some(Err(error)) => return rpc_result(id, tool_text(&error.to_string(), true)),
                };
                let entries = self.list_tasks(status);
                rpc_result(id, tool_text(&json!(entries).to_string(), false))
            }
            GET_TASK_TOOL => {
                let Some(task_id) = args.get("id").and_then(Value::as_u64) else {
                    return rpc_error(id, -32602, "get_task requires an integer `id`");
                };
                match self.get_task(task_id) {
                    Some(detail) => rpc_result(id, tool_text(&json!(detail).to_string(), false)),
                    None => rpc_result(
                        id,
                        tool_text(&format!("no task '{task_id}' found in this project"), true),
                    ),
                }
            }
            SET_TASK_STATUS_TOOL => {
                let Some(task_id) = args.get("id").and_then(Value::as_u64) else {
                    return rpc_error(id, -32602, "set_task_status requires an integer `id`");
                };
                let Some(status_str) = args.get("status").and_then(Value::as_str) else {
                    return rpc_error(id, -32602, "set_task_status requires a `status`");
                };
                let status = match status_str.parse::<TaskStatus>() {
                    Ok(status) => status,
                    Err(error) => return rpc_result(id, tool_text(&error.to_string(), true)),
                };
                match self.set_task_status(parent_id, task_id, status) {
                    Ok(()) => rpc_result(
                        id,
                        tool_text(
                            &format!("task '{task_id}' set to {}", status.as_str()),
                            false,
                        ),
                    ),
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            CREATE_TASK_TOOL => {
                let Some(title) = args
                    .get("title")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return rpc_error(id, -32602, "create_task requires a `title`");
                };
                let status = match str_arg(&args, "status").map(|s| s.parse::<TaskStatus>()) {
                    None => TaskStatus::Backlog,
                    Some(Ok(status)) => status,
                    Some(Err(error)) => return rpc_result(id, tool_text(&error.to_string(), true)),
                };
                match self.create_task(
                    title,
                    str_arg(&args, "body").as_deref(),
                    str_arg(&args, "assignee").as_deref(),
                    str_arg(&args, "sandbox").as_deref(),
                    status,
                ) {
                    Ok(created) => rpc_result(id, tool_text(&json!(created).to_string(), false)),
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            VERIFY_SUBTASK_TOOL => {
                let Some(sid) = str_arg(&args, "subtask_id") else {
                    return rpc_error(id, -32602, "verify_subtask requires a `subtask_id`");
                };
                let timeout = args.get("timeout_seconds").and_then(Value::as_u64).map(Duration::from_secs);
                let tail = usize_arg(&args, "tail_lines");
                match self.verify_subtask(parent_id, &sid, timeout, tail) {
                    Ok(report) => {
                        let mut payload = json!(report);
                        payload["subtask_id"] = json!(sid);
                        rpc_result(id, tool_text(&payload.to_string(), false))
                    }
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            SUBTASK_LOG_TOOL => {
                let Some(sid) = str_arg(&args, "subtask_id") else {
                    return rpc_error(id, -32602, "subtask_log requires a `subtask_id`");
                };
                match self.subtask_log(parent_id, &sid, usize_arg(&args, "tail_lines")) {
                    Ok(log) => {
                        let mut payload = json!(log);
                        payload["subtask_id"] = json!(sid);
                        rpc_result(id, tool_text(&payload.to_string(), false))
                    }
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            SUBTASK_STATUS_TOOL => {
                let Some(sid) = str_arg(&args, "subtask_id") else {
                    return rpc_error(id, -32602, "subtask_status requires a `subtask_id`");
                };
                match self.subtask_status(parent_id, &sid) {
                    Ok(liveness) => {
                        let mut payload = json!(liveness);
                        payload["subtask_id"] = json!(sid);
                        rpc_result(id, tool_text(&payload.to_string(), false))
                    }
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            CANCEL_SUBTASK_TOOL => {
                let Some(sid) = str_arg(&args, "subtask_id") else {
                    return rpc_error(id, -32602, "cancel_subtask requires a `subtask_id`");
                };
                let Some(reason) = str_arg(&args, "reason") else {
                    return rpc_error(id, -32602, "cancel_subtask requires a `reason`");
                };
                match self.cancel_subtask(parent_id, &sid, &reason) {
                    Ok(outcome) => {
                        let mut payload = json!(outcome);
                        payload["subtask_id"] = json!(sid);
                        rpc_result(id, tool_text(&payload.to_string(), false))
                    }
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            REQUEST_USER_TOOL => {
                let Some(question) = str_arg(&args, "question") else {
                    return rpc_error(id, -32602, "request_user requires a `question`");
                };
                let task_id = args.get("task_id").map(|value| match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                });
                let timeout = args.get("timeout_seconds").and_then(Value::as_u64).map(Duration::from_secs);
                match self.request_user(parent_id, task_id.as_deref(), &question, timeout) {
                    Ok(answer) => rpc_result(id, tool_text(&json!(answer).to_string(), false)),
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            UPDATE_TASK_TOOL => {
                let Some(task_id) = args.get("id").and_then(Value::as_u64) else {
                    return rpc_error(id, -32602, "update_task requires an integer `id`");
                };
                let update = match parse_task_update(&args) {
                    Ok(update) => update,
                    Err(error) => return rpc_error(id, -32602, &error),
                };
                match self.update_task(parent_id, task_id, &update) {
                    Ok(updated) => rpc_result(id, tool_text(&json!(updated).to_string(), false)),
                    Err(error) => rpc_result(id, tool_text(&error, true)),
                }
            }
            other => rpc_error(id, -32601, &format!("unknown tool: {other}")),
        }
    }
}

/// Parse `update_task` arguments into a [`TaskUpdate`]. A present-but-invalid
/// field is an error (never silently dropped); bounds must be positive, except
/// `max_continuations` (0 = auto-resume off) and `max_seconds: "none"`.
fn parse_task_update(args: &Value) -> Result<TaskUpdate, String> {
    fn positive(args: &Value, key: &str) -> Result<Option<u64>, String> {
        match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => match value.as_u64() {
                Some(n) if n > 0 => Ok(Some(n)),
                _ => Err(format!("update_task: `{key}` must be a positive integer")),
            },
        }
    }
    let max_seconds = match args.get("max_seconds") {
        None | Some(Value::Null) => None,
        Some(Value::String(keyword)) if keyword == "none" => {
            Some(MaxSeconds::Keyword("none".to_owned()))
        }
        Some(value) => match value.as_u64() {
            Some(n) if n > 0 => Some(MaxSeconds::Seconds(n)),
            _ => {
                return Err(
                    "update_task: `max_seconds` must be a positive integer or \"none\"".to_owned(),
                );
            }
        },
    };
    let section = match (args.get("section"), args.get("section_body")) {
        (None | Some(Value::Null), None | Some(Value::Null)) => None,
        (Some(Value::String(heading)), Some(Value::String(content))) if !heading.trim().is_empty() => {
            Some(SectionUpdate {
                heading: heading.trim().to_owned(),
                content: content.clone(),
            })
        }
        _ => {
            return Err(
                "update_task: `section` (a non-empty heading) and `section_body` (a string) \
                 go together"
                    .to_owned(),
            );
        }
    };
    let max_continuations = match args.get("max_continuations") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or("update_task: `max_continuations` must be a non-negative integer")?,
        ),
    };
    Ok(TaskUpdate {
        assignee: str_arg(args, "assignee"),
        sandbox: str_arg(args, "sandbox"),
        idle_timeout: positive(args, "idle_timeout")?,
        max_seconds,
        max_continuations,
        max_tool_calls: positive(args, "max_tool_calls")?,
        body_addendum: str_arg(args, "body_addendum").filter(|text| !text.trim().is_empty()),
        section,
    })
}

fn str_arg(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
}

fn usize_arg(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Value::as_u64)
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
}

fn tool_text(text: &str, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resident_policy() -> OrchestrationPolicy {
        OrchestrationPolicy {
            enabled: true,
            max_depth: 1,
            max_fanout: 16,
            global_child_budget: 64,
            deny_sandboxes: vec!["local".to_owned()],
            ..Default::default()
        }
    }

    fn base_policy() -> OrchestrationPolicy {
        OrchestrationPolicy {
            enabled: true,
            max_depth: 2,
            max_fanout: 2,
            global_child_budget: 3,
            ..Default::default()
        }
    }

    fn ctx(parent: &str, depth: u32) -> SpawnContext {
        SpawnContext {
            parent_id: parent.to_owned(),
            parent_depth: depth,
        }
    }

    fn req() -> SpawnRequest {
        SpawnRequest {
            route: None,
            agent: None,
            sandbox: None,
            approved: false,
        }
    }

    #[test]
    fn disabled_policy_denies_everything() {
        let policy = OrchestrationPolicy::default(); // enabled = false
        let ledger = SpawnLedger::new();
        assert_eq!(
            ledger.authorize(&policy, &ctx("root", 0), &req()),
            Err(SpawnDenied::Disabled)
        );
    }

    #[test]
    fn default_policy_is_locked_down() {
        // The safe default must be: spawning off, local sandbox denied.
        let p = OrchestrationPolicy::default();
        assert!(!p.enabled);
        assert!(p.deny_sandboxes.contains(&"local".to_owned()));
    }

    #[test]
    fn allows_a_simple_spawn_when_enabled() {
        let policy = base_policy();
        let mut ledger = SpawnLedger::new();
        let grant = ledger
            .authorize_and_record(&policy, &ctx("root", 0), &req())
            .expect("first spawn should be allowed");
        assert_eq!(grant.child_depth, 1);
        assert_eq!(ledger.global_spawned(), 1);
        assert_eq!(ledger.children_of("root"), 1);
    }

    #[test]
    fn depth_cap_is_a_hard_error() {
        let policy = base_policy(); // max_depth = 2
        let ledger = SpawnLedger::new();
        // parent already at depth 2 ⇒ child would be depth 3 ⇒ rejected.
        assert_eq!(
            ledger.authorize(&policy, &ctx("deep", 2), &req()),
            Err(SpawnDenied::DepthExceeded {
                attempted: 3,
                max: 2
            })
        );
        // parent at depth 1 ⇒ child depth 2 == max ⇒ allowed.
        assert!(ledger.authorize(&policy, &ctx("mid", 1), &req()).is_ok());
    }

    #[test]
    fn fanout_cap_rejects_the_over_limit_child_not_silently() {
        let policy = base_policy(); // max_fanout = 2
        let mut ledger = SpawnLedger::new();
        ledger
            .authorize_and_record(&policy, &ctx("root", 0), &req())
            .unwrap();
        ledger
            .authorize_and_record(&policy, &ctx("root", 0), &req())
            .unwrap();
        // third child of the same parent ⇒ hard error, not a silent cap.
        assert_eq!(
            ledger.authorize(&policy, &ctx("root", 0), &req()),
            Err(SpawnDenied::FanoutExceeded {
                parent: "root".to_owned(),
                max: 2
            })
        );
        // A DIFFERENT parent still has its own fan-out budget.
        assert!(ledger.authorize(&policy, &ctx("other", 0), &req()).is_ok());
    }

    #[test]
    fn global_budget_cap_is_a_hard_error() {
        let policy = base_policy(); // budget = 3, fanout = 2
        let mut ledger = SpawnLedger::new();
        // Spread across parents so fan-out never trips first.
        ledger
            .authorize_and_record(&policy, &ctx("a", 0), &req())
            .unwrap();
        ledger
            .authorize_and_record(&policy, &ctx("b", 0), &req())
            .unwrap();
        ledger
            .authorize_and_record(&policy, &ctx("c", 0), &req())
            .unwrap();
        assert_eq!(
            ledger.authorize(&policy, &ctx("d", 0), &req()),
            Err(SpawnDenied::BudgetExceeded {
                spent: 3,
                budget: 3
            })
        );
    }

    #[test]
    fn agent_allow_and_deny_lists() {
        let mut policy = base_policy();
        policy.allow_agents = vec!["claude".to_owned(), "codex".to_owned()];
        policy.deny_agents = vec!["codex".to_owned()]; // deny beats allow
        let ledger = SpawnLedger::new();

        let mut r = req();
        r.agent = Some("claude".to_owned());
        assert!(ledger.authorize(&policy, &ctx("root", 0), &r).is_ok());

        r.agent = Some("copilot".to_owned()); // not in allow-list
        assert_eq!(
            ledger.authorize(&policy, &ctx("root", 0), &r),
            Err(SpawnDenied::AgentNotAllowed {
                agent: "copilot".to_owned()
            })
        );

        r.agent = Some("codex".to_owned()); // allowed but also denied ⇒ denied
        assert!(matches!(
            ledger.authorize(&policy, &ctx("root", 0), &r),
            Err(SpawnDenied::AgentNotAllowed { .. })
        ));
    }

    #[test]
    fn route_glob_allow_and_deny() {
        let mut policy = base_policy();
        policy.allow_routes = vec!["/work/**".to_owned()];
        policy.deny_routes = vec!["/work/secret/**".to_owned()];
        let ledger = SpawnLedger::new();

        let mut r = req();
        r.route = Some("/work/proj/a".to_owned());
        assert!(ledger.authorize(&policy, &ctx("root", 0), &r).is_ok());

        r.route = Some("/work/secret/x".to_owned()); // denied glob wins
        assert_eq!(
            ledger.authorize(&policy, &ctx("root", 0), &r),
            Err(SpawnDenied::RouteNotAllowed {
                route: "/work/secret/x".to_owned()
            })
        );

        r.route = Some("/elsewhere".to_owned()); // outside allow-list
        assert!(matches!(
            ledger.authorize(&policy, &ctx("root", 0), &r),
            Err(SpawnDenied::RouteNotAllowed { .. })
        ));
    }

    #[test]
    fn sandbox_local_is_denied_by_default_to_prevent_escape() {
        let policy = base_policy(); // deny_sandboxes defaults to ["local"]
        let ledger = SpawnLedger::new();
        let mut r = req();
        r.sandbox = Some("local".to_owned());
        assert_eq!(
            ledger.authorize(&policy, &ctx("root", 0), &r),
            Err(SpawnDenied::SandboxNotAllowed {
                sandbox: "local".to_owned()
            })
        );
        r.sandbox = Some("docker".to_owned());
        assert!(ledger.authorize(&policy, &ctx("root", 0), &r).is_ok());
    }

    #[test]
    fn check_effective_placement_catches_a_fallback_sandbox_denied_by_policy() {
        // `authorize` only re-checks `req.sandbox` when the CALLER supplied one
        // explicitly. `default_worker_sandbox`/`fallback_agent` resolve to a
        // value further down the launch path that `authorize` never sees — this
        // is the seam `check_effective_placement` re-checks post-fallback.
        let policy = base_policy(); // deny_sandboxes defaults to ["local"]
        assert_eq!(
            check_effective_placement(&policy, "claude", Some("local")),
            Err(SpawnDenied::SandboxNotAllowed {
                sandbox: "local".to_owned()
            })
        );
        assert!(check_effective_placement(&policy, "claude", Some("docker")).is_ok());
        assert!(check_effective_placement(&policy, "claude", None).is_ok());
    }

    #[test]
    fn check_effective_placement_catches_a_denied_fallback_agent() {
        let mut policy = base_policy();
        policy.deny_agents = vec!["local-agent".to_owned()];
        assert_eq!(
            check_effective_placement(&policy, "local-agent", Some("docker")),
            Err(SpawnDenied::AgentNotAllowed {
                agent: "local-agent".to_owned()
            })
        );
        assert!(check_effective_placement(&policy, "claude", Some("docker")).is_ok());
    }

    #[test]
    fn first_level_can_require_human_approval() {
        let mut policy = base_policy();
        policy.require_approval_at_depth = Some(1);
        let ledger = SpawnLedger::new();

        let mut r = req();
        r.approved = false;
        assert_eq!(
            ledger.authorize(&policy, &ctx("root", 0), &r),
            Err(SpawnDenied::ApprovalRequired { depth: 1 })
        );

        r.approved = true;
        assert!(ledger.authorize(&policy, &ctx("root", 0), &r).is_ok());

        // Deeper spawns (depth 2) are not gated by a depth-1 approval requirement.
        let mut deep = req();
        deep.approved = false;
        assert!(ledger.authorize(&policy, &ctx("mid", 1), &deep).is_ok());
    }

    #[test]
    fn record_only_after_authorize_keeps_ledger_truthful() {
        // A denied spawn must not consume budget.
        let policy = base_policy();
        let ledger = SpawnLedger::new();
        let deny_ctx = ctx("deep", 5); // depth-exceeded
        assert!(ledger.authorize(&policy, &deny_ctx, &req()).is_err());
        assert_eq!(ledger.global_spawned(), 0);
        assert_eq!(ledger.children_of("deep"), 0);
    }

    #[test]
    fn resident_policy_stops_workers_from_spawning_with_max_depth_one() {
        let policy = resident_policy();
        let ledger = SpawnLedger::new();

        assert!(
            ledger
                .authorize(&policy, &ctx("resident", 0), &req())
                .is_ok()
        );
        assert_eq!(
            ledger.authorize(&policy, &ctx("worker", 1), &req()),
            Err(SpawnDenied::DepthExceeded {
                attempted: 2,
                max: 1
            })
        );
    }

    #[test]
    fn resident_policy_denies_spawned_children_from_landing_local() {
        let policy = resident_policy();
        let ledger = SpawnLedger::new();
        let mut local = req();
        local.sandbox = Some("local".to_owned());

        assert_eq!(
            ledger.authorize(&policy, &ctx("resident", 0), &local),
            Err(SpawnDenied::SandboxNotAllowed {
                sandbox: "local".to_owned()
            })
        );

        let mut isolated = req();
        isolated.sandbox = Some("docker".to_owned());
        assert!(
            ledger
                .authorize(&policy, &ctx("resident", 0), &isolated)
                .is_ok()
        );
    }

    #[test]
    fn resident_max_fanout_sixteen_concurrent_children_denies_seventeenth_while_all_live() {
        // max_fanout bounds CONCURRENT children: 16 still-running children deny a
        // 17th, exactly as before — this is the "wave still in flight" case.
        let policy = resident_policy();
        let mut ledger = SpawnLedger::new();

        for _ in 0..12 {
            ledger
                .authorize_and_record(&policy, &ctx("resident", 0), &req())
                .unwrap();
        }
        assert_eq!(ledger.children_of("resident"), 12);

        for _ in 0..4 {
            ledger
                .authorize_and_record(&policy, &ctx("resident", 0), &req())
                .unwrap();
        }
        assert_eq!(ledger.children_of("resident"), 16);
        assert_eq!(
            ledger.authorize(&policy, &ctx("resident", 0), &req()),
            Err(SpawnDenied::FanoutExceeded {
                parent: "resident".to_owned(),
                max: 16
            })
        );
    }

    #[test]
    fn resident_max_fanout_sixteen_fits_a_fresh_wave_once_the_prior_wave_settles() {
        // #716: a resident spawns a full 16-wide wave, ALL 16 children reach a
        // terminal status (release() simulates the broker observing this via
        // await_subtask/await_subtasks), and the resident must then be able to
        // spawn a full fresh 16-wide wave rather than being permanently capped at
        // 16 spawns for the rest of its lifetime.
        let policy = resident_policy();
        let mut ledger = SpawnLedger::new();

        for _ in 0..16 {
            ledger
                .authorize_and_record(&policy, &ctx("resident", 0), &req())
                .unwrap();
        }
        assert_eq!(ledger.children_of("resident"), 16);
        assert_eq!(
            ledger.authorize(&policy, &ctx("resident", 0), &req()),
            Err(SpawnDenied::FanoutExceeded {
                parent: "resident".to_owned(),
                max: 16
            })
        );

        // All 16 prior children settle (done/review/needs_user/failed).
        for _ in 0..16 {
            ledger.release("resident");
        }
        assert_eq!(ledger.children_of("resident"), 0);

        // A fresh full wave is now allowed — max_fanout is not a lifetime cap.
        for _ in 0..16 {
            ledger
                .authorize_and_record(&policy, &ctx("resident", 0), &req())
                .unwrap();
        }
        assert_eq!(ledger.children_of("resident"), 16);

        // global_child_budget is untouched by release(): it stays the true
        // lifetime/cost ceiling, now at 32 total spawns across both waves.
        assert_eq!(ledger.global_spawned(), 32);
    }

    #[test]
    fn release_only_frees_the_named_parents_slot_and_saturates_at_zero() {
        let policy = base_policy(); // max_fanout = 2
        let mut ledger = SpawnLedger::new();
        ledger
            .authorize_and_record(&policy, &ctx("root", 0), &req())
            .unwrap();

        // Releasing a parent with zero live children is a no-op, not underflow.
        ledger.release("nobody");
        assert_eq!(ledger.children_of("nobody"), 0);

        ledger.release("root");
        assert_eq!(ledger.children_of("root"), 0);
        // Extra release beyond zero saturates rather than underflowing.
        ledger.release("root");
        assert_eq!(ledger.children_of("root"), 0);

        // global_spawned (the lifetime budget) is unaffected by release().
        assert_eq!(ledger.global_spawned(), 1);
    }

    #[test]
    fn resident_global_child_budget_is_enforced_across_parents() {
        let mut policy = resident_policy();
        policy.max_fanout = 64;
        policy.global_child_budget = 3;
        let mut ledger = SpawnLedger::new();

        ledger
            .authorize_and_record(&policy, &ctx("resident-a", 0), &req())
            .unwrap();
        ledger
            .authorize_and_record(&policy, &ctx("resident-b", 0), &req())
            .unwrap();
        ledger
            .authorize_and_record(&policy, &ctx("resident-c", 0), &req())
            .unwrap();

        assert_eq!(
            ledger.authorize(&policy, &ctx("resident-d", 0), &req()),
            Err(SpawnDenied::BudgetExceeded {
                spent: 3,
                budget: 3
            })
        );
    }

    #[test]
    fn documented_resident_route_orchestration_override_round_trips() {
        let toml_src = r#"
[defaults]
timeout_seconds = 600
operations_dir = "operations"

[[routes]]
glob = "/Users/nilleb/dev/nillebco/varda/**"
agents = ["trusted-resident"]
sandbox = "local"

[routes.orchestration]
enabled = true
max_depth = 1
max_fanout = 16
global_child_budget = 64
deny_sandboxes = ["local"]
"#;
        let config: crate::config::Config = toml::from_str(toml_src).unwrap();
        let route_policy = config.routes[0].orchestration.as_ref().unwrap();

        assert!(route_policy.enabled);
        assert_eq!(route_policy.max_depth, 1);
        assert_eq!(route_policy.max_fanout, 16);
        assert_eq!(route_policy.global_child_budget, 64);
        assert_eq!(route_policy.deny_sandboxes, vec!["local".to_owned()]);

        let serialized = toml::to_string(&config).unwrap();
        let reparsed: crate::config::Config = toml::from_str(&serialized).unwrap();
        assert_eq!(
            reparsed.routes[0].orchestration.as_ref(),
            Some(route_policy)
        );
    }

    // --- Live broker -------------------------------------------------------

    /// Deterministic launcher for tests: echoes back the existing task id it was
    /// asked to run and records each run, so tests can assert the host only ever
    /// launches AUTHORIZED runs (never one the policy denied).
    struct MockLauncher {
        /// Existing-task runs the broker asked for: (task_id, granted depth).
        ran: Vec<(String, u32)>,
        fail: bool,
    }
    impl MockLauncher {
        fn new() -> Self {
            Self {
                ran: Vec::new(),
                fail: false,
            }
        }
        fn failing() -> Self {
            Self {
                ran: Vec::new(),
                fail: true,
            }
        }
    }
    impl SubtaskLauncher for MockLauncher {
        fn run_existing(
            &mut self,
            task_id: &str,
            grant: &SpawnGrant,
        ) -> anyhow::Result<SubtaskId> {
            if self.fail {
                anyhow::bail!("simulated host launch failure");
            }
            // The run path returns the EXISTING task's own id (no new doc minted).
            self.ran.push((task_id.to_owned(), grant.child_depth));
            Ok(task_id.to_owned())
        }
    }

    #[test]
    fn broker_denial_never_reaches_the_launcher() {
        // Disabled policy: the launcher must not be called at all.
        let broker = SpawnBroker::new(OrchestrationPolicy::default(), "root", MockLauncher::new());
        match broker.run_subtask("root", "t1") {
            Err(BrokerError::Denied(SpawnDenied::Disabled)) => {}
            other => panic!("expected Disabled denial, got {other:?}"),
        }
        assert_eq!(broker.global_spawned(), 0);
    }

    #[test]
    fn broker_tracks_lineage_depth_across_the_real_tree() {
        // max_depth = 2: root(0) → child(1) → grandchild(2) ok; great-grandchild(3) denied.
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        let child = broker.run_subtask("root", "t1").unwrap();
        assert_eq!(broker.depth_of(&child), Some(1));
        let grand = broker.run_subtask(&child, "t2").unwrap();
        assert_eq!(broker.depth_of(&grand), Some(2));
        // Now a run from the depth-2 grandchild would land at depth 3 > max_depth.
        match broker.run_subtask(&grand, "t3") {
            Err(BrokerError::Denied(SpawnDenied::DepthExceeded {
                attempted: 3,
                max: 2,
            })) => {}
            other => panic!("expected DepthExceeded, got {other:?}"),
        }
    }

    #[test]
    fn shared_state_enforces_depth_across_generation_brokers() {
        let state = SharedSpawnState::new();
        let parent = SpawnBroker::with_shared_state(
            base_policy(),
            "root",
            0,
            state.clone(),
            MockLauncher::new(),
        );
        let child_id = parent.run_subtask("root", "t1").unwrap();

        let child = SpawnBroker::with_shared_state(
            base_policy(),
            child_id.clone(),
            1,
            state.clone(),
            MockLauncher::new(),
        );
        let grand_id = child.run_subtask(&child_id, "t2").unwrap();

        let grand = SpawnBroker::with_shared_state(
            base_policy(),
            grand_id.clone(),
            2,
            state,
            MockLauncher::new(),
        );
        match grand.run_subtask(&grand_id, "t3") {
            Err(BrokerError::Denied(SpawnDenied::DepthExceeded {
                attempted: 3,
                max: 2,
            })) => {}
            other => panic!("expected DepthExceeded across brokers, got {other:?}"),
        }
    }

    #[test]
    fn shared_state_enforces_global_budget_across_generation_brokers() {
        let mut policy = base_policy();
        policy.max_depth = 10;
        policy.max_fanout = 10;
        policy.global_child_budget = 2;
        let state = SharedSpawnState::new();
        let parent = SpawnBroker::with_shared_state(
            policy.clone(),
            "root",
            0,
            state.clone(),
            MockLauncher::new(),
        );
        let child_id = parent.run_subtask("root", "t1").unwrap();

        let child = SpawnBroker::with_shared_state(
            policy.clone(),
            child_id.clone(),
            1,
            state.clone(),
            MockLauncher::new(),
        );
        let grand_id = child.run_subtask(&child_id, "t2").unwrap();

        let grand = SpawnBroker::with_shared_state(
            policy,
            grand_id.clone(),
            2,
            state,
            MockLauncher::new(),
        );
        match grand.run_subtask(&grand_id, "t3") {
            Err(BrokerError::Denied(SpawnDenied::BudgetExceeded {
                spent: 2,
                budget: 2,
            })) => {}
            other => panic!("expected BudgetExceeded across brokers, got {other:?}"),
        }
    }

    #[test]
    fn broker_rolls_back_budget_when_host_launch_fails() {
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::failing());
        match broker.run_subtask("root", "t1") {
            Err(BrokerError::Launch(_)) => {}
            other => panic!("expected Launch error, got {other:?}"),
        }
        // A failed launch must not consume budget/fan-out.
        assert_eq!(broker.global_spawned(), 0);
        assert_eq!(broker.depth_of("t1"), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shared_state_tracks_and_drains_detached_handles() {
        let state = SharedSpawnState::new();
        state.insert_handle(
            "child".to_owned(),
            tokio::spawn(async move {
                tokio::task::yield_now().await;
            }),
        );

        assert_eq!(state.handle_count(), 1);
        let handles = state.drain_handles();
        assert_eq!(state.handle_count(), 0);
        assert_eq!(handles.len(), 1);

        handles.into_iter().next().unwrap().1.await.unwrap();
    }

    #[test]
    fn rpc_tools_list_exposes_only_the_narrow_spawn_surface() {
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        );
        let names: Vec<String> = resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                RUN_SUBTASK_TOOL,
                AWAIT_SUBTASK_TOOL,
                AWAIT_SUBTASKS_TOOL,
                SUBTASK_RESULT_TOOL,
                SUBTASK_DIFF_TOOL,
                INTEGRATE_SUBTASKS_TOOL,
                LIST_TASKS_TOOL,
                GET_TASK_TOOL,
                SET_TASK_STATUS_TOOL,
                CREATE_TASK_TOOL,
                UPDATE_TASK_TOOL,
                VERIFY_SUBTASK_TOOL,
                SUBTASK_LOG_TOOL,
                SUBTASK_STATUS_TOOL,
                CANCEL_SUBTASK_TOOL,
                REQUEST_USER_TOOL
            ]
        );
        // #645: the combined create+run tool is gone; creation and launch are
        // separate tools so an existing task can never be wrapped into a new one.
        assert!(!names.iter().any(|n| n == "spawn_subtask"));
    }

    #[test]
    fn rpc_removed_spawn_subtask_is_an_unknown_tool() {
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "spawn_subtask", "arguments": {"brief": "x"}}}),
        );
        assert_eq!(resp["error"]["code"], json!(-32601), "got {resp}");
        assert_eq!(broker.global_spawned(), 0);
    }

    #[test]
    fn spawn_sandbox_override_prefers_request_then_default() {
        let mut policy = OrchestrationPolicy::default();
        // No request and no configured default → None (fall through to the route).
        assert_eq!(spawn_sandbox_override(None, &policy), None);
        // The configured default applies when the spawn requests no sandbox — this
        // is what makes a worker land in the `worker` box without the resident
        // having to remember `sandbox=` on every call (#636).
        policy.default_worker_sandbox = Some("worker".to_owned());
        assert_eq!(
            spawn_sandbox_override(None, &policy).as_deref(),
            Some("worker")
        );
        // An explicit request wins over the default.
        assert_eq!(
            spawn_sandbox_override(Some("adc"), &policy).as_deref(),
            Some("adc")
        );
    }

    #[test]
    fn rpc_run_call_returns_subtask_id_on_success() {
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                    "params": {"name": RUN_SUBTASK_TOOL, "arguments": {"task_id": "42"}}}),
        );
        assert_eq!(resp["result"]["isError"], json!(false));
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("subtask_id: 42"), "got {text}");
    }

    #[test]
    fn rpc_denied_run_surfaces_reason_as_tool_error_not_silent_cap() {
        // budget = 3 across distinct parents, then the 4th trips BudgetExceeded and
        // the RPC layer must surface it as isError:true with the reason text.
        let mut policy = base_policy();
        policy.max_fanout = 10; // don't let fan-out trip first
        let broker = SpawnBroker::new(policy, "root", MockLauncher::new());
        for i in 0..3 {
            let r = broker.handle_rpc(
                "root",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": RUN_SUBTASK_TOOL, "arguments": {"task_id": format!("t{i}")}}}),
            );
            assert_eq!(r["result"]["isError"], json!(false));
        }
        let denied = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                    "params": {"name": RUN_SUBTASK_TOOL, "arguments": {"task_id": "t9"}}}),
        );
        assert_eq!(denied["result"]["isError"], json!(true));
        let text = denied["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("global child budget exhausted"), "got {text}");
    }

    // --- run_subtask (run an existing task, not a fresh brief) -------------

    #[test]
    fn run_subtask_returns_the_existing_task_id_and_records_lineage() {
        // The run path reuses the EXISTING id (no new doc), and the broker registers
        // that id at the granted depth exactly like a spawn.
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        let id = broker
            .run_subtask("root", "task-42")
            .expect("should run the existing task");
        assert_eq!(id, "task-42");
        assert_eq!(broker.depth_of("task-42"), Some(1));
        assert_eq!(broker.global_spawned(), 1);
    }

    #[test]
    fn run_subtask_enforces_the_global_child_budget() {
        // budget = 3: three runs exhaust it, the 4th is denied. run_subtask is the
        // only call that consumes a slot, so it must carry the budget gate (#645).
        let mut policy = base_policy();
        policy.max_fanout = 10; // don't let fan-out trip first
        let broker = SpawnBroker::new(policy, "root", MockLauncher::new());
        broker.run_subtask("root", "task-5").unwrap();
        broker.run_subtask("root", "task-6").unwrap();
        broker.run_subtask("root", "task-7").unwrap();
        match broker.run_subtask("root", "task-8") {
            Err(BrokerError::Denied(SpawnDenied::BudgetExceeded { spent: 3, budget: 3 })) => {}
            other => panic!("expected BudgetExceeded, got {other:?}"),
        }
        assert_eq!(broker.global_spawned(), 3);
    }

    #[test]
    fn run_subtask_from_unknown_parent_is_refused() {
        // Same lineage guard as spawn: a caller not registered through the broker
        // cannot run anything (its depth is unknown, so the recursion cap can't hold).
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        match broker.run_subtask("ghost", "task-1") {
            Err(BrokerError::UnknownParent(id)) => assert_eq!(id, "ghost"),
            other => panic!("expected UnknownParent, got {other:?}"),
        }
        assert_eq!(broker.global_spawned(), 0);
    }

    #[test]
    fn run_subtask_launch_failure_rolls_back_the_budget() {
        // A host-side run failure must not permanently consume budget (unrecord),
        // exactly like a failed spawn.
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::failing());
        match broker.run_subtask("root", "task-1") {
            Err(BrokerError::Launch(_)) => {}
            other => panic!("expected Launch error, got {other:?}"),
        }
        assert_eq!(broker.global_spawned(), 0);
    }

    #[test]
    fn rpc_run_call_returns_the_existing_task_id_on_success() {
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": RUN_SUBTASK_TOOL, "arguments": {"task_id": "task-99"}}}),
        );
        assert_eq!(resp["result"]["isError"], json!(false));
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("subtask_id: task-99"), "got {text}");
    }

    #[test]
    fn rpc_run_call_without_task_id_is_a_param_error() {
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new());
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                    "params": {"name": RUN_SUBTASK_TOOL, "arguments": {}}}),
        );
        assert_eq!(resp["error"]["code"], json!(-32602));
    }

    // --- Collect channel (461a) --------------------------------------------

    use std::sync::atomic::{AtomicU32, Ordering};

    use crate::task::TaskStatus;

    /// A `(id, nth-call) -> status` rule the [`MockResults`] mock consults.
    type StatusFn = Box<dyn Fn(&str, u32) -> Option<TaskStatus> + Send + Sync>;

    /// Controllable [`SubtaskResults`] mock: `status_fn` receives (id, nth-call)
    /// so a test can flip a child to terminal after N polls; recaps are canned.
    struct MockResults {
        counts: Mutex<BTreeMap<String, u32>>,
        status_fn: StatusFn,
        recaps: BTreeMap<String, String>,
    }

    impl MockResults {
        fn new(
            status_fn: impl Fn(&str, u32) -> Option<TaskStatus> + Send + Sync + 'static,
        ) -> Self {
            Self {
                counts: Mutex::new(BTreeMap::new()),
                status_fn: Box::new(status_fn),
                recaps: BTreeMap::new(),
            }
        }
        fn with_recap(mut self, id: &str, recap: &str) -> Self {
            self.recaps.insert(id.to_owned(), recap.to_owned());
            self
        }
    }

    impl SubtaskResults for MockResults {
        fn status(&self, id: &str) -> SubtaskStatus {
            let n = {
                let mut c = self.counts.lock().unwrap();
                let e = c.entry(id.to_owned()).or_insert(0);
                *e += 1;
                *e
            };
            match (self.status_fn)(id, n) {
                Some(status) => SubtaskStatus::Found(status),
                None => SubtaskStatus::Unresolved(format!("mock: no status for '{id}'")),
            }
        }
        fn recap(&self, id: &str) -> Option<String> {
            self.recaps.get(id).cloned()
        }
    }

    fn fast_timing<L: SubtaskLauncher>(broker: SpawnBroker<L>) -> SpawnBroker<L> {
        broker.with_poll_timing(Duration::from_millis(1), Duration::from_secs(5))
    }

    #[test]
    fn await_subtask_blocks_until_terminal_not_before() {
        // Child reports Running for its first two polls, then Done on the third.
        let polls = Arc::new(AtomicU32::new(0));
        let p = polls.clone();
        let results = MockResults::new(move |_, _| {
            let n = p.fetch_add(1, Ordering::SeqCst) + 1;
            Some(if n >= 3 {
                TaskStatus::Done
            } else {
                TaskStatus::Running
            })
        });
        let broker = fast_timing(
            SpawnBroker::new(base_policy(), "root", MockLauncher::new()).with_results(results),
        );
        assert_eq!(broker.await_subtask("child"), AwaitOutcome::Ready(TaskStatus::Done));
        // It could only return on a terminal poll, so it must have polled ≥ 3×.
        assert!(
            polls.load(Ordering::SeqCst) >= 3,
            "await returned before the child was terminal"
        );
    }

    #[test]
    fn await_subtask_times_out_on_wedged_child() {
        // Never terminal ⇒ the bound must fire and return a timeout (not hang).
        let results = MockResults::new(|_, _| Some(TaskStatus::Running));
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new())
            .with_results(results)
            .with_poll_timing(Duration::from_millis(1), Duration::from_millis(30));
        assert_eq!(broker.await_subtask("child"), AwaitOutcome::TimedOut);
    }

    #[test]
    fn await_subtask_errors_promptly_on_unresolved_id_instead_of_wedging() {
        // A resolution failure (unknown id / ambiguous duplicate / failed state
        // load) must surface as an error AT ONCE — never be treated as "still
        // running" and polled to `max_wait` (#653's root cause).
        let results = MockResults::new(|_, _| None);
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new())
            .with_results(results)
            .with_poll_timing(Duration::from_millis(1), Duration::from_secs(3600));
        let t = Instant::now();
        assert!(matches!(
            broker.await_subtask("ghost"),
            AwaitOutcome::Unresolved(_)
        ));
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "unresolved id polled toward the ceiling instead of erroring promptly ({:?})",
            t.elapsed()
        );
    }

    #[test]
    fn rpc_await_subtask_unresolved_id_is_a_tool_error_not_a_timeout() {
        let results = MockResults::new(|_, _| None);
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new())
            .with_results(results)
            .with_poll_timing(Duration::from_millis(1), Duration::from_secs(3600));
        let t = Instant::now();
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": AWAIT_SUBTASK_TOOL, "arguments": {"subtask_id": "ghost"}}}),
        );
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "unresolved id polled toward the ceiling instead of erroring promptly ({:?})",
            t.elapsed()
        );
        assert_eq!(resp["result"]["isError"], json!(true));
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("timed out"), "got {text}");
        assert!(text.contains("could not resolve"), "got {text}");
    }

    #[test]
    fn await_subtasks_fails_fast_on_one_unresolved_id_instead_of_wedging() {
        // `a` is healthy (never terminal); `b` is unresolvable. The wave must not
        // poll `a` to the ceiling behind `b` — it must error the instant `b`'s
        // resolution fails.
        let results = MockResults::new(|id, _| match id {
            "a" => Some(TaskStatus::Running),
            _ => None,
        });
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new())
            .with_results(results)
            .with_poll_timing(Duration::from_millis(1), Duration::from_secs(3600));
        let t = Instant::now();
        assert!(matches!(
            broker.await_subtasks(&["a".to_owned(), "b".to_owned()]),
            AwaitOutcome::Unresolved(_)
        ));
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "unresolved id in a wave polled toward the ceiling instead of erroring promptly ({:?})",
            t.elapsed()
        );
    }

    #[test]
    fn rpc_await_subtask_timeout_is_a_tool_error() {
        let results = MockResults::new(|_, _| Some(TaskStatus::Running));
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new())
            .with_results(results)
            .with_poll_timing(Duration::from_millis(1), Duration::from_millis(20));
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": AWAIT_SUBTASK_TOOL, "arguments": {"subtask_id": "child"}}}),
        );
        assert_eq!(resp["result"]["isError"], json!(true));
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("timed out"), "got {text}");
    }

    #[test]
    fn rpc_await_subtask_returns_status_when_terminal() {
        let results = MockResults::new(|_, _| Some(TaskStatus::Done));
        let broker = fast_timing(
            SpawnBroker::new(base_policy(), "root", MockLauncher::new()).with_results(results),
        );
        let resp = broker.handle_rpc(
            "root",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": AWAIT_SUBTASK_TOOL, "arguments": {"subtask_id": "child"}}}),
        );
        assert_eq!(resp["result"]["isError"], json!(false));
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed, json!({"subtask_id": "child", "status": "done"}));
    }

    #[test]
    fn subtask_result_returns_recap_and_parsed_sections() {
        let recap = "# Done\n\n## Files touched\n/abs/a.rs\n/abs/b.rs\n\n## Blocked commands\nmsb\ndocker build\n\nrequires_user: false\n";
        let results = MockResults::new(|_, _| Some(TaskStatus::Done)).with_recap("child", recap);
        let broker =
            SpawnBroker::new(base_policy(), "root", MockLauncher::new()).with_results(results);
        let result = broker.subtask_result("child").expect("result present");
        assert_eq!(result["status"], json!("done"));
        assert_eq!(result["files_touched"], json!(["/abs/a.rs", "/abs/b.rs"]));
        assert_eq!(result["blocked_commands"], json!(["msb", "docker build"]));
        assert_eq!(result["recap"], json!(recap));
        // Unknown / no-recap child ⇒ no result.
        assert!(broker.subtask_result("ghost").is_none());
    }

    #[test]
    fn await_subtasks_returns_only_once_all_terminal() {
        // `a` is terminal immediately; `b` only on its 4th poll. The call must not
        // return until BOTH are settled.
        let bpolls = Arc::new(AtomicU32::new(0));
        let bc = bpolls.clone();
        let results = MockResults::new(move |id, _| match id {
            "a" => Some(TaskStatus::Done),
            "b" => {
                let n = bc.fetch_add(1, Ordering::SeqCst) + 1;
                Some(if n >= 4 {
                    TaskStatus::Failed
                } else {
                    TaskStatus::Running
                })
            }
            _ => None,
        });
        let broker = fast_timing(
            SpawnBroker::new(base_policy(), "root", MockLauncher::new()).with_results(results),
        );
        let AwaitOutcome::Ready(settled) =
            broker.await_subtasks(&["a".to_owned(), "b".to_owned()])
        else {
            panic!("both should settle before the cap");
        };
        assert!(
            bpolls.load(Ordering::SeqCst) >= 4,
            "await_subtasks returned before `b` was terminal"
        );
        let map: BTreeMap<_, _> = settled.into_iter().collect();
        assert_eq!(map["a"], TaskStatus::Done);
        assert_eq!(map["b"], TaskStatus::Failed);
    }

    #[test]
    fn broker_full_wave_settles_then_a_fresh_full_wave_is_allowed() {
        // #716 end-to-end: spawn a full max_fanout wave through the REAL broker
        // (not the pure ledger), await all of them terminal via the actual
        // await_subtasks wiring, and confirm a second full wave is then allowed —
        // proving release_fanout is actually wired into the collect path, not
        // just correct in isolation.
        let results = MockResults::new(|_, _| Some(TaskStatus::Done));
        let broker = fast_timing(
            SpawnBroker::new(resident_policy(), "resident", MockLauncher::new())
                .with_results(results),
        );

        let mut first_wave = Vec::new();
        for i in 0..16 {
            first_wave.push(broker.run_subtask("resident", &format!("w1-{i}")).unwrap());
        }
        assert_eq!(broker.children_of("resident"), 16);
        match broker.run_subtask("resident", "w1-extra") {
            Err(BrokerError::Denied(SpawnDenied::FanoutExceeded { max: 16, .. })) => {}
            other => panic!("expected FanoutExceeded before the wave settles, got {other:?}"),
        }

        let AwaitOutcome::Ready(_) = broker.await_subtasks(&first_wave) else {
            panic!("first wave should settle");
        };
        assert_eq!(broker.children_of("resident"), 0);

        let mut second_wave = Vec::new();
        for i in 0..16 {
            second_wave.push(
                broker
                    .run_subtask("resident", &format!("w2-{i}"))
                    .expect("a fresh wave must be allowed once the prior wave has settled"),
            );
        }
        assert_eq!(broker.children_of("resident"), 16);
        assert_eq!(broker.global_spawned(), 32);
    }

    #[test]
    fn unwired_broker_await_short_circuits_instantly() {
        // Default results seam (NoSubtaskResults): no collect channel wired.
        // A generous max_wait would hang 30 min IF the loop polled to the ceiling;
        // the short-circuit must return at once instead. Cap set to 1h so any
        // polling would blow the timing assertion by orders of magnitude.
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new())
            .with_poll_timing(Duration::from_secs(1), Duration::from_secs(3600));

        let t = Instant::now();
        assert!(matches!(
            broker.await_subtask("child"),
            AwaitOutcome::Unresolved(_)
        ));
        assert!(matches!(
            broker.await_subtasks(&["a".to_owned(), "b".to_owned()]),
            AwaitOutcome::Unresolved(_)
        ));
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "unwired await polled instead of short-circuiting ({:?})",
            t.elapsed()
        );

        // Over the RPC surface it is the "not available on this channel" tool
        // error (the old stub semantics), NOT a "timed out" error.
        for args in [
            json!({"name": AWAIT_SUBTASK_TOOL, "arguments": {"subtask_id": "child"}}),
            json!({"name": AWAIT_SUBTASKS_TOOL, "arguments": {"subtask_ids": ["child"]}}),
            json!({"name": SUBTASK_RESULT_TOOL, "arguments": {"subtask_id": "child"}}),
        ] {
            let resp = broker.handle_rpc(
                "root",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": args}),
            );
            assert_eq!(resp["result"]["isError"], json!(true));
            let text = resp["result"]["content"][0]["text"].as_str().unwrap();
            assert!(
                text.contains("not available on this channel"),
                "expected not-available error, got {text}"
            );
            assert!(
                !text.contains("timed out"),
                "unwired hit the poll ceiling: {text}"
            );
        }
    }

    #[test]
    fn manifest_advertises_the_collect_tools() {
        let manifest = SpawnBroker::<MockLauncher>::tool_manifest();
        let names: Vec<&str> = manifest["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&AWAIT_SUBTASK_TOOL));
        assert!(names.contains(&AWAIT_SUBTASKS_TOOL));
        assert!(names.contains(&SUBTASK_RESULT_TOOL));
        assert!(names.contains(&INTEGRATE_SUBTASKS_TOOL));
    }

    // --- integrate_subtasks (task #598 merge-back) -------------------------

    use std::path::Path;
    use std::process::Command as StdCommand;

    fn init_repo(label: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "varda-orch-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec!["config", "--local", "user.email", "t@example.com"],
            vec!["config", "--local", "user.name", "T"],
            vec!["config", "--local", "commit.gpgsign", "false"],
        ] {
            assert!(
                StdCommand::new("git")
                    .arg("-C")
                    .arg(&root)
                    .args(&args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::write(root.join("shared.txt"), "base\n").unwrap();
        for args in [vec!["add", "shared.txt"], vec!["commit", "-m", "seed"]] {
            assert!(
                StdCommand::new("git")
                    .arg("-C")
                    .arg(&root)
                    .args(&args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        root
    }

    fn recap_with_files(files: &[&Path]) -> String {
        let mut recap = String::from("# Done\n\n## Files touched\n");
        for f in files {
            recap.push_str(&f.display().to_string());
            recap.push('\n');
        }
        recap.push_str("\nrequires_user: false\n");
        recap
    }

    /// Two workers edit the SAME file in isolated worktrees. `integrate_subtasks`
    /// must merge the first cleanly and surface the second as a REAL conflict
    /// (routed to a resolver via `conflicted_files`), never a silent clobber.
    #[test]
    fn integrate_subtasks_surfaces_a_real_conflict_never_clobbers() {
        let repo = init_repo("integrate-tool");

        let wt_a = repo.parent().unwrap().join(format!(
            "orch-wt-a-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let wt_b = repo.parent().unwrap().join(format!(
            "orch-wt-b-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        let a = git::create_worker_worktree(&repo, "worker-a", &wt_a).unwrap();
        let b = git::create_worker_worktree(&repo, "worker-b", &wt_b).unwrap();

        // Both edit the same file to conflicting contents in their own worktrees.
        std::fs::write(a.path.join("shared.txt"), "from-a\n").unwrap();
        std::fs::write(b.path.join("shared.txt"), "from-b\n").unwrap();

        // The resident's integration worktree (its own branch off HEAD).
        let int = repo.parent().unwrap().join(format!(
            "orch-wt-int-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(2)
        ));
        let integration = git::create_worker_worktree(&repo, "integration", &int).unwrap();
        // Merge-back targets the mother's branch, not the integration clone's
        // own `wip/integration` branch (task #833) — check it out first.
        let base_branch = git::current_branch(&repo)
            .unwrap()
            .expect("mother repo should be on a branch");
        assert!(
            StdCommand::new("git")
                .arg("-C")
                .arg(&integration.path)
                .args(["checkout", base_branch.as_str()])
                .status()
                .unwrap()
                .success()
        );

        // Registry: launcher recorded both isolated checkouts.
        let registry = WorkerRegistry::new();
        registry.record("a".to_owned(), a.clone());
        registry.record("b".to_owned(), b.clone());

        // Results seam feeds each worker's recap (structured files_touched only).
        let a_files = a.path.join("shared.txt");
        let b_files = b.path.join("shared.txt");
        let recap_a = recap_with_files(&[a_files.as_path()]);
        let recap_b = recap_with_files(&[b_files.as_path()]);
        let results = MockResults::new(|_, _| Some(TaskStatus::Done))
            .with_recap("a", &recap_a)
            .with_recap("b", &recap_b);

        let broker = SpawnBroker::new(base_policy(), "resident", MockLauncher::new())
            .with_results(results)
            .with_integration(registry, integration.path.clone());

        let value = broker
            .integrate_subtasks(&["a".to_owned(), "b".to_owned()])
            .expect("integration loop should not error on a content conflict");
        let integrations = value["integrations"].as_array().unwrap();
        assert_eq!(integrations.len(), 2);

        // First worker merged cleanly.
        assert_eq!(integrations[0]["subtask_id"], json!("a"));
        assert_eq!(integrations[0]["committed"], json!(true));
        assert_eq!(integrations[0]["clean"], json!(true));
        assert_eq!(integrations[0]["conflicted_files"], json!([] as [String; 0]));

        // Second worker surfaced a REAL conflict on the shared file — the resolver
        // queue — not a silent last-writer-wins overwrite.
        assert_eq!(integrations[1]["subtask_id"], json!("b"));
        assert_eq!(integrations[1]["committed"], json!(true));
        assert_eq!(integrations[1]["clean"], json!(false));
        assert_eq!(integrations[1]["conflicted_files"], json!(["shared.txt"]));

        // The aborted conflict left the integration tree clean (A's merge intact).
        let porcelain = StdCommand::new("git")
            .arg("-C")
            .arg(&integration.path)
            .args(["status", "--porcelain"])
            .output()
            .unwrap();
        assert!(
            porcelain.stdout.is_empty(),
            "conflict must be aborted, tree left clean; got {}",
            String::from_utf8_lossy(&porcelain.stdout)
        );

        for wt in [&a, &b, &integration] {
            let _ = git::remove_worker_worktree(&repo, wt, false);
        }
        let _ = std::fs::remove_dir_all(&repo);
    }

    /// A subtask that was never recorded in the registry (non-git mother → shared
    /// mount) is reported `skipped`, not merged.
    #[test]
    fn integrate_subtasks_skips_unregistered_shared_mount_workers() {
        let repo = init_repo("integrate-skip");
        let int = repo.parent().unwrap().join(format!(
            "orch-skip-int-{}",
            std::process::id()
        ));
        let integration = git::create_worker_worktree(&repo, "integration", &int).unwrap();

        let broker = SpawnBroker::new(base_policy(), "resident", MockLauncher::new())
            .with_results(MockResults::new(|_, _| Some(TaskStatus::Done)))
            .with_integration(WorkerRegistry::new(), integration.path.clone());

        let value = broker
            .integrate_subtasks(&["ghost".to_owned()])
            .expect("skip path should not error");
        let integrations = value["integrations"].as_array().unwrap();
        assert_eq!(integrations.len(), 1);
        assert_eq!(integrations[0]["subtask_id"], json!("ghost"));
        assert_eq!(integrations[0]["skipped"], json!(true));

        let _ = git::remove_worker_worktree(&repo, &integration, false);
        let _ = std::fs::remove_dir_all(&repo);
    }

    // -----------------------------------------------------------------
    // Task control-plane tools (task #640).
    // -----------------------------------------------------------------

    /// In-memory [`TaskControlPlane`] keyed by `(project, id)`, so tests can
    /// assert cross-project scoping without touching the filesystem.
    struct StubControlPlane {
        tasks: BTreeMap<(String, u64), TaskDetail>,
        /// `create_task` calls recorded as `(project, title, status)`, so
        /// tests can assert what actually reached the control plane without
        /// touching the filesystem.
        created: Mutex<Vec<(String, String, String)>>,
        /// `update_task` calls that reached the host seam: `(project, id, update)`.
        updated: Arc<Mutex<Vec<(String, u64, TaskUpdate)>>>,
    }

    impl StubControlPlane {
        fn new() -> Self {
            Self {
                tasks: BTreeMap::new(),
                created: Mutex::new(Vec::new()),
                updated: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn with_task(mut self, project: &str, detail: TaskDetail) -> Self {
            self.tasks.insert((project.to_owned(), detail.id), detail);
            self
        }
    }

    impl TaskControlPlane for StubControlPlane {
        fn list_tasks(&self, project_path: &Path, status: Option<TaskStatus>) -> Vec<TaskListEntry> {
            let project = project_path.display().to_string();
            self.tasks
                .iter()
                .filter(|((p, _), _)| p == &project)
                .filter(|(_, detail)| {
                    status.is_none_or(|status| detail.status == status.as_str())
                })
                .map(|(_, detail)| TaskListEntry {
                    id: detail.id,
                    slug: detail.slug.clone(),
                    status: detail.status.clone(),
                    title: detail.title.clone(),
                    assignee: detail.assignee.clone(),
                })
                .collect()
        }

        fn get_task(&self, project_path: &Path, id: u64) -> Option<TaskDetail> {
            let project = project_path.display().to_string();
            self.tasks.get(&(project, id)).cloned()
        }

        fn set_task_status(
            &self,
            project_path: &Path,
            id: u64,
            _status: TaskStatus,
        ) -> Result<(), String> {
            let project = project_path.display().to_string();
            if self.tasks.contains_key(&(project, id)) {
                Ok(())
            } else {
                Err(format!("task '{id}' not found"))
            }
        }

        fn create_task(
            &self,
            project_path: &Path,
            title: &str,
            _body: Option<&str>,
            _assignee: Option<&str>,
            _sandbox: Option<&str>,
            status: TaskStatus,
        ) -> Result<CreatedTask, String> {
            let project = project_path.display().to_string();
            let mut created = self.created.lock().expect("stub mutex poisoned");
            let id = 1000 + created.len() as u64;
            created.push((project, title.to_owned(), status.as_str().to_owned()));
            Ok(CreatedTask {
                id,
                slug: title.to_owned(),
            })
        }

        fn update_task(
            &self,
            project_path: &Path,
            id: u64,
            update: &TaskUpdate,
        ) -> Result<UpdatedTask, String> {
            let project = project_path.display().to_string();
            if !self.tasks.contains_key(&(project.clone(), id)) {
                return Err(format!("task '{id}' not found in this project"));
            }
            self.updated
                .lock()
                .expect("stub mutex poisoned")
                .push((project, id, update.clone()));
            Ok(UpdatedTask {
                id,
                updated: vec!["stub".to_owned()],
                definition_updated: true,
            })
        }
    }

    fn task_detail(id: u64, status: TaskStatus) -> TaskDetail {
        TaskDetail {
            id,
            slug: format!("task-{id}"),
            status: status.as_str().to_owned(),
            title: format!("Task {id}"),
            assignee: Some("claude".to_owned()),
            body: "do the thing".to_owned(),
        }
    }

    /// (c) `list_tasks` returns only the caller's own project's tasks, never
    /// another project's, even though the control plane holds both.
    #[test]
    fn list_tasks_returns_only_the_callers_own_project() {
        let plane = StubControlPlane::new()
            .with_task("/proj/a", task_detail(1, TaskStatus::Running))
            .with_task("/proj/a", task_detail(2, TaskStatus::Done))
            .with_task("/proj/b", task_detail(99, TaskStatus::Running));

        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        let entries = broker.list_tasks(None);
        let ids: Vec<u64> = entries.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![1, 2]);
        assert!(
            entries.iter().all(|e| e.id != 99),
            "a sibling project's task id must never appear"
        );

        let running_only = broker.list_tasks(Some(TaskStatus::Running));
        assert_eq!(running_only.len(), 1);
        assert_eq!(running_only[0].id, 1);
    }

    /// (a) A cross-project id is refused: `get_task` for an id that exists
    /// but belongs to a DIFFERENT project than the caller's must report
    /// not-found, exactly like an unknown id — never leak that it exists
    /// elsewhere.
    #[test]
    fn get_task_refuses_a_cross_project_id() {
        let plane = StubControlPlane::new()
            .with_task("/proj/a", task_detail(1, TaskStatus::Running))
            .with_task("/proj/b", task_detail(99, TaskStatus::Running));

        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        assert!(broker.get_task(1).is_some(), "own-project id must resolve");
        assert!(
            broker.get_task(99).is_none(),
            "a real id from ANOTHER project must be refused, not leaked"
        );
        assert!(broker.get_task(12345).is_none(), "unknown id must also refuse");
    }

    /// (b) Forbidden status transitions are refused: guests may not move a
    /// task out of `review` (the human gate), and a non-root guest may not
    /// self-target a task that is not their own.
    #[test]
    fn set_task_status_refuses_forbidden_transitions() {
        let plane = StubControlPlane::new()
            .with_task("/proj/a", task_detail(1, TaskStatus::Running))
            .with_task("/proj/a", task_detail(2, TaskStatus::Review));

        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        // Self, running -> done: allowed.
        assert!(broker.set_task_status("1", 1, TaskStatus::Done).is_ok());

        // review -> done is a human-only gate, even for the task's own caller.
        let broker2 = SpawnBroker::new(base_policy(), "2", MockLauncher::new())
            .with_task_control_plane(
                StubControlPlane::new()
                    .with_task("/proj/a", task_detail(1, TaskStatus::Running))
                    .with_task("/proj/a", task_detail(2, TaskStatus::Review)),
                PathBuf::from("/proj/a"),
            );
        let err = broker2
            .set_task_status("2", 2, TaskStatus::Done)
            .expect_err("review -> done must be refused");
        assert!(err.contains("review"), "got {err}");

        // A non-root caller may never set another task's (even its own
        // project's) status — only the root/orchestrator gets that grant
        // (task #687, role-scoped — see
        // `set_task_status_allows_root_to_settle_any_task_in_its_project`).
        let plane_nonroot = StubControlPlane::new()
            .with_task("/proj/a", task_detail(3, TaskStatus::Running))
            .with_task("/proj/a", task_detail(4, TaskStatus::Running));
        let broker_nonroot = SpawnBroker::new(base_policy(), "3", MockLauncher::new())
            .with_task_control_plane(plane_nonroot, PathBuf::from("/proj/a"));
        let child = broker_nonroot
            .run_subtask("3", "10")
            .expect("run should succeed");
        let err = broker_nonroot
            .set_task_status(&child, 4, TaskStatus::Done)
            .expect_err("a non-root caller must never set a non-self task's status");
        assert!(err.contains("own"), "got {err}");

        // Guests may never target a non-terminal status.
        let broker3 = SpawnBroker::new(base_policy(), "3", MockLauncher::new())
            .with_task_control_plane(
                StubControlPlane::new().with_task("/proj/a", task_detail(3, TaskStatus::Running)),
                PathBuf::from("/proj/a"),
            );
        let err = broker3
            .set_task_status("3", 3, TaskStatus::Running)
            .expect_err("non-terminal target status must be refused");
        assert!(err.contains("guests may only set"), "got {err}");
    }

    /// Task #687, role-scoped: the ROOT/orchestrator of a broker's spawn tree
    /// (registered at depth 0) may settle any task within its own project —
    /// including one it never spawned, directly or transitively — while an
    /// ordinary spawned worker (depth >= 1) stays self-only, even for a
    /// sibling task.
    #[test]
    fn set_task_status_allows_root_to_settle_any_task_in_its_project() {
        let plane = StubControlPlane::new()
            .with_task("/proj/a", task_detail(1, TaskStatus::Running))
            .with_task("/proj/a", task_detail(2, TaskStatus::Running))
            .with_task("/proj/a", task_detail(9, TaskStatus::Running));

        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        // The root may settle a task it never spawned at all.
        assert!(broker.set_task_status("1", 2, TaskStatus::Done).is_ok());
        assert!(broker.set_task_status("1", 9, TaskStatus::Done).is_ok());

        // A non-root spawned worker still cannot settle a sibling's status,
        // even though under lineage-scoping it might have been allowed to
        // reach its own descendants.
        let plane_worker = StubControlPlane::new()
            .with_task("/proj/a", task_detail(1, TaskStatus::Running))
            .with_task("/proj/a", task_detail(9, TaskStatus::Running));
        let broker_worker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane_worker, PathBuf::from("/proj/a"));
        let child = broker_worker
            .run_subtask("1", "10")
            .expect("run should succeed");
        let err = broker_worker
            .set_task_status(&child, 9, TaskStatus::Done)
            .expect_err("a non-root spawned worker must still be refused");
        assert!(err.contains("own"), "got {err}");
    }

    /// `review -> done` stays a human-only gate even for the root/orchestrator.
    #[test]
    fn set_task_status_keeps_review_to_done_human_only_even_for_the_root() {
        let plane = StubControlPlane::new()
            .with_task("/proj/a", task_detail(1, TaskStatus::Running))
            .with_task("/proj/a", task_detail(2, TaskStatus::Review));

        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        let err = broker
            .set_task_status("1", 2, TaskStatus::Done)
            .expect_err("review -> done must stay refused even for the root");
        assert!(err.contains("review"), "got {err}");
    }

    #[test]
    fn rpc_set_task_status_denial_is_a_tool_error() {
        let plane = StubControlPlane::new().with_task("/proj/a", task_detail(5, TaskStatus::Review));
        let broker = SpawnBroker::new(base_policy(), "5", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        let resp = broker.handle_rpc(
            "5",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": SET_TASK_STATUS_TOOL, "arguments": {"id": 5, "status": "done"}}}),
        );
        assert_eq!(resp["result"]["isError"], json!(true));
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("review"), "got {text}");
    }

    // -----------------------------------------------------------------
    // `create_task` (task #717): file a task without launching it.
    // -----------------------------------------------------------------

    /// `create_task` reaches the control plane scoped to the CALLER'S OWN
    /// project — there is no `project` argument on the broker method at all,
    /// so a guest cannot even ask to file elsewhere.
    #[test]
    fn create_task_lands_in_the_callers_own_project() {
        let plane = StubControlPlane::new();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        let created = broker
            .create_task(
                "fix the thing",
                Some("details"),
                None,
                None,
                TaskStatus::Backlog,
            )
            .expect("create_task should succeed once wired");
        assert_eq!(created.slug, "fix the thing");
    }

    /// A guest may only file `backlog` or `ready` — never a terminal status
    /// and never `running`, so it can never fabricate a task that looks
    /// already finished or in flight.
    #[test]
    fn create_task_refuses_non_backlog_ready_status() {
        let plane = StubControlPlane::new();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        for status in [
            TaskStatus::Running,
            TaskStatus::Review,
            TaskStatus::NeedsUser,
            TaskStatus::Failed,
            TaskStatus::Done,
        ] {
            let err = broker
                .create_task("title", None, None, None, status)
                .expect_err("non-backlog/ready status must be refused");
            assert!(err.contains("backlog"), "got {err}");
        }

        assert!(
            broker
                .create_task("title", None, None, None, TaskStatus::Ready)
                .is_ok(),
            "ready must be allowed"
        );
    }

    /// `create_task` reports unavailable (never panics or silently
    /// succeeds) when no control plane is wired — mirrors
    /// `list_tasks`/`get_task`/`set_task_status`'s unwired behaviour.
    #[test]
    fn create_task_is_unavailable_when_unwired() {
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new());
        let err = broker
            .create_task("title", None, None, None, TaskStatus::Backlog)
            .expect_err("unwired control plane must refuse, not silently succeed");
        assert!(err.contains("not available"), "got {err}");
    }

    /// The RPC surface: a `create_task` tool call returns `{id, slug}` and
    /// consumes no fan-out or child budget — nothing is launched.
    #[test]
    fn rpc_create_task_returns_id_and_slug_and_spends_no_budget() {
        let mut policy = base_policy();
        policy.max_fanout = 0;
        let plane = StubControlPlane::new();
        let broker = SpawnBroker::new(policy, "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        let resp = broker.handle_rpc(
            "1",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": CREATE_TASK_TOOL, "arguments": {"title": "found a bug"}}}),
        );
        assert_eq!(resp["result"]["isError"], json!(false));
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let created: Value = serde_json::from_str(text).unwrap();
        assert_eq!(created["slug"], json!("found a bug"));
        assert!(created["id"].as_u64().is_some());
    }

    /// A missing `title` is a param error, not a silent no-op.
    #[test]
    fn rpc_create_task_without_title_is_a_param_error() {
        let plane = StubControlPlane::new();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));

        let resp = broker.handle_rpc(
            "1",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": CREATE_TASK_TOOL, "arguments": {}}}),
        );
        assert_eq!(resp["error"]["code"], json!(-32602));
    }

    // --- update_task (task #1579) ----------------------------------------

    fn update_plane() -> (StubControlPlane, Arc<Mutex<Vec<(String, u64, TaskUpdate)>>>) {
        let plane = StubControlPlane::new()
            .with_task("/proj/a", task_detail(1, TaskStatus::Running))
            .with_task("/proj/a", task_detail(10, TaskStatus::Failed))
            .with_task("/proj/a", task_detail(11, TaskStatus::Ready))
            .with_task("/proj/a", task_detail(12, TaskStatus::Ready))
            .with_task("/proj/b", task_detail(99, TaskStatus::Ready));
        let updated = plane.updated.clone();
        (plane, updated)
    }

    fn sandbox_update(name: &str) -> TaskUpdate {
        TaskUpdate {
            sandbox: Some(name.to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn update_task_root_may_update_any_task_in_its_project_but_not_another() {
        let (plane, updated) = update_plane();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        let update = TaskUpdate {
            max_tool_calls: Some(500),
            ..Default::default()
        };
        // Never spawned in this session, but in the root's project: allowed.
        let result = broker.update_task("1", 11, &update).expect("root may update");
        assert_eq!(result.id, 11);
        // A real id from another project never reaches a write.
        let err = broker.update_task("1", 99, &update).unwrap_err();
        assert!(err.contains("not found"), "got {err}");
        let calls = updated.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "/proj/a");
        assert_eq!(calls[0].1, 11);
    }

    #[test]
    fn update_task_refuses_a_task_outside_a_workers_lineage() {
        let (plane, updated) = update_plane();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        let worker = broker.run_subtask("1", "10").expect("spawn worker");
        let grandchild = broker.run_subtask(&worker, "11").expect("spawn grandchild");
        let update = TaskUpdate {
            idle_timeout: Some(600),
            ..Default::default()
        };
        // A worker may update its own descendant...
        broker
            .update_task(&worker, grandchild.parse().unwrap(), &update)
            .expect("descendant is in lineage");
        // ...but not a sibling/unrelated task, itself, or its parent.
        for target in [12, 10, 1] {
            let err = broker.update_task(&worker, target, &update).unwrap_err();
            assert!(err.contains("lineage"), "target {target}: {err}");
        }
        assert_eq!(updated.lock().unwrap().len(), 1, "denials never reach the host");
    }

    #[test]
    fn update_task_sandbox_respects_the_orchestration_policy() {
        let (plane, updated) = update_plane();
        let policy = OrchestrationPolicy {
            allow_sandboxes: vec!["worker".to_owned()],
            ..base_policy()
        };
        let broker = SpawnBroker::new(policy, "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        // `local` is denied by default: a resident can never un-sandbox a task.
        let err = broker.update_task("1", 11, &sandbox_update("local")).unwrap_err();
        assert!(err.contains("denied"), "got {err}");
        // Anything outside a non-empty allow-list is refused too.
        let err = broker.update_task("1", 11, &sandbox_update("wide-open")).unwrap_err();
        assert!(err.contains("denied"), "got {err}");
        broker
            .update_task("1", 11, &sandbox_update("worker"))
            .expect("an allowed sandbox passes the broker gate");
        assert_eq!(updated.lock().unwrap().len(), 1);
    }

    #[test]
    fn update_task_assignee_respects_deny_agents() {
        let (plane, updated) = update_plane();
        let policy = OrchestrationPolicy {
            deny_agents: vec!["claude-resident".to_owned()],
            ..base_policy()
        };
        let broker = SpawnBroker::new(policy, "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        let update = TaskUpdate {
            assignee: Some("claude-resident".to_owned()),
            ..Default::default()
        };
        let err = broker.update_task("1", 11, &update).unwrap_err();
        assert!(err.contains("denied"), "got {err}");
        assert!(updated.lock().unwrap().is_empty());
    }

    #[test]
    fn update_task_refuses_empty_oversized_and_unwired() {
        let unwired = SpawnBroker::new(base_policy(), "1", MockLauncher::new());
        let update = TaskUpdate {
            max_tool_calls: Some(5),
            ..Default::default()
        };
        assert_eq!(unwired.update_task("1", 11, &update).unwrap_err(), RESULTS_UNAVAILABLE);

        let (plane, updated) = update_plane();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        assert!(broker.update_task("1", 11, &TaskUpdate::default()).is_err());
        let huge = TaskUpdate {
            body_addendum: Some("x".repeat(MAX_BODY_ADDENDUM_BYTES + 1)),
            ..Default::default()
        };
        assert!(broker.update_task("1", 11, &huge).unwrap_err().contains("bytes"));
        assert!(updated.lock().unwrap().is_empty());
    }

    fn section_update(heading: &str, content: &str) -> TaskUpdate {
        TaskUpdate {
            section: Some(SectionUpdate {
                heading: heading.to_owned(),
                content: content.to_owned(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn update_task_section_is_own_resident_task_and_named_sections_only() {
        let (plane, updated) = update_plane();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        // The root replaces its own Current state / Current instructions.
        broker
            .update_task("1", 1, &section_update("Current state (2026-12-05)", "- idle"))
            .expect("own Current state");
        broker
            .update_task("1", 1, &section_update("Current instructions", "Do Z."))
            .expect("own Current instructions");
        // Never another task, even one the root may otherwise update.
        let err = broker
            .update_task("1", 11, &section_update("Current state", "x"))
            .unwrap_err();
        assert!(err.contains("own resident task"), "{err}");
        // Never the standing brief, or a lookalike heading.
        for heading in ["Resident orchestrator", "Current statement", "Operator decisions"] {
            let err = broker
                .update_task("1", 1, &section_update(heading, "x"))
                .unwrap_err();
            assert!(err.contains("not replaceable"), "{heading}: {err}");
        }
        // Bounded, and no forged headings.
        let err = broker
            .update_task("1", 1, &section_update("Current state", &"x".repeat(MAX_SECTION_BYTES + 1)))
            .unwrap_err();
        assert!(err.contains("bytes"), "{err}");
        let err = broker
            .update_task("1", 1, &section_update("Current state", "a\n## Standing brief\nb"))
            .unwrap_err();
        assert!(err.contains("heading"), "{err}");
        // A worker may not set a section on its own task either.
        let worker = broker.run_subtask("1", "10").expect("spawn worker");
        let err = broker
            .update_task(&worker, 10, &section_update("Current state", "x"))
            .unwrap_err();
        assert!(err.contains("denied"), "{err}");
        assert_eq!(updated.lock().unwrap().len(), 2, "denials never reach the host");
    }

    #[test]
    fn update_task_refuses_an_addendum_to_the_callers_own_brief() {
        let (plane, updated) = update_plane();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        let addendum = TaskUpdate {
            body_addendum: Some("### Operator decisions (relaunch 18)".to_owned()),
            ..Default::default()
        };
        let err = broker.update_task("1", 1, &addendum).unwrap_err();
        assert!(err.contains("own brief"), "{err}");
        broker
            .update_task("1", 11, &addendum)
            .expect("another task's brief may still get an addendum");
        assert_eq!(updated.lock().unwrap().len(), 1);
    }

    #[test]
    fn rpc_update_task_parses_section_arguments() {
        let (plane, updated) = update_plane();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        let call = |args: Value| {
            broker.handle_rpc(
                "1",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": UPDATE_TASK_TOOL, "arguments": args}}),
            )
        };
        let resp = call(json!({"id": 1, "section": " Current instructions ", "section_body": "Do Z."}));
        assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
        assert_eq!(
            updated.lock().unwrap()[0].2.section,
            Some(SectionUpdate {
                heading: "Current instructions".to_owned(),
                content: "Do Z.".to_owned(),
            })
        );
        for bad in [
            json!({"id": 1, "section": "Current state"}),
            json!({"id": 1, "section_body": "x"}),
            json!({"id": 1, "section": "", "section_body": "x"}),
            json!({"id": 1, "section": 3, "section_body": "x"}),
        ] {
            let resp = call(bad.clone());
            assert_eq!(resp["error"]["code"], json!(-32602), "{bad} -> {resp}");
        }
        let resp = call(json!({"id": 1, "section": "Standing", "section_body": "x"}));
        assert_eq!(resp["result"]["isError"], json!(true), "{resp}");
        assert_eq!(updated.lock().unwrap().len(), 1);
    }

    #[test]
    fn rpc_update_task_parses_arguments_and_rejects_bad_bounds() {
        let (plane, updated) = update_plane();
        let broker = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(plane, PathBuf::from("/proj/a"));
        let call = |args: Value| {
            broker.handle_rpc(
                "1",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": UPDATE_TASK_TOOL, "arguments": args}}),
            )
        };
        let resp = call(json!({"id": 11, "assignee": "codex", "max_seconds": "none",
                               "max_continuations": 0, "body_addendum": "also do Y"}));
        assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
        {
            let calls = updated.lock().unwrap();
            let update = &calls[0].2;
            assert_eq!(update.assignee.as_deref(), Some("codex"));
            assert_eq!(update.max_seconds, Some(MaxSeconds::Keyword("none".to_owned())));
            assert_eq!(update.max_continuations, Some(0));
            assert_eq!(update.body_addendum.as_deref(), Some("also do Y"));
        }
        for bad in [
            json!({"id": 11, "idle_timeout": 0}),
            json!({"id": 11, "max_seconds": "forever"}),
            json!({"id": 11, "max_tool_calls": -3}),
            json!({"assignee": "codex"}),
        ] {
            let resp = call(bad.clone());
            assert_eq!(resp["error"]["code"], json!(-32602), "{bad} -> {resp}");
        }
        // A cross-project id is a tool error, not a write.
        let resp = call(json!({"id": 99, "max_tool_calls": 5}));
        assert_eq!(resp["result"]["isError"], json!(true));
        assert_eq!(updated.lock().unwrap().len(), 1);
    }
    // --- verify_subtask (task #1580) -------------------------------------

    /// Records every `verify` call that reached the host seam.
    #[derive(Clone, Default)]
    struct StubSubtaskHost {
        verified: Arc<Mutex<Vec<(String, String, Duration, usize)>>>,
        logged: Arc<Mutex<Vec<(String, String, usize)>>>,
        cancelled: Arc<Mutex<Vec<(String, String, String)>>>,
        asked: Arc<Mutex<Vec<(String, String, u64)>>>,
        /// `user_answer` returns an answer from this poll on (`None`: never).
        answer_after: Option<u32>,
        answer_polls: Arc<Mutex<u32>>,
        ended: Arc<Mutex<Vec<(String, bool)>>>,
    }

    impl SubtaskHost for StubSubtaskHost {
        fn verify(
            &self,
            project: &Path,
            id: &str,
            timeout: Duration,
            tail_lines: usize,
        ) -> Result<VerifyReport, String> {
            self.verified.lock().unwrap().push((
                project.display().to_string(),
                id.to_owned(),
                timeout,
                tail_lines,
            ));
            Ok(VerifyReport {
                passed: false,
                exit_code: Some(101),
                timed_out: false,
                output_capped: false,
                commands_run: vec!["cargo test".to_owned()],
                output_tail: "test result: FAILED\nGITHUB_TOKEN=leaked-value".to_owned(),
            })
        }

        fn liveness(&self, _project: &Path, id: &str) -> Result<SubtaskLiveness, String> {
            Ok(SubtaskLiveness {
                status: "running".to_owned(),
                primitive: Some("microsandbox".to_owned()),
                box_name: Some(format!("varda-sbx-{id}")),
                box_state: Some("running".to_owned()),
                seconds_since_output: Some(12),
                ..Default::default()
            })
        }

        fn cancel(&self, project: &Path, id: &str, reason: &str) -> Result<CancelOutcome, String> {
            self.cancelled.lock().unwrap().push((
                project.display().to_string(),
                id.to_owned(),
                reason.to_owned(),
            ));
            Ok(CancelOutcome {
                previous_status: "running".to_owned(),
                box_name: Some(format!("varda-sbx-{id}")),
                teardown_errors: Vec::new(),
                run_aborted: false,
            })
        }

        fn ask_user(&self, _project: &Path, id: &str, question: &str, deadline_secs: u64) -> Result<(), String> {
            self.asked.lock().unwrap().push((id.to_owned(), question.to_owned(), deadline_secs));
            Ok(())
        }

        fn user_answer(&self, _project: &Path, _id: &str) -> Result<Option<String>, String> {
            let mut polls = self.answer_polls.lock().unwrap();
            *polls += 1;
            Ok(self
                .answer_after
                .filter(|after| *polls >= *after)
                .map(|_| "yes, merge it".to_owned()))
        }

        fn end_user_request(&self, _project: &Path, id: &str, answered: bool) {
            self.ended.lock().unwrap().push((id.to_owned(), answered));
        }

        fn log_tail(&self, project: &Path, id: &str, tail_lines: usize) -> Result<SubtaskLog, String> {
            self.logged.lock().unwrap().push((project.display().to_string(), id.to_owned(), tail_lines));
            Ok(SubtaskLog {
                session_id: Some("s-1".to_owned()),
                sessions: 2,
                truncated: true,
                tail: "working\nauth via ghp_0123456789abcdefghijABCDEFGHIJ\ndone".to_owned(),
            })
        }
    }

    fn host_broker(root: &str, host: StubSubtaskHost) -> SpawnBroker<MockLauncher> {
        SpawnBroker::new(base_policy(), root, MockLauncher::new())
            .with_task_control_plane(StubControlPlane::new(), PathBuf::from("/proj/a"))
            .with_subtask_host(host)
    }

    #[test]
    fn verify_subtask_refuses_a_task_outside_the_callers_lineage() {
        let host = StubSubtaskHost::default();
        let broker = host_broker("1", host.clone());
        let worker = broker.run_subtask("1", "10").unwrap();
        let sibling = broker.run_subtask("1", "11").unwrap();
        let err = broker.verify_subtask(&worker, &sibling, None, None).unwrap_err();
        assert!(err.contains("lineage"), "{err}");
        let err = broker.verify_subtask(&worker, &worker, None, None).unwrap_err();
        assert!(err.contains("lineage"), "{err}");
        assert!(host.verified.lock().unwrap().is_empty(), "denials never reach the host");
        // The root may verify its own children (and anything in its project).
        broker.verify_subtask("1", &worker, None, None).unwrap();
        assert_eq!(host.verified.lock().unwrap()[0].0, "/proj/a");
    }

    #[test]
    fn verify_subtask_clamps_timeout_and_tail_and_is_unavailable_unwired() {
        let host = StubSubtaskHost::default();
        let broker = host_broker("1", host.clone());
        broker
            .verify_subtask("1", "10", Some(Duration::from_secs(86_400)), Some(1_000_000))
            .unwrap();
        broker.verify_subtask("1", "10", Some(Duration::ZERO), Some(0)).unwrap();
        broker.verify_subtask("1", "10", None, None).unwrap();
        let calls = host.verified.lock().unwrap();
        assert_eq!((calls[0].2, calls[0].3), (MAX_VERIFY_TIMEOUT, MAX_TAIL_LINES));
        assert_eq!((calls[1].2, calls[1].3), (Duration::from_secs(1), 1));
        assert_eq!((calls[2].2, calls[2].3), (DEFAULT_VERIFY_TIMEOUT, DEFAULT_TAIL_LINES));

        let unwired = SpawnBroker::new(base_policy(), "1", MockLauncher::new());
        assert_eq!(unwired.verify_subtask("1", "10", None, None).unwrap_err(), RESULTS_UNAVAILABLE);
        // Project wired but no host seam: the default impl is unavailable too.
        let no_host = SpawnBroker::new(base_policy(), "1", MockLauncher::new())
            .with_task_control_plane(StubControlPlane::new(), PathBuf::from("/proj/a"));
        assert_eq!(no_host.verify_subtask("1", "10", None, None).unwrap_err(), RESULTS_UNAVAILABLE);
    }

    #[test]
    fn rpc_verify_subtask_returns_the_report_and_requires_an_id() {
        let broker = host_broker("1", StubSubtaskHost::default());
        let call = |args: Value| {
            broker.handle_rpc(
                "1",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": VERIFY_SUBTASK_TOOL, "arguments": args}}),
            )
        };
        let resp = call(json!({"subtask_id": "10", "timeout_seconds": 60}));
        assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
        let report: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(report["subtask_id"], json!("10"));
        assert_eq!(report["exit_code"], json!(101));
        assert_eq!(report["passed"], json!(false));
        assert_eq!(call(json!({}))["error"]["code"], json!(-32602));
    }
    #[test]
    fn verify_subtask_output_is_redacted() {
        let broker = host_broker("1", StubSubtaskHost::default());
        let report = broker.verify_subtask("1", "10", None, None).unwrap();
        assert!(!report.output_tail.contains("leaked-value"), "{}", report.output_tail);
    }

    // --- subtask_log (task #1581) ----------------------------------------

    #[test]
    fn subtask_log_refuses_outside_lineage_and_redacts_the_tail() {
        let host = StubSubtaskHost::default();
        let broker = host_broker("1", host.clone());
        let worker = broker.run_subtask("1", "10").unwrap();
        let sibling = broker.run_subtask("1", "11").unwrap();
        let err = broker.subtask_log(&worker, &sibling, None).unwrap_err();
        assert!(err.contains("lineage"), "{err}");
        assert!(host.logged.lock().unwrap().is_empty());

        let log = broker.subtask_log("1", &worker, Some(10_000)).unwrap();
        assert!(!log.tail.contains("ghp_0123"), "{}", log.tail);
        assert!(log.tail.contains("<redacted>"), "{}", log.tail);
        assert_eq!(log.tail.lines().count(), 3);
        assert_eq!(host.logged.lock().unwrap()[0].2, MAX_TAIL_LINES);

        let unwired = SpawnBroker::new(base_policy(), "1", MockLauncher::new());
        assert_eq!(unwired.subtask_log("1", "10", None).unwrap_err(), RESULTS_UNAVAILABLE);
    }

    #[test]
    fn rpc_subtask_log_returns_the_redacted_tail() {
        let broker = host_broker("1", StubSubtaskHost::default());
        let resp = broker.handle_rpc(
            "1",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": SUBTASK_LOG_TOOL, "arguments": {"subtask_id": "10"}}}),
        );
        assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("ghp_0123"), "{text}");
        let log: Value = serde_json::from_str(text).unwrap();
        assert_eq!(log["subtask_id"], json!("10"));
        assert_eq!(log["sessions"], json!(2));
    }

    #[test]
    fn subtask_result_recap_is_redacted_like_the_log() {
        let results = MockResults::new(|_, _| Some(TaskStatus::Done))
            .with_recap("child", "## Recap\nused GITHUB_TOKEN=abc123 to push\n");
        let broker = SpawnBroker::new(base_policy(), "root", MockLauncher::new()).with_results(results);
        let result = broker.subtask_result("child").unwrap();
        let recap = result["recap"].as_str().unwrap();
        assert!(!recap.contains("abc123"), "{recap}");
    }
    // --- subtask_status + cancel_subtask (task #1582) --------------------

    #[test]
    fn subtask_status_refuses_outside_lineage_and_reports_in_process_liveness() {
        let broker = host_broker("1", StubSubtaskHost::default());
        let worker = broker.run_subtask("1", "10").unwrap();
        let sibling = broker.run_subtask("1", "11").unwrap();
        let err = broker.subtask_status(&worker, &sibling).unwrap_err();
        assert!(err.contains("lineage"), "{err}");

        let status = broker.subtask_status("1", &worker).unwrap();
        assert_eq!(status.box_state.as_deref(), Some("running"));
        assert_eq!(status.seconds_since_output, Some(12));
        assert_eq!(status.run_live, None, "MockLauncher registers no handle");
    }

    #[tokio::test]
    async fn subtask_status_reports_a_live_then_finished_in_process_run() {
        let state = SharedSpawnState::new();
        let broker = SpawnBroker::with_shared_state(base_policy(), "1", 0, state.clone(), MockLauncher::new())
            .with_task_control_plane(StubControlPlane::new(), PathBuf::from("/proj/a"))
            .with_subtask_host(StubSubtaskHost::default());
        let worker = broker.run_subtask("1", "10").unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        state.insert_handle(worker.clone(), tokio::spawn(async move {
            let _ = rx.await;
        }));
        assert_eq!(broker.subtask_status("1", &worker).unwrap().run_live, Some(true));
        tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while state.has_live_handle(&worker) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the handle finishes promptly");
        assert_eq!(broker.subtask_status("1", &worker).unwrap().run_live, Some(false));
    }

    #[tokio::test]
    async fn cancel_subtask_aborts_the_run_releases_the_slot_and_marks_failed() {
        let state = SharedSpawnState::new();
        let host = StubSubtaskHost::default();
        let broker = SpawnBroker::with_shared_state(base_policy(), "1", 0, state.clone(), MockLauncher::new())
            .with_task_control_plane(StubControlPlane::new(), PathBuf::from("/proj/a"))
            .with_subtask_host(host.clone());
        let worker = broker.run_subtask("1", "10").unwrap();
        assert_eq!(broker.children_of("1"), 1);
        // A run that would never finish on its own.
        state.insert_handle(worker.clone(), tokio::spawn(std::future::pending::<()>()));

        let outcome = broker.cancel_subtask("1", &worker, "wedged after 40 min").unwrap();
        assert!(outcome.run_aborted);
        assert_eq!(outcome.box_name.as_deref(), Some("varda-sbx-10"));
        assert_eq!(broker.children_of("1"), 0, "the fan-out slot is released");
        assert_eq!(
            host.cancelled.lock().unwrap()[0],
            ("/proj/a".to_owned(), "10".to_owned(), "wedged after 40 min".to_owned())
        );
        let handle = state.drain_handles().pop().unwrap().1;
        let joined = tokio::time::timeout(Duration::from_secs(5), handle).await.unwrap();
        assert!(joined.unwrap_err().is_cancelled());
    }

    #[test]
    fn cancel_subtask_is_only_for_the_callers_own_descendants() {
        let host = StubSubtaskHost::default();
        let broker = host_broker("1", host.clone());
        let worker = broker.run_subtask("1", "10").unwrap();
        let sibling = broker.run_subtask("1", "11").unwrap();
        // Even the root may not cancel a project task it never spawned...
        let err = broker.cancel_subtask("1", "42", "stop").unwrap_err();
        assert!(err.contains("not a subtask"), "{err}");
        // ...a worker may not cancel a sibling, itself, or its parent...
        for target in [sibling.as_str(), worker.as_str(), "1"] {
            let err = broker.cancel_subtask(&worker, target, "stop").unwrap_err();
            assert!(err.contains("not a subtask"), "{target}: {err}");
        }
        // ...and a reason is mandatory and bounded.
        assert!(broker.cancel_subtask("1", &worker, "  ").is_err());
        let long = "x".repeat(MAX_CANCEL_REASON_BYTES + 1);
        assert!(broker.cancel_subtask("1", &worker, &long).is_err());
        assert!(host.cancelled.lock().unwrap().is_empty(), "denials never reach the host");
    }

    #[tokio::test]
    async fn rpc_cancel_and_status_require_their_arguments() {
        let state = SharedSpawnState::new();
        let broker = SpawnBroker::with_shared_state(base_policy(), "1", 0, state.clone(), MockLauncher::new())
            .with_task_control_plane(StubControlPlane::new(), PathBuf::from("/proj/a"))
            .with_subtask_host(StubSubtaskHost::default());
        let worker = broker.run_subtask("1", "10").unwrap();
        // cancel only stops a live in-process run, so register one (MockLauncher
        // does not).
        state.insert_handle(worker.clone(), tokio::spawn(std::future::pending::<()>()));
        let call = |name: &str, args: Value| {
            broker.handle_rpc(
                "1",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": name, "arguments": args}}),
            )
        };
        assert_eq!(call(CANCEL_SUBTASK_TOOL, json!({"subtask_id": worker}))["error"]["code"], json!(-32602));
        assert_eq!(call(SUBTASK_STATUS_TOOL, json!({}))["error"]["code"], json!(-32602));
        let resp = call(CANCEL_SUBTASK_TOOL, json!({"subtask_id": worker, "reason": "superseded"}));
        assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
        let resp = call(SUBTASK_STATUS_TOOL, json!({"subtask_id": worker}));
        let status: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(status["box_state"], json!("running"));
    }

    #[test]
    fn cancel_subtask_refuses_a_descendant_with_no_live_in_process_run() {
        // A descendant the broker already finished (no live handle) may since have
        // been resumed by a human; cancel must not tear that session down (#1611).
        let host = StubSubtaskHost::default();
        let broker = host_broker("1", host.clone());
        let worker = broker.run_subtask("1", "10").unwrap();
        let err = broker.cancel_subtask("1", &worker, "superseded").unwrap_err();
        assert!(err.contains("no in-flight run"), "{err}");
        assert!(host.cancelled.lock().unwrap().is_empty(), "denials never reach the host");
    }

    // --- request_user (task #1583) ---------------------------------------

    fn asking_broker(host: StubSubtaskHost) -> SpawnBroker<MockLauncher> {
        fast_timing(host_broker("7", host))
    }

    #[test]
    fn request_user_blocks_until_the_answer_then_closes_the_request() {
        let host = StubSubtaskHost {
            answer_after: Some(3),
            ..Default::default()
        };
        let broker = asking_broker(host.clone());
        let answer = broker.request_user("7", None, "  Merge #12?  ", None).unwrap();
        assert_eq!(answer, UserAnswer { answered: true, timed_out: false, answer: Some("yes, merge it".to_owned()) });
        assert_eq!(*host.answer_polls.lock().unwrap(), 3, "polled until answered, not before");
        assert_eq!(host.asked.lock().unwrap()[0], ("7".to_owned(), "Merge #12?".to_owned(), 900));
        assert_eq!(*host.ended.lock().unwrap(), [("7".to_owned(), true)]);
    }

    #[test]
    fn request_user_times_out_within_its_bound_and_restores_the_task() {
        let host = StubSubtaskHost::default();
        let broker = asking_broker(host.clone());
        let started = Instant::now();
        let answer = broker
            .request_user("7", None, "anyone?", Some(Duration::from_secs(1)))
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(answer.timed_out && !answer.answered && answer.answer.is_none());
        assert_eq!(*host.ended.lock().unwrap(), [("7".to_owned(), false)]);
        // An absurd timeout is clamped to the ceiling before reaching the host.
        let host = StubSubtaskHost { answer_after: Some(1), ..Default::default() };
        asking_broker(host.clone()).request_user("7", None, "q", Some(Duration::from_secs(86_400))).unwrap();
        assert_eq!(host.asked.lock().unwrap()[0].2, MAX_REQUEST_USER_TIMEOUT.as_secs());
    }

    #[test]
    fn request_user_is_only_for_the_callers_own_task() {
        let host = StubSubtaskHost { answer_after: Some(1), ..Default::default() };
        let broker = asking_broker(host.clone());
        let worker = broker.run_subtask("7", "10").unwrap();
        // The root cannot pause its own subtask, nor any other task...
        for other in [worker.as_str(), "99"] {
            let err = broker.request_user("7", Some(other), "q", None).unwrap_err();
            assert!(err.contains("own task"), "{other}: {err}");
        }
        // ...and a worker cannot pause its parent.
        let err = broker.request_user(&worker, Some("7"), "q", None).unwrap_err();
        assert!(err.contains("own task"), "{err}");
        assert!(host.asked.lock().unwrap().is_empty(), "denials never reach the host");
        // Naming itself explicitly is fine; a worker asks about its own task.
        broker.request_user(&worker, Some(&worker), "q", None).unwrap();
        assert_eq!(host.asked.lock().unwrap()[0].0, worker);
        // Empty / oversized questions and an unwired broker are refused.
        assert!(broker.request_user("7", None, " ", None).is_err());
        assert!(broker.request_user("7", None, &"q".repeat(MAX_QUESTION_BYTES + 1), None).is_err());
        let unwired = SpawnBroker::new(base_policy(), "7", MockLauncher::new());
        assert_eq!(unwired.request_user("7", None, "q", None).unwrap_err(), RESULTS_UNAVAILABLE);
    }

    #[test]
    fn rpc_request_user_returns_the_answer_and_refuses_another_task() {
        let host = StubSubtaskHost { answer_after: Some(1), ..Default::default() };
        let broker = asking_broker(host);
        let call = |args: Value| {
            broker.handle_rpc(
                "7",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": REQUEST_USER_TOOL, "arguments": args}}),
            )
        };
        assert_eq!(call(json!({}))["error"]["code"], json!(-32602));
        let resp = call(json!({"question": "q", "task_id": 99}));
        assert_eq!(resp["result"]["isError"], json!(true), "{resp}");
        let resp = call(json!({"question": "Merge?", "timeout_seconds": 5}));
        let answer: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(answer["answer"], json!("yes, merge it"));
    }
}
