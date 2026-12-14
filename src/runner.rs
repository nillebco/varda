//! End-to-end task execution flow.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::time;
use uuid::Uuid;

use crate::acp::AcpSubprocessClient;
use crate::agent::{
    AgentClient, AgentRunRequest, AgentRunResult, parse_blocked_commands, parse_files_touched,
    recap_requires_user_interaction,
};
use crate::config::Config;
use crate::task::{TaskDocument, TaskStatus, load_task};

/// Maximum bytes of session log content embedded in the interpretation prompt body.
/// Larger logs are truncated, keeping the tail (most recent activity).
const INTERPRETATION_LOG_BUDGET: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    pub status: TaskStatus,
    pub recap_path: PathBuf,
    pub session_log_path: PathBuf,
    /// Absolute paths the agent reported under the `Files touched` heading of
    /// its recap. Varda commits these in the project repo; the agent does not.
    pub files_touched: Vec<PathBuf>,
    /// M12: commands the agent reported under the `Blocked commands` heading of
    /// its recap — denied by its permission layer because they were not on the
    /// task's `allow_commands`. Surfaced so an orchestrator can widen the
    /// allowlist and re-run without an interactive approver.
    pub blocked_commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanOutcome {
    pub plan_path: PathBuf,
}

/// Run `fut` under the resolved execution ceiling. `Some(secs)` enforces a hard
/// `time::timeout`; `None` (`max_seconds = "none"`, or `timeout_seconds = 0`)
/// runs it unbounded. `Err(Elapsed)` is returned only when a finite ceiling is
/// hit, so callers keep treating that as the timeout path.
///
/// M10 increment: this makes `defaults.effective_max_seconds()` actually honored
/// so a run can opt out of the hard kill. The full cooperative model (idle
/// watchdog, auto-resume loop, operation budget) builds on top of this seam.
async fn run_under_ceiling<F, T>(
    max_seconds: Option<u64>,
    fut: F,
) -> Result<T, tokio::time::error::Elapsed>
where
    F: std::future::Future<Output = T>,
{
    match max_seconds {
        Some(secs) => time::timeout(Duration::from_secs(secs), fut).await,
        None => Ok(fut.await),
    }
}

/// How often the idle watchdog samples the session log for growth. Small enough
/// that sub-second-precision tests observe a cancel promptly; the sampled work
/// is a single `stat`, so the cadence is cheap.
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Why a watched session stopped early (i.e. before the agent future resolved).
/// Both variants cancel the in-flight session, but they carry different intent:
/// an idle stall is a wedged/hung child (hard cancel), while a budget stop is a
/// graceful checkpoint against the soft total ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionKill {
    /// The session produced no output for `idle_secs` seconds — the M10 idle
    /// watchdog fired. This is what catches `PendingAgentClient`-style hangs
    /// cheaply, where the old duration kill would have waited out the full ceiling.
    Idle { idle_secs: u64 },
    /// The soft total ceiling (`effective_max_seconds`) was reached. A graceful
    /// checkpoint: the loop stops and the task is marked `needs_user`, never killed
    /// mid-edit.
    Budget { max_secs: u64 },
}

/// Run an agent session `fut` under the M10 idle watchdog.
///
/// The agent's acp streaming path appends every stdout/stderr chunk to the
/// session log, so a growing log is a direct proxy for a productive run. This
/// polls the log's size on [`IDLE_POLL_INTERVAL`]. For agents known to stream
/// output, a run is cancelled after `idle_timeout` of no growth. For buffered or
/// unknown agents, log silence is not enough evidence that the child is wedged,
/// so the child future and the cumulative `max_seconds` ceiling are the liveness
/// bounds. `max_seconds` layers the soft total ceiling on top: on reaching it the
/// session stops with [`SessionKill::Budget`] (a graceful checkpoint), distinct
/// from the idle stall.
async fn run_session_watched<F>(
    idle_timeout: Duration,
    max_seconds: Option<u64>,
    log_path: &Path,
    streams_output: bool,
    fut: F,
) -> Result<Result<AgentRunResult>, SessionKill>
where
    F: std::future::Future<Output = Result<AgentRunResult>>,
{
    tokio::pin!(fut);

    let log_size = || fs::metadata(log_path).map(|m| m.len()).unwrap_or(0);
    let deadline = max_seconds.map(|secs| Instant::now() + Duration::from_secs(secs));
    let mut last_size = log_size();
    let mut last_activity = Instant::now();
    let mut ticker = time::interval(IDLE_POLL_INTERVAL);
    // The first tick fires immediately; consume it so the loop paces on real waits.
    ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            output = &mut fut => return Ok(output),
            _ = ticker.tick() => {
                let now = Instant::now();
                let size = log_size();
                if size != last_size {
                    last_size = size;
                    last_activity = now;
                }
                if let Some(deadline) = deadline
                    && now >= deadline {
                        return Err(SessionKill::Budget {
                            max_secs: max_seconds.unwrap_or_default(),
                        });
                    }
                if streams_output && now.duration_since(last_activity) >= idle_timeout {
                    return Err(SessionKill::Idle {
                        idle_secs: idle_timeout.as_secs(),
                    });
                }
            }
        }
    }
}

/// The M10 cooperative bounds resolved once per run so the idle watchdog, the
/// soft total ceiling, the auto-resume loop, and the tool-call budget share a
/// single source of truth.
///
/// Precedence: a per-task frontmatter override wins over the corresponding
/// `defaults.*` value; an unset override falls back to the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OperationBounds {
    idle_timeout: Duration,
    max_seconds: Option<u64>,
    /// Max auto-resume hops (fresh continuation sessions) before stopping with
    /// `needs_user`. `0` disables auto-resume (a single session only).
    max_continuations: u32,
    /// Tool-call budget across the whole task. `0` = unlimited. RESERVED — NOT yet
    /// enforced: there is no per-run tool-call signal from the agent stream to count
    /// against it; a non-zero value is surfaced as a warning and otherwise ignored.
    max_tool_calls: u64,
}

impl OperationBounds {
    /// Resolve the bounds for this run, letting the task frontmatter override any
    /// of the four defaults. `frontmatter` is the task being run.
    fn resolve(config: &Config, frontmatter: &crate::task::TaskFrontmatter) -> Self {
        let bounds = &frontmatter.bounds;
        let idle_timeout = Duration::from_secs(
            bounds
                .idle_timeout
                .unwrap_or(config.defaults.idle_timeout_seconds),
        );
        let max_seconds = match &bounds.max_seconds {
            Some(over) => {
                crate::config::effective_max_seconds(over, config.defaults.timeout_seconds)
            }
            None => config.defaults.effective_max_seconds(),
        };
        Self {
            idle_timeout,
            max_seconds,
            max_continuations: bounds
                .max_continuations
                .unwrap_or(config.defaults.max_continuations),
            max_tool_calls: bounds
                .max_tool_calls
                .unwrap_or(config.defaults.max_tool_calls),
        }
    }
}

/// Normalize one watched session's raw result into the run's `session_outcome`:
/// `Ok(result)` on a natural end (carrying any resume command), or `Err(recap)`
/// for the idle-kill / budget-stop / agent-error terminal paths. Extracted so
/// the interactive single-shot and the headless auto-resume loop share the exact
/// same recap wording and downstream status semantics.
fn single_session_outcome(
    agent_result: Result<Result<AgentRunResult>, SessionKill>,
    session_id: &str,
    session_log_path: &Path,
    task_path: &Path,
) -> Result<Result<AgentRunResult, AgentRunResult>> {
    Ok(match agent_result {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(error)) => {
            append_session_log(session_log_path, &format!("\nerror:\n{error:#}\n"))?;
            Err(AgentRunResult {
                recap: format!(
                    "# Agent Run Failed\n\nThe agent failed while processing `{}`.\n\nError: {error}\n\nSession ID: `{session_id}`\n\nSession log: [{}]({})",
                    task_path.display(),
                    session_log_path.display(),
                    session_log_path.display()
                ),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            })
        }
        Err(SessionKill::Idle { idle_secs }) => {
            append_session_log(
                session_log_path,
                &format!(
                    "\nidle_watchdog:\nno output for {idle_secs} seconds; session cancelled\nlong_running_task_requested=true\n"
                ),
            )?;
            Err(AgentRunResult {
                recap: format!(
                    "# Agent Run Timed Out\n\nThe agent produced no output for {idle_secs} seconds while processing `{}`, so Varda's idle watchdog cancelled the wedged session.\n\nWhat completed: the session log was preserved for inspection.\n\nWhat remains: delegate the unfinished work to a Varda long-running runner task, then resume the agent after the complete runner output is available.\n\nBlockers: the session stalled with no output.\n\nUser interaction required: no.\n\nSuggested next agent: runner.\n\nSession ID: `{session_id}`\n\nSession log: [{}]({})",
                    task_path.display(),
                    session_log_path.display(),
                    session_log_path.display()
                ),
                requires_user: false,
                suggested_agent: Some("runner".to_owned()),
                resume_command: None,
            })
        }
        Err(SessionKill::Budget { max_secs }) => {
            append_session_log(
                session_log_path,
                &format!(
                    "\nbudget:\nsoft ceiling of {max_secs} seconds reached; stopping gracefully for user review\n"
                ),
            )?;
            // A graceful checkpoint, NOT a failure: mark the task needs_user with the
            // accumulated recap rather than killing it mid-work.
            Err(AgentRunResult {
                recap: format!(
                    "# Operation Budget Reached\n\nThe agent reached the configured {max_secs} second soft ceiling while processing `{}`. Varda stopped the run gracefully so no edit was interrupted mid-flight.\n\nWhat remains: review the partial progress in the session log and re-run to continue.\n\nUser interaction required: yes.\n\nSession ID: `{session_id}`\n\nSession log: [{}]({})",
                    task_path.display(),
                    session_log_path.display(),
                    session_log_path.display()
                ),
                requires_user: true,
                suggested_agent: None,
                resume_command: None,
            })
        }
    })
}

/// Join accumulated hop recaps in order, then the final hop's recap last.
fn combine_recaps(prior: &[String], last: &str) -> String {
    let mut parts: Vec<&str> = prior.iter().map(String::as_str).collect();
    parts.push(last);
    parts.join("\n\n---\n\n")
}

fn recorded_boot_state(log_path: &Path) -> Option<bool> {
    let log = fs::read_to_string(log_path).ok()?;
    log.lines().rev().find_map(|line| match line {
        "sandbox_relay_connected=true" => Some(true),
        "sandbox_relay_connected=false" => Some(false),
        _ => None,
    })
}

fn recap_reports_pending_verification(recap: &str) -> bool {
    let lower = recap.to_ascii_lowercase();
    let pending = [
        "waiting on cargo check",
        "waiting for cargo check",
        "waiting on cargo test",
        "waiting for cargo test",
        "waiting on the build",
        "waiting for the build",
        "waiting on verification",
        "waiting for verification",
        "before running the test suite",
        "i'll continue as soon as",
    ];
    pending.iter().any(|needle| lower.contains(needle))
}

/// M10 multi-hop auto-resume loop (headless runs only).
///
/// Runs the first (already-built) watched session, then — while the agent hands
/// back a resume command AND does not ask for the user AND the `max_continuations`
/// ceiling is not yet reached — dispatches a FRESH continuation session seeded
/// with that command, looping until the agent reports done or a bound stops it.
///
/// Semantics preserved for the single-hop case: with no resume command the very
/// first session's outcome is returned verbatim, so pre-M10 behavior (and every
/// existing test) is unchanged. Recaps from each hop are preserved in order;
/// hitting `max_continuations` with work still remaining stops gracefully with
/// `needs_user` rather than silently dropping the tail.
#[allow(clippy::too_many_arguments)]
async fn run_auto_resume_loop(
    config: &Config,
    client: &(impl AgentClient + ?Sized),
    agent_name: &str,
    role_instructions: Option<&str>,
    task_path: &Path,
    task: &mut TaskDocument,
    bounds: OperationBounds,
    timeout: Duration,
    stream: bool,
    streams_output: bool,
    first_session_id: String,
    first_session_log: PathBuf,
    first_request: AgentRunRequest,
) -> Result<Result<AgentRunResult, AgentRunResult>> {
    let mut prior_recaps: Vec<String> = Vec::new();
    let mut sid = first_session_id;
    let mut log_path = first_session_log;
    let mut request = first_request;
    let mut hop: u32 = 0;
    let mut retried_never_booted = false;
    // `max_seconds` is a TOTAL budget across ALL continuation hops, so each hop gets
    // the budget MINUS the time already spent — not the full budget again (which would
    // let a task run max_seconds * (hops + 1)). When it reaches 0 the next session
    // stops immediately on the budget path.
    let loop_started = Instant::now();

    loop {
        let remaining_secs = bounds
            .max_seconds
            .map(|total| total.saturating_sub(loop_started.elapsed().as_secs()));
        let agent_result = run_session_watched(
            bounds.idle_timeout,
            remaining_secs,
            &log_path,
            streams_output,
            client.run_task(request.clone()),
        )
        .await;

        let booted = recorded_boot_state(&log_path);
        // A terminal microVM that entered the VM but never connected its relay
        // ran no user code, so one fresh retry is safe and cannot duplicate work.
        if booted == Some(false) && !retried_never_booted {
            append_session_log(&log_path, "\nauto_retry=guest relay never connected\n")?;
            sid = Uuid::new_v4().to_string();
            log_path = session_log_path(config, &sid);
            task.frontmatter.agent_session_ids.push(sid.clone());
            task.frontmatter
                .agent_session_logs
                .push(log_path.display().to_string());
            persist_run_progress(task)?;
            write_session_log(
                &log_path,
                &format!(
                    "session_id={sid}\nagent={agent_name}\ntask={}\n[auto_retry never_booted]\n",
                    task_path.display()
                ),
            )?;
            request = AgentRunRequest {
                session_id: sid.clone(),
                session_log_path: Some(log_path.display().to_string()),
                frontmatter: task.frontmatter.clone(),
                ..request
            };
            retried_never_booted = true;
            continue;
        }

        match single_session_outcome(agent_result, &sid, &log_path, task_path)? {
            Ok(result) => {
                // Auto-resume only when explicitly enabled (max_continuations > 0).
                // A resume command exists after EVERY natural completion (the session
                // is resumable), so without this gate a normally-finished codex/copilot
                // run would be treated as "more work" and looped up to the cap.
                let more_work = bounds.max_continuations > 0
                    && result.resume_command.is_some()
                    && !result.requires_user;
                if more_work && hop < bounds.max_continuations {
                    // Continue: dispatch a FRESH continuation seeded with the
                    // captured resume command; preserve this hop's recap in order.
                    let resume_template = result
                        .resume_command
                        .clone()
                        .expect("more_work implies a resume command");
                    let resume = consume_operator_inbox(
                        &resume_template,
                        task.frontmatter.project.as_deref(),
                    )?;
                    prior_recaps.push(result.recap);
                    hop += 1;
                    sid = Uuid::new_v4().to_string();
                    log_path = session_log_path(config, &sid);
                    task.frontmatter.agent_session_ids.push(sid.clone());
                    task.frontmatter
                        .agent_session_logs
                        .push(log_path.display().to_string());
                    persist_run_progress(task)?;
                    let logged_resume = if resume_template.contains("{prompt}")
                        && resume.contains("OPERATOR STEERING INPUT")
                    {
                        "<redacted: operator inbox consumed>"
                    } else {
                        resume.as_str()
                    };
                    write_session_log(
                        &log_path,
                        &format!(
                            "session_id={sid}\nagent={agent_name}\ntask={}\nresume_command={logged_resume}\n[auto_resume hop={hop}/{}]\n",
                            task_path.display(),
                            bounds.max_continuations,
                        ),
                    )?;
                    request = AgentRunRequest {
                        agent_name: agent_name.to_owned(),
                        role_instructions: role_instructions.map(str::to_owned),
                        task_path: task_path.display().to_string(),
                        frontmatter: task.frontmatter.clone(),
                        body: String::new(),
                        timeout,
                        session_id: sid.clone(),
                        session_log_path: Some(log_path.display().to_string()),
                        interactive: false,
                        interpret: false,
                        stream,
                        resume_command: Some(resume),
                        orchestration_socket_path: None,
                        orchestration_addr: None,
                        notification_outbox: None,
                    };
                    retried_never_booted = false;
                    continue;
                }

                if more_work {
                    // Hit the max_continuations ceiling with work still remaining:
                    // stop gracefully for the user rather than dropping the tail.
                    append_session_log(
                        &log_path,
                        &format!(
                            "\nauto_resume:\nreached max_continuations={} with work remaining; stopping for user review\n",
                            bounds.max_continuations
                        ),
                    )?;
                    let combined = combine_recaps(&prior_recaps, &result.recap);
                    return Ok(Err(AgentRunResult {
                        recap: format!(
                            "# Auto-Resume Limit Reached\n\nVarda stitched {} continuation session(s) for `{}` but the agent still reported more work after the max_continuations={} ceiling. Stopping for user review.\n\nUser interaction required: yes.\n\n## Accumulated recaps\n\n{combined}",
                            hop + 1,
                            task_path.display(),
                            bounds.max_continuations,
                        ),
                        requires_user: true,
                        suggested_agent: result.suggested_agent,
                        resume_command: result.resume_command,
                    }));
                }

                // Done. Single-hop returns verbatim (pre-M10 behavior); a
                // multi-hop run stitches every hop's recap in order.
                if prior_recaps.is_empty() {
                    return Ok(Ok(result));
                }
                let combined = combine_recaps(&prior_recaps, &result.recap);
                return Ok(Ok(AgentRunResult {
                    recap: combined,
                    requires_user: result.requires_user,
                    suggested_agent: result.suggested_agent,
                    resume_command: None,
                }));
            }
            Err(failure) => {
                // Terminal kill/error. Single-hop returns verbatim so the status
                // mapping is unchanged; a multi-hop run keeps the failure recap's
                // marker PREFIX (so Failed/needs_user still resolves) and appends
                // the earlier hops for context.
                if prior_recaps.is_empty() {
                    return Ok(Err(failure));
                }
                let earlier = prior_recaps.join("\n\n---\n\n");
                let recap = format!(
                    "{}\n\n## Earlier continuation recaps\n\n{earlier}",
                    failure.recap
                );
                return Ok(Err(AgentRunResult { recap, ..failure }));
            }
        }
    }
}

/// Materialize the optional prompt slot in a resume command from the workspace inbox.
///
/// Inbox text is operator steering input, trusted at the same level as the task itself;
/// it is deliberately labelled so a resumed agent cannot confuse it with a low-trust
/// worker recap. The file is truncated after materialization to make delivery one-shot.
fn consume_operator_inbox(resume_template: &str, project: Option<&str>) -> Result<String> {
    if !resume_template.contains("{prompt}") {
        return Ok(resume_template.to_owned());
    }

    let Some(project) = project else {
        return Ok(remove_empty_prompt_slot(resume_template));
    };
    let Some(prompt) = take_operator_inbox(Path::new(project))? else {
        return Ok(remove_empty_prompt_slot(resume_template));
    };
    let quoted = crate::capability::shell_single_quote(&prompt);
    Ok(resume_template
        .replace("\"{prompt}\"", &quoted)
        .replace("{prompt}", &quoted))
}

/// Read and clear `<project>/.varda/INBOX.md`, returning its text labelled as
/// operator steering, or `None` when the inbox is absent or blank. One-shot: the
/// file is truncated once read. Used for the next continuation hop's `{prompt}`
/// slot and, for the resident, the first prompt of a fresh launch (#1633).
pub fn take_operator_inbox(project: &Path) -> Result<Option<String>> {
    let inbox_dir = project.join(".varda");
    if let Ok(metadata) = fs::symlink_metadata(&inbox_dir)
        && (!metadata.is_dir() || metadata.file_type().is_symlink())
    {
        bail!("operator inbox directory must be a real directory: {}", inbox_dir.display());
    }
    let inbox = inbox_dir.join("INBOX.md");
    let content = match open_and_clear_operator_inbox(&inbox) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", inbox.display()));
        }
    };
    if content.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(format!(
        "OPERATOR STEERING INPUT (trusted like the task definition; not a worker recap):\n\n{}",
        content.trim_end()
    )))
}

fn open_and_clear_operator_inbox(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    use std::fs::OpenOptions;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "operator inbox is not a regular file",
        ));
    }
    // A hard-linked INBOX.md passes the checks above but `set_len(0)` below would
    // truncate every other name pointing at the same inode, not just the inbox.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "operator inbox has multiple hard links; refusing to truncate a shared file",
            ));
        }
    }
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    file.set_len(0)?;
    Ok(content)
}

pub(crate) fn remove_empty_prompt_slot(template: &str) -> String {
    template
        .replace("\"{prompt}\"", "")
        .replace("{prompt}", "")
        .trim_end()
        .to_owned()
}

pub async fn run_task(
    config: &Config,
    agent_name: &str,
    role_instructions: Option<&str>,
    task_path: &Path,
    client: &(impl AgentClient + ?Sized),
    interactive: bool,
    stream: bool,
) -> Result<RunOutcome> {
    let mut task = load_task(task_path)?;

    // Hint reflects the effective ceiling (not the legacy 600s) so the agent
    // plans against its real budget instead of self-scoping early.
    let timeout = Duration::from_secs(
        config
            .defaults
            .effective_max_seconds()
            .unwrap_or(config.defaults.timeout_seconds),
    );
    let session_id = Uuid::new_v4().to_string();
    let session_log_path = session_log_path(config, &session_id);
    start_run(&mut task, &session_id, &session_log_path)?;
    crate::tracker::push::push_and_save(config, &mut task).await;

    write_session_log(
        &session_log_path,
        &format!(
            "session_id={session_id}\nagent={agent_name}\ntask={}\n",
            task_path.display()
        ),
    )?;
    let request = AgentRunRequest {
        agent_name: agent_name.to_owned(),
        role_instructions: role_instructions.map(str::to_owned),
        task_path: task_path.display().to_string(),
        frontmatter: task.frontmatter.clone(),
        body: task.body.clone(),
        timeout,
        session_id: session_id.clone(),
        session_log_path: Some(session_log_path.display().to_string()),
        interactive,
        interpret: false,
        stream,
        resume_command: None,
        orchestration_socket_path: None,
        orchestration_addr: None,
        notification_outbox: None,
    };

    // M10 cooperative model: an interactive run stays fully user-driven (no
    // watchdog) and structurally bypasses `run_auto_resume_loop`; unattended
    // residents must therefore use the headless path. A headless run is guarded
    // by the idle watchdog + soft ceiling and may stitch multiple auto-resume
    // continuations into one task.
    let bounds = OperationBounds::resolve(config, &task.frontmatter);
    if bounds.max_tool_calls > 0 {
        // Surfaced loudly rather than silently ignored: enforcement needs a per-run
        // tool-call count from the agent stream, which does not exist yet (tracked as
        // a follow-up). Time bounds (idle watchdog + max_seconds) still apply.
        eprintln!(
            "warning: max_tool_calls={} is configured but NOT yet enforced (no tool-call \
             signal from the agent run); ignoring it. Time bounds still apply.",
            bounds.max_tool_calls
        );
    }
    let streams_output = config
        .agents
        .get(agent_name)
        .and_then(|agent| agent.streams_output)
        .unwrap_or(false);
    let (session_outcome, _interactive_finalization_guard) = if interactive {
        let agent_result = Ok(run_interactive_with_notifications(config, client, request).await);
        let guard = InteractiveFinalizationGuard::activate()?;
        (
            single_session_outcome(agent_result, &session_id, &session_log_path, task_path)?,
            Some(guard),
        )
    } else {
        let outcome = run_auto_resume_loop(
            config,
            client,
            agent_name,
            role_instructions,
            task_path,
            &mut task,
            bounds,
            timeout,
            stream,
            streams_output,
            session_id.clone(),
            session_log_path.clone(),
            request,
        )
        .await?;
        (outcome, None)
    };

    let result = match session_outcome {
        Err(failure) => failure,
        Ok(session_result) if interactive => {
            // The interactive session carries the resume command; persist it on the task
            // before running the interpreter pass so it survives even if the interpreter
            // pass fails or returns its own (None) resume_command.
            if let Some(resume) = session_result.resume_command.as_deref() {
                let persisted_resume = remove_empty_prompt_slot(resume);
                task.frontmatter
                    .agent_resume_commands
                    .push(persisted_resume.clone());
                persist_run_progress(&task)?;
                eprintln!("captured resume command: {persisted_resume}");
            }
            if agent_skips_recap(config, agent_name) {
                skip_recap_result(&session_log_path)
            } else {
                match interpret_interactive_session(
                    config,
                    client,
                    agent_name,
                    role_instructions,
                    task_path,
                    &task,
                    &session_id,
                    &session_log_path,
                    timeout,
                )
                .await
                {
                    Ok(interpreted) => interpreted,
                    Err(error) => {
                        append_session_log(
                            &session_log_path,
                            &format!("\ninterpretation_error:\n{error:#}\n"),
                        )?;
                        interpretation_failure_result(
                            "interactive session",
                            &error,
                            &session_result.recap,
                            &session_log_path,
                        )
                    }
                }
            }
        }
        Ok(session_result) => session_result,
    };

    // Headless runs can also capture an agent-native resume command (local live
    // session stores, or sandbox stores extracted after exit). Persist it so
    // `varda task resume` has the same direct resume surface as interactive runs.
    if !interactive && let Some(resume) = result.resume_command.as_deref() {
        let persisted_resume = remove_empty_prompt_slot(resume);
        task.frontmatter
            .agent_resume_commands
            .push(persisted_resume.clone());
        eprintln!("captured resume command: {persisted_resume}");
    }

    let requires_user = result.requires_user
        || recap_requires_user_interaction(&result.recap)
        || recap_reports_pending_verification(&result.recap);
    let files_touched = parse_files_touched(&result.recap);
    let blocked_commands = parse_blocked_commands(&result.recap);
    let recap_path = write_recap(config, task_path, &result.recap)?;
    task.set_recap(recap_path.display().to_string());
    task.frontmatter.requires_user = requires_user;

    let status = if requires_user {
        TaskStatus::NeedsUser
    } else if result.recap.starts_with("# Agent Run Failed")
        || result.recap.starts_with("# Agent Run Timed Out")
    {
        TaskStatus::Failed
    } else {
        TaskStatus::Review
    };

    task.set_status(status);
    persist_settled_task(&mut task)?;
    crate::tracker::push::push_and_save(config, &mut task).await;

    Ok(RunOutcome {
        status,
        recap_path,
        session_log_path,
        files_touched,
        blocked_commands,
    })
}

async fn run_interactive_with_notifications(
    config: &Config,
    client: &(impl AgentClient + ?Sized),
    mut request: AgentRunRequest,
) -> Result<AgentRunResult> {
    let watched = crate::notify::interactive_outbox(&request).and_then(|path| {
        let watcher = crate::notify::InteractiveWatcher::new(config, &request, &path)?;
        Ok((path, watcher))
    });
    let (path, mut watcher) = match watched {
        Ok(watched) => watched,
        Err(error) => {
            eprintln!("warning: interactive notifications unavailable: {error:#}");
            return client.run_task(request).await;
        }
    };
    request.notification_outbox = Some(path);
    let (finished, mut shutdown) = tokio::sync::oneshot::channel();
    let run = async {
        let result = client.run_task(request).await;
        let _ = finished.send(());
        result
    };
    let watch = async {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                _ = interval.tick() => watcher.poll().await,
            }
        }
        watcher.poll().await;
        watcher.discard();
    };
    tokio::join!(run, watch).0
}

pub async fn resume_interactive_task(
    config: &Config,
    agent_name: &str,
    role_instructions: Option<&str>,
    task_path: &Path,
    client: &(impl AgentClient + ?Sized),
    resume_command: String,
) -> Result<RunOutcome> {
    let mut task = load_task(task_path)?;

    // Hint reflects the effective ceiling (not the legacy 600s) so the agent
    // plans against its real budget instead of self-scoping early.
    let timeout = Duration::from_secs(
        config
            .defaults
            .effective_max_seconds()
            .unwrap_or(config.defaults.timeout_seconds),
    );
    let session_id = Uuid::new_v4().to_string();
    let session_log_path = session_log_path(config, &session_id);
    start_run(&mut task, &session_id, &session_log_path)?;
    crate::tracker::push::push_and_save(config, &mut task).await;

    write_session_log(
        &session_log_path,
        &format!(
            "session_id={session_id}\nagent={agent_name}\ntask={}\nresume_command={resume_command}\negress_override={}\n[interactive_resume]\n",
            task_path.display(),
            active_egress_label(&task.frontmatter.bounds.egress),
        ),
    )?;

    let request = AgentRunRequest {
        agent_name: agent_name.to_owned(),
        role_instructions: role_instructions.map(str::to_owned),
        task_path: task_path.display().to_string(),
        frontmatter: task.frontmatter.clone(),
        body: String::new(),
        timeout,
        session_id: session_id.clone(),
        session_log_path: Some(session_log_path.display().to_string()),
        interactive: true,
        interpret: false,
        stream: false,
        resume_command: Some(resume_command),
        orchestration_socket_path: None,
        orchestration_addr: None,
        notification_outbox: None,
    };

    let session_result = match run_interactive_with_notifications(config, client, request).await {
        Ok(result) => result,
        Err(error) => {
            // The Running status written above must not outlive a failed resume
            // attempt: callers (e.g. `resume_task_command`'s fresh-session
            // fallback) reload the task from disk and require TaskStatus::Ready
            // to proceed. Leaving it at Running here strands the task — the
            // fallback's own `run_task` bails with "not ready" instead of
            // starting the fresh session it was meant to fall back to.
            task.set_status(TaskStatus::Ready);
            persist_run_progress(&task)?;
            return Err(error).with_context(|| {
                format!(
                    "failed to resume interactive agent session for {}",
                    task_path.display()
                )
            });
        }
    };

    let _interactive_finalization_guard = InteractiveFinalizationGuard::activate()?;

    if let Some(resume) = session_result.resume_command.as_deref() {
        task.frontmatter
            .agent_resume_commands
            .push(resume.to_owned());
        persist_run_progress(&task)?;
        eprintln!("captured resume command: {resume}");
    }

    let result = if agent_skips_recap(config, agent_name) {
        skip_recap_result(&session_log_path)
    } else {
        match interpret_interactive_session(
            config,
            client,
            agent_name,
            role_instructions,
            task_path,
            &task,
            &session_id,
            &session_log_path,
            timeout,
        )
        .await
        {
            Ok(interpreted) => interpreted,
            Err(error) => {
                append_session_log(
                    &session_log_path,
                    &format!("\ninterpretation_error:\n{error:#}\n"),
                )?;
                interpretation_failure_result(
                    "resumed interactive session",
                    &error,
                    &session_result.recap,
                    &session_log_path,
                )
            }
        }
    };

    let requires_user = result.requires_user
        || recap_requires_user_interaction(&result.recap)
        || recap_reports_pending_verification(&result.recap);
    let files_touched = parse_files_touched(&result.recap);
    let blocked_commands = parse_blocked_commands(&result.recap);
    let recap_path = write_recap(config, task_path, &result.recap)?;
    task.set_recap(recap_path.display().to_string());
    task.frontmatter.requires_user = requires_user;

    let status = if requires_user {
        TaskStatus::NeedsUser
    } else if result.recap.starts_with("# Agent Run Failed")
        || result.recap.starts_with("# Agent Run Timed Out")
    {
        TaskStatus::Failed
    } else {
        TaskStatus::Review
    };

    task.set_status(status);
    persist_settled_task(&mut task)?;
    crate::tracker::push::push_and_save(config, &mut task).await;

    Ok(RunOutcome {
        status,
        recap_path,
        session_log_path,
        blocked_commands,
        files_touched,
    })
}

fn start_run(task: &mut TaskDocument, session_id: &str, log: &Path) -> Result<()> {
    let path = task.path.clone();
    crate::task::update_task_locked(&path, |fresh| {
        if fresh.frontmatter.status != TaskStatus::Ready {
            bail!(
                "task {} is not ready; current status is {:?}",
                path.display(),
                fresh.frontmatter.status
            );
        }
        fresh.set_status(TaskStatus::Running);
        fresh
            .frontmatter
            .agent_session_ids
            .push(session_id.to_owned());
        fresh
            .frontmatter
            .agent_session_logs
            .push(log.display().to_string());
        copy_run_progress(task, fresh);
        task.frontmatter
            .external
            .clone_from(&fresh.frontmatter.external);
        Ok(true)
    })?;
    Ok(())
}

fn copy_run_progress(fresh: &mut TaskDocument, run: &TaskDocument) {
    fresh.frontmatter.status = run.frontmatter.status;
    fresh
        .frontmatter
        .agent_session_ids
        .clone_from(&run.frontmatter.agent_session_ids);
    fresh
        .frontmatter
        .agent_session_logs
        .clone_from(&run.frontmatter.agent_session_logs);
    fresh
        .frontmatter
        .agent_resume_commands
        .clone_from(&run.frontmatter.agent_resume_commands);
}

fn persist_run_progress(task: &TaskDocument) -> Result<()> {
    crate::task::update_task_locked(&task.path, |fresh| {
        copy_run_progress(fresh, task);
        Ok(true)
    })?;
    Ok(())
}

/// Persist the end-of-run status, recap and session metadata under the per-task
/// lock. Keep routing and tracker changes made after the run started.
fn persist_settled_task(task: &mut TaskDocument) -> Result<()> {
    let mut external = None;
    crate::task::update_task_locked(&task.path, |fresh| {
        copy_run_progress(fresh, task);
        fresh
            .frontmatter
            .recaps
            .clone_from(&task.frontmatter.recaps);
        fresh.frontmatter.requires_user = task.frontmatter.requires_user;
        external = fresh.frontmatter.external.clone();
        Ok(true)
    })?;
    task.frontmatter.external = external;
    Ok(())
}

/// Stable, human-readable task override evidence kept beside every resumed
/// conversation. The configured sandbox allow-list is resolved separately.
fn active_egress_label(egress: &[String]) -> String {
    if egress.is_empty() {
        "(sandbox default)".to_owned()
    } else {
        egress.join(",")
    }
}

pub async fn plan_task(
    config: &Config,
    agent_name: &str,
    role_instructions: Option<&str>,
    task_path: &Path,
    client: &impl AgentClient,
) -> Result<PlanOutcome> {
    let task = load_task(task_path)?;

    // Hint reflects the effective ceiling (not the legacy 600s) so the agent
    // plans against its real budget instead of self-scoping early.
    let timeout = Duration::from_secs(
        config
            .defaults
            .effective_max_seconds()
            .unwrap_or(config.defaults.timeout_seconds),
    );
    let request = AgentRunRequest {
        agent_name: agent_name.to_owned(),
        role_instructions: role_instructions.map(str::to_owned),
        task_path: task_path.display().to_string(),
        frontmatter: task.frontmatter.clone(),
        body: task.body.clone(),
        timeout,
        session_id: Uuid::new_v4().to_string(),
        session_log_path: None,
        interactive: false,
        interpret: false,
        stream: false,
        resume_command: None,
        orchestration_socket_path: None,
        orchestration_addr: None,
        notification_outbox: None,
    };

    let result = match run_under_ceiling(
        config.defaults.effective_max_seconds(),
        client.plan_task(request),
    )
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => AgentRunResult {
            recap: format!(
                "# Planning Failed\n\nThe agent failed while planning `{}`.\n\nError: {error}",
                task_path.display()
            ),
            requires_user: false,
            suggested_agent: None,
            resume_command: None,
        },
        Err(_) => AgentRunResult {
            recap: format!(
                "# Planning Timed Out\n\nThe agent exceeded the configured {} second limit while planning `{}`.",
                config.defaults.timeout_seconds,
                task_path.display()
            ),
            requires_user: false,
            suggested_agent: None,
            resume_command: None,
        },
    };

    let plan_path = write_plan(config, task_path, &result.recap)?;
    crate::task::update_task_locked(&task.path, |fresh| {
        fresh.set_plan(plan_path.display().to_string());
        Ok(true)
    })?;

    Ok(PlanOutcome { plan_path })
}

fn write_plan(config: &Config, task_path: &Path, plan: &str) -> Result<PathBuf> {
    let plan_dir = Path::new(&config.defaults.operations_dir).join("plans");
    fs::create_dir_all(&plan_dir)
        .with_context(|| format!("failed to create plan directory {}", plan_dir.display()))?;
    let stem = task_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("task");
    let plan_path = plan_dir.join(format!("{stem}-plan.md"));
    fs::write(&plan_path, plan)
        .with_context(|| format!("failed to write plan at {}", plan_path.display()))?;
    Ok(plan_path)
}

pub(crate) fn write_recap(config: &Config, task_path: &Path, recap: &str) -> Result<PathBuf> {
    let recap_dir = Path::new(&config.defaults.operations_dir).join("recaps");
    fs::create_dir_all(&recap_dir)
        .with_context(|| format!("failed to create recap directory {}", recap_dir.display()))?;

    let recap_path = recap_dir.join(format!("{}.md", Uuid::new_v4()));
    let content = format!("---\ntask: {}\n---\n\n{}", task_path.display(), recap);
    fs::write(&recap_path, &content)
        .with_context(|| format!("failed to write recap at {}", recap_path.display()))?;

    Ok(recap_path)
}

fn session_log_path(config: &Config, session_id: &str) -> PathBuf {
    Path::new(&config.defaults.operations_dir)
        .join("runs")
        .join(format!("{session_id}.log"))
}

fn write_session_log(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create session log directory {}",
                parent.display()
            )
        })?;
    }
    fs::write(path, content)
        .with_context(|| format!("failed to write session log at {}", path.display()))
}

fn append_session_log(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;

    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open session log at {}", path.display()))?;
    file.write_all(content.as_bytes())
        .with_context(|| format!("failed to append session log at {}", path.display()))
}

/// Whether `agent_name`'s config opts out of the post-interactive interpreter/recap
/// pass (M13a §7 skip). Set on bare interactive shells (e.g. the `shell` agent
/// behind `vmsbsh`/`vdocksh`), which have no Varda recap to produce, so spending an
/// agent invocation on "interpreting" them is wasted, needs auth, and produces
/// pointless output. Also inferred for an agent whose interactive command is a
/// bare shell with no arguments and no `interpreter_agent`: the default would
/// interpret the session with that same shell, which runs the recap prompt as
/// shell commands and fails the task (#633).
fn agent_skips_recap(config: &Config, agent_name: &str) -> bool {
    config.agents.get(agent_name).is_some_and(|agent| {
        agent.skip_recap || (agent.interpreter_agent.is_none() && is_bare_shell(agent))
    })
}

fn is_bare_shell(agent: &crate::config::AgentConfig) -> bool {
    // The interactive launch uses `interactive_command` + `interactive_args`
    // when set, else falls back to `command` + `args`.
    let (command, args) = match agent.interactive_command.as_deref() {
        Some(command) => (command, agent.interactive_args.as_deref().unwrap_or_default()),
        None => (agent.command.as_str(), agent.args.as_slice()),
    };
    crate::config::is_shell_command(command) && args.is_empty()
}

/// Minimal, non-LLM-produced recap used in place of the interpreter pass when
/// `skip_recap` is set — no agent is invoked to summarize a bare shell session.
fn skip_recap_result(session_log_path: &Path) -> AgentRunResult {
    AgentRunResult {
        recap: format!(
            "# Interactive Shell Session\n\ninteractive shell session\n\nSession log: [{}]({})\n\nrequires_user: false",
            session_log_path.display(),
            session_log_path.display()
        ),
        requires_user: false,
        suggested_agent: None,
        resume_command: None,
    }
}

/// Build the fallback [`AgentRunResult`] for when the post-session interpreter
/// pass itself fails (as opposed to the driving session it was interpreting).
/// Varda has NO outcome for the run in that case — it does not know whether the
/// underlying work succeeded, needs the user, or failed — so this must NOT
/// resolve to `review`, which is indistinguishable from a clean run awaiting
/// human review. It routes to `needs_user` instead (via `requires_user: true`)
/// so the existing notification path fires and a human looks at it; the run
/// itself may well have succeeded, so the work is not necessarily lost.
fn interpretation_failure_result(
    session_kind: &str,
    error: &anyhow::Error,
    session_recap: &str,
    session_log_path: &Path,
) -> AgentRunResult {
    AgentRunResult {
        recap: format!(
            "# Interpreter Pass Failed\n\nThe {session_kind} ended, but Varda's interpreter pass failed and could not produce a recap: {error:#}\n\nWhat completed: unknown — the interpreter pass could not summarize what the agent did. A human must inspect the session log to determine the real outcome.\n\nFalling back to the agent's own session-end output below.\n\n{session_recap}\n\nSession log: [{}]({})\n\nUser interaction required: yes.\n\nrequires_user: true",
            session_log_path.display(),
            session_log_path.display()
        ),
        requires_user: true,
        suggested_agent: None,
        resume_command: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn interpret_interactive_session(
    config: &Config,
    client: &(impl AgentClient + ?Sized),
    agent_name: &str,
    role_instructions: Option<&str>,
    task_path: &Path,
    task: &TaskDocument,
    parent_session_id: &str,
    session_log_path: &Path,
    timeout: Duration,
) -> Result<AgentRunResult> {
    // M13a §7: the post-session interpreter pass may be routed to a DIFFERENT
    // agent than the one that drove the interactive session. The canonical case
    // is a bare `sh` interactive command, which cannot produce a Varda recap on
    // its own, so a real LLM agent is configured via `interpreter_agent` to read
    // the session log and emit the recap. Resolve that agent from the running
    // agent's config, falling back to the same `agent_name` when it is unset or
    // names an unknown agent. This pass always runs LOCAL/unsandboxed, as designed.
    let interpreter_agent = config
        .agents
        .get(agent_name)
        .and_then(|agent| agent.interpreter_agent.as_deref())
        .map(|name| {
            if config.agents.contains_key(name) {
                name
            } else {
                eprintln!(
                    "warning: interpreter_agent '{name}' configured for agent '{agent_name}' is \
                     not a known agent; falling back to '{agent_name}' for the interpretation pass"
                );
                agent_name
            }
        })
        .unwrap_or(agent_name);

    let log_excerpt = read_session_log_excerpt(session_log_path)?;
    // Agents like Copilot/Codex do their real work in their OWN transcript file
    // (recorded as `external_session_log=<path>` in the session log). The
    // interpreter pass is a sandboxed agent scoped to `{project}` and usually
    // CANNOT open those paths (under `~/.copilot`/`~/.codex`) — it reports
    // "Permission denied" and degrades to `needs_user`. Varda runs UNSANDBOXED and
    // can read them, so it inlines each transcript here; the interpreter then never
    // needs filesystem access to them.
    let external_transcripts = read_external_transcripts(session_log_path);
    let body = format!(
        "An interactive Varda session for this task just finished. Read the session log content below \
        AND the embedded external transcript(s) — the transcript holds the agent's actual actions and \
        outcomes — then produce the Varda recap. Varda has already inlined any referenced external \
        transcripts below because the interpreter is sandboxed and may not be able to open them; do NOT \
        try to open files under ~/.copilot or ~/.codex yourself. Do not perform any new work.\n\n\
        ## Original task body\n\n{task_body}\n\n\
        ## Session log\n\nPath: {log_path}\n\n```\n{log_excerpt}\n```\n{external_transcripts}",
        task_body = task.body,
        log_path = session_log_path.display(),
        log_excerpt = log_excerpt,
        external_transcripts = external_transcripts,
    );

    let request = AgentRunRequest {
        agent_name: interpreter_agent.to_owned(),
        role_instructions: role_instructions.map(str::to_owned),
        task_path: task_path.display().to_string(),
        frontmatter: task.frontmatter.clone(),
        body,
        timeout,
        session_id: format!("{parent_session_id}-interpret"),
        session_log_path: Some(session_log_path.display().to_string()),
        interactive: false,
        interpret: true,
        stream: false,
        resume_command: None,
        orchestration_socket_path: None,
        orchestration_addr: None,
        notification_outbox: None,
    };

    eprintln!();
    eprintln!(
        "Interactive session ended. Varda is now running the {interpreter_agent} interpreter pass to produce the recap and Files touched list."
    );
    eprintln!(
        "This non-interactive agent run may take up to {} seconds — please wait, do not kill the process.",
        timeout.as_secs()
    );

    append_session_log(session_log_path, "\ninterpretation_pass: starting\n")?;

    // Dispatch the interpretation pass through the interpreter agent's REAL
    // client so the interpreter BINARY runs — not the driving agent's command.
    // Setting `request.agent_name` alone is cosmetic: the passed-in `client` was
    // built from the DRIVING agent's config, so a `shell` agent with
    // `interpreter_agent = "claude"` would still spawn `sh`. When the interpreter
    // agent differs from the driving agent (and is a known agent), build a fresh
    // AcpSubprocessClient from its config — LOCAL/unsandboxed by construction
    // (`::new` uses the identity `local` provider), matching the design that this
    // pass always runs unsandboxed. Fall back to the passed-in client otherwise.
    let interpreter_client = if interpreter_agent != agent_name {
        config
            .agents
            .get(interpreter_agent)
            .map(|agent_config| AcpSubprocessClient::new(interpreter_agent, agent_config))
    } else {
        None
    };

    let dispatch = async {
        match &interpreter_client {
            Some(interpreter_client) => interpreter_client.run_task(request).await,
            None => client.run_task(request).await,
        }
    };

    let result = time::timeout(timeout, dispatch)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "interpretation pass exceeded {} second limit",
                timeout.as_secs()
            )
        })?
        .context("interpretation pass failed")?;

    append_session_log(session_log_path, "\ninterpretation_pass: completed\n")?;
    eprintln!("Interpreter pass completed; writing recap.");

    Ok(result)
}

#[cfg(unix)]
struct InteractiveFinalizationGuard {
    previous_sigint_action: libc::sigaction,
}

#[cfg(unix)]
impl InteractiveFinalizationGuard {
    fn activate() -> Result<Self> {
        let mut ignore_action: libc::sigaction = unsafe { std::mem::zeroed() };
        ignore_action.sa_sigaction = libc::SIG_IGN;
        unsafe {
            libc::sigemptyset(&mut ignore_action.sa_mask);
        }
        ignore_action.sa_flags = 0;

        let mut previous_sigint_action: libc::sigaction = unsafe { std::mem::zeroed() };
        let result =
            unsafe { libc::sigaction(libc::SIGINT, &ignore_action, &mut previous_sigint_action) };
        if result == -1 {
            return Err(std::io::Error::last_os_error())
                .context("failed to protect interactive finalization from Ctrl-C");
        }

        eprintln!(
            "Ctrl-C is temporarily disabled while Varda stores the interactive session result."
        );

        Ok(Self {
            previous_sigint_action,
        })
    }
}

#[cfg(unix)]
impl Drop for InteractiveFinalizationGuard {
    fn drop(&mut self) {
        let result = unsafe {
            libc::sigaction(
                libc::SIGINT,
                &self.previous_sigint_action,
                std::ptr::null_mut(),
            )
        };
        if result == -1 {
            eprintln!(
                "warning: failed to restore Ctrl-C handling after interactive finalization: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(not(unix))]
struct InteractiveFinalizationGuard;

#[cfg(not(unix))]
impl InteractiveFinalizationGuard {
    fn activate() -> Result<Self> {
        eprintln!(
            "Please wait while Varda stores the interactive session result before closing this process."
        );
        Ok(Self)
    }
}

fn read_session_log_excerpt(path: &Path) -> Result<String> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read session log at {}", path.display()))?;
    if content.len() <= INTERPRETATION_LOG_BUDGET {
        return Ok(content);
    }
    let truncated_at = content.len() - INTERPRETATION_LOG_BUDGET;
    let mut start = truncated_at;
    while start < content.len() && !content.is_char_boundary(start) {
        start += 1;
    }
    Ok(format!(
        "[truncated: showing last {} bytes of {} byte log]\n\n{}",
        content.len() - start,
        content.len(),
        &content[start..]
    ))
}

/// Maximum bytes embedded per referenced external transcript.
const EXTERNAL_TRANSCRIPT_BUDGET: usize = 96 * 1024;

/// Read + format the external transcripts a session log references so the
/// interpreter never needs filesystem access to them.
///
/// varda's session log records `external_session_log=<path>` for agents (Copilot,
/// Codex, …) whose real work lives in their own transcript file. The interpreter
/// agent is scoped to `{project}` and typically CANNOT open those paths (they sit
/// under `~/.copilot`/`~/.codex`), so it would report "Permission denied" and
/// degrade to `needs_user`. varda runs UNSANDBOXED, so it inlines a budgeted TAIL
/// (the most recent events = the outcome) of each readable transcript. Returns an
/// empty string when there are no references. A reference that cannot be read is
/// noted inline rather than silently dropped.
fn read_external_transcripts(session_log_path: &Path) -> String {
    let Ok(log) = fs::read_to_string(session_log_path) else {
        return String::new();
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut sections = String::new();
    for line in log.lines() {
        let Some(path) = line.trim().strip_prefix("external_session_log=") else {
            continue;
        };
        let path = path.trim();
        if path.is_empty() || !seen.insert(path.to_owned()) {
            continue;
        }
        match fs::read_to_string(path) {
            Ok(content) => sections.push_str(&format!(
                "\n## External transcript\n\nPath: {path}\n\n```\n{}\n```\n",
                tail_excerpt(&content, EXTERNAL_TRANSCRIPT_BUDGET)
            )),
            Err(error) => sections.push_str(&format!(
                "\n## External transcript\n\nPath: {path}\n\n(varda could not read this transcript: {error})\n"
            )),
        }
    }
    sections
}

/// Return the last `budget` bytes of `content` on a char boundary, prefixed with a
/// truncation note when trimmed. Tail (not head) because the recent events carry
/// the session's outcome.
fn tail_excerpt(content: &str, budget: usize) -> String {
    if content.len() <= budget {
        return content.to_owned();
    }
    let mut start = content.len() - budget;
    while start < content.len() && !content.is_char_boundary(start) {
        start += 1;
    }
    format!(
        "[truncated: showing last {} bytes of {} byte transcript]\n\n{}",
        content.len() - start,
        content.len(),
        &content[start..]
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use async_trait::async_trait;

    #[test]
    fn embeds_referenced_external_transcripts_so_interpreter_needs_no_fs_access() {
        let dir = std::env::temp_dir().join("varda-ext-transcript-test-abc123");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // An external transcript varda can read (the interpreter could not).
        let transcript = dir.join("events.jsonl");
        std::fs::write(
            &transcript,
            "{\"event\":\"edit\",\"file\":\"a.tf\"}\nOUTCOME-MARKER\n",
        )
        .unwrap();
        // A referenced transcript that does NOT exist -> noted, not dropped.
        let missing = dir.join("gone.jsonl");
        let log = dir.join("session.log");
        std::fs::write(
            &log,
            format!(
                "command=copilot\nexternal_session_log={}\nexternal_session_log={}\n\
                 external_session_log={}\nstatus=exit status: 0\n",
                transcript.display(),
                transcript.display(), // duplicate -> embedded once
                missing.display(),
            ),
        )
        .unwrap();

        let out = super::read_external_transcripts(&log);
        assert!(
            out.contains("OUTCOME-MARKER"),
            "transcript content must be inlined: {out}"
        );
        assert_eq!(
            out.matches("## External transcript").count(),
            2,
            "dedup + note the missing one: {out}"
        );
        assert!(
            out.contains("could not read this transcript"),
            "missing ref noted: {out}"
        );

        // tail_excerpt keeps the END (outcome) when over budget.
        let big = format!("HEAD{}TAIL-OUTCOME", "x".repeat(200_000));
        let tail = super::tail_excerpt(&big, 64 * 1024);
        assert!(
            tail.contains("TAIL-OUTCOME") && !tail.contains("HEAD"),
            "tail keeps the end"
        );
        assert!(tail.starts_with("[truncated"), "notes truncation");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// M10: `None` ceiling (`max_seconds = "none"`) runs unbounded — no hard kill;
    /// a finite ceiling that elapses returns `Err`, the timeout path.
    #[tokio::test]
    async fn run_under_ceiling_none_is_unbounded_and_finite_elapses() {
        // No ceiling: the future runs to completion even though it out-waits any
        // small limit; returns Ok.
        let out = super::run_under_ceiling(None, async {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            7u32
        })
        .await;
        assert_eq!(out, Ok(7));

        // Finite ceiling that elapses before the future completes: Err (timeout).
        let elapsed = super::run_under_ceiling(Some(0), async {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            7u32
        })
        .await;
        assert!(
            elapsed.is_err(),
            "a 0s ceiling must elapse to the timeout path"
        );
    }

    use crate::agent::fake::FakeAgentClient;
    use crate::agent::{AgentRunRequest, AgentRunResult};
    use crate::config::{AgentConfig, AgentKind, Defaults, GitConfig, MaxSeconds, Route};

    use super::*;

    /// M10 idle watchdog: a session that appends to its log within the idle window
    /// survives, while a silent one is cancelled after the window elapses. These
    /// exercise the primitive directly (no agent client) so they stay fast and
    /// self-bounding.
    #[tokio::test]
    async fn idle_watchdog_cancels_silent_session_but_not_a_chatty_one() {
        let dir = std::env::temp_dir().join(format!("varda-idle-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir");
        let log_path = dir.join("session.log");
        fs::write(&log_path, "header\n").expect("seed log");

        // Silent: the future never resolves and the log never grows → Idle kill.
        let silent = run_session_watched(
            Duration::from_millis(250),
            None,
            &log_path,
            true,
            std::future::pending::<Result<AgentRunResult>>(),
        )
        .await;
        assert!(
            matches!(silent, Err(SessionKill::Idle { .. })),
            "a silent session must be idle-cancelled, got {silent:?}"
        );

        // Chatty: a background task grows the log every 50ms for ~600ms, out-living
        // the 250ms idle window, then the session future resolves normally.
        let chatty_log = log_path.clone();
        let fut = async move {
            for i in 0..12u32 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = append_session_log(&chatty_log, &format!("chunk {i}\n"));
            }
            Ok(AgentRunResult {
                recap: "# Recap\n\nDone.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            })
        };
        let chatty =
            run_session_watched(Duration::from_millis(250), None, &log_path, true, fut).await;
        assert!(
            matches!(chatty, Ok(Ok(_))),
            "a session that keeps emitting output must not be idle-cancelled, got {chatty:?}"
        );
    }

    #[tokio::test]
    async fn idle_watchdog_does_not_cancel_buffered_session_before_budget() {
        let dir = std::env::temp_dir().join(format!("varda-buffered-idle-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir");
        let log_path = dir.join("session.log");
        fs::write(&log_path, "header\n").expect("seed log");

        let buffered = run_session_watched(
            Duration::from_millis(100),
            Some(2),
            &log_path,
            false,
            async {
                tokio::time::sleep(Duration::from_millis(350)).await;
                Ok(AgentRunResult {
                    recap: "# Recap\n\nBuffered output arrived at process exit.".to_owned(),
                    requires_user: false,
                    suggested_agent: None,
                    resume_command: None,
                })
            },
        )
        .await;
        assert!(
            matches!(buffered, Ok(Ok(_))),
            "a live buffered session must not be cancelled solely for log silence, got {buffered:?}"
        );

        let exceeded = run_session_watched(
            Duration::from_millis(100),
            Some(0),
            &log_path,
            false,
            std::future::pending::<Result<AgentRunResult>>(),
        )
        .await;
        assert!(
            matches!(exceeded, Err(SessionKill::Budget { .. })),
            "the cumulative budget must still stop buffered sessions, got {exceeded:?}"
        );
    }

    #[tokio::test]
    async fn completed_agent_result_wins_at_budget_boundary_with_metadata() {
        let dir = std::env::temp_dir().join(format!("varda-finished-recap-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir");
        let log_path = dir.join("session.log");
        fs::write(&log_path, "header\n").expect("seed log");

        let outcome = run_session_watched(
            Duration::from_secs(60),
            Some(0),
            &log_path,
            true,
            std::future::ready(Ok(AgentRunResult {
                recap: "# Complete\n\n## Files touched\n/abs/src.rs\n\nrequires_user: false"
                    .to_owned(),
                requires_user: false,
                suggested_agent: Some("reviewer".to_owned()),
                resume_command: Some("agent resume session".to_owned()),
            })),
        )
        .await;

        let Ok(Ok(result)) = outcome else {
            panic!("the completed recap should settle the session: {outcome:?}");
        };
        assert_eq!(
            result.recap,
            "# Complete\n\n## Files touched\n/abs/src.rs\n\nrequires_user: false"
        );
        assert!(!result.requires_user);
        assert_eq!(result.suggested_agent.as_deref(), Some("reviewer"));
        assert_eq!(
            result.resume_command.as_deref(),
            Some("agent resume session")
        );
        assert_eq!(
            parse_files_touched(&result.recap),
            vec![PathBuf::from("/abs/src.rs")]
        );
    }

    #[test]
    fn empty_output_at_budget_uses_synthesized_verdict() {
        let dir = std::env::temp_dir().join(format!("varda-budget-race-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir");
        let task_path = dir.join("task.md");
        let log_path = dir.join("session.log");
        fs::write(&log_path, "header\n").expect("empty log");
        let synthesized = single_session_outcome(
            Err(SessionKill::Budget { max_secs: 1 }),
            "session",
            &log_path,
            &task_path,
        )
        .expect("outcome should normalize")
        .expect_err("empty output should retain the budget verdict");
        assert!(synthesized.requires_user);
        assert!(synthesized.recap.starts_with("# Operation Budget Reached"));
    }

    #[test]
    fn run_checkpoints_and_settlement_preserve_a_new_routing_pin() {
        let root = std::env::temp_dir().join(format!("varda-run-routing-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("task.md");
        fs::write(&path, "---\nstatus: ready\nassignee: old\n---\n\n# Task\n").unwrap();
        let mut run = load_task(&path).unwrap();
        let mut stale = run.clone();
        let log = root.join("session.log");
        start_run(&mut run, "first", &log).unwrap();
        assert!(start_run(&mut stale, "second", &log).is_err());
        crate::task::update_task_locked(&path, |fresh| {
            fresh.set_assignee("next");
            Ok(true)
        })
        .unwrap();
        run.frontmatter.agent_session_ids.push("session".to_owned());
        persist_run_progress(&run).unwrap();
        let checkpoint = load_task(&path).unwrap();
        assert_eq!(checkpoint.frontmatter.assignee.as_deref(), Some("next"));
        assert_eq!(
            checkpoint.frontmatter.agent_session_ids,
            ["first", "session"]
        );
        run.set_status(TaskStatus::Review);
        run.set_recap("recap");
        persist_settled_task(&mut run).unwrap();
        let settled = load_task(&path).unwrap();
        assert_eq!(settled.frontmatter.assignee.as_deref(), Some("next"));
        assert_eq!(settled.frontmatter.status, TaskStatus::Review);
        assert_eq!(settled.frontmatter.recaps, ["recap"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn run_task_marks_successful_task_review_and_writes_recap() {
        let root = std::env::temp_dir().join(format!("varda-run-{}", std::process::id()));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Do it.
"#,
        )
        .expect("task should be written");

        let config = test_config(operations_dir.display().to_string());
        let client = FakeAgentClient::new(AgentRunResult {
            recap: "# Recap\n\nCompleted.".to_owned(),
            requires_user: false,
            suggested_agent: None,
            resume_command: None,
        });

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("task should run");

        let updated = fs::read_to_string(&task_path).expect("task should be readable");
        let recap = fs::read_to_string(&outcome.recap_path).expect("recap should be readable");

        assert_eq!(outcome.status, TaskStatus::Review);
        assert!(updated.contains("status: review"));
        assert!(updated.contains("recaps:"));
        assert!(updated.contains("agent_session_ids:"));
        assert!(updated.contains("agent_session_logs:"));
        assert!(outcome.session_log_path.exists());
        assert!(recap.contains("Completed."));
    }

    #[derive(Default)]
    struct NeverBootedOnceClient(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl AgentClient for NeverBootedOnceClient {
        async fn run_task(&self, request: AgentRunRequest) -> Result<AgentRunResult> {
            let attempt = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if attempt == 0 {
                append_session_log(
                    Path::new(request.session_log_path.as_deref().expect("session log")),
                    "\nsandbox_relay_connected=false\n",
                )?;
                anyhow::bail!("microsandbox crashed before the relay connected");
            }
            append_session_log(
                Path::new(request.session_log_path.as_deref().expect("session log")),
                "\nsandbox_relay_connected=true\n",
            )?;
            Ok(AgentRunResult {
                recap: "# Recap\n\nCompleted after transparent retry.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            })
        }
    }

    #[tokio::test]
    async fn never_booted_session_is_retried_once_and_recorded() {
        let root = std::env::temp_dir().join(format!("varda-never-booted-{}", Uuid::new_v4()));
        let operations_dir = root.join("operations");
        let task_path = operations_dir.join("tasks/codex/example.md");
        fs::create_dir_all(task_path.parent().expect("task parent")).expect("task directory");
        fs::write(
            &task_path,
            "---\nstatus: ready\nproject: /work/project\nassignee: codex\nrequires_user: false\n---\n\n# Task\n\nDo it.\n",
        )
        .expect("task should be written");
        let config = test_config(operations_dir.display().to_string());
        let client = NeverBootedOnceClient::default();

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("retry should complete");

        assert_eq!(outcome.status, TaskStatus::Review);
        assert_eq!(client.0.load(std::sync::atomic::Ordering::SeqCst), 2);
        let task = load_task(&task_path).expect("updated task");
        assert_eq!(task.frontmatter.agent_session_ids.len(), 2);
        let first_log = fs::read_to_string(&task.frontmatter.agent_session_logs[0]).unwrap();
        assert!(first_log.contains("sandbox_relay_connected=false"));
        assert!(first_log.contains("auto_retry=guest relay never connected"));
    }

    #[tokio::test]
    async fn run_task_marks_needs_user_from_recap_wording() {
        let root =
            std::env::temp_dir().join(format!("varda-run-needs-user-{}", std::process::id()));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Do it.
"#,
        )
        .expect("task should be written");

        let config = test_config(operations_dir.display().to_string());
        let client = FakeAgentClient::new(AgentRunResult {
            recap: "# Recap\n\n**User Interaction Required**\nYes: run this locally.".to_owned(),
            requires_user: false,
            suggested_agent: None,
            resume_command: None,
        });

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("task should run");

        let updated = fs::read_to_string(&task_path).expect("task should be readable");

        assert_eq!(outcome.status, TaskStatus::NeedsUser);
        assert!(updated.contains("status: needs_user"));
        assert!(updated.contains("requires_user: true"));
    }

    #[tokio::test]
    async fn run_task_does_not_review_recap_with_pending_verification() {
        let root = std::env::temp_dir().join(format!(
            "varda-run-pending-verification-{}",
            std::process::id()
        ));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Do it.
"#,
        )
        .expect("task should be written");

        let config = test_config(operations_dir.display().to_string());
        let client = FakeAgentClient::new(AgentRunResult {
            recap: "I've made the core code changes and am waiting on cargo check --all-targets to confirm it compiles cleanly before running the test suite. I'll continue as soon as the monitor notifies me.".to_owned(),
            requires_user: false,
            suggested_agent: None,
            resume_command: None,
        });

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("task should run");

        let updated = fs::read_to_string(&task_path).expect("task should be readable");
        assert_eq!(outcome.status, TaskStatus::NeedsUser);
        assert!(updated.contains("status: needs_user"));
        assert!(updated.contains("requires_user: true"));
    }

    #[tokio::test]
    async fn run_task_timeout_requests_long_running_runner_task() {
        let root = std::env::temp_dir().join(format!(
            "varda-run-timeout-long-running-{}",
            std::process::id()
        ));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Do it.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        // Disambiguate the idle path from the soft ceiling: no budget deadline
        // (`max_seconds = "none"`) and a 1s idle window. A never-returning client
        // that writes nothing trips the idle watchdog, not the budget.
        config.defaults.idle_timeout_seconds = 1;
        config.defaults.max_seconds = Some(MaxSeconds::Keyword("none".to_owned()));
        let client = PendingAgentClient;

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("task should idle-cancel cleanly");

        let recap = fs::read_to_string(&outcome.recap_path).expect("recap should be readable");
        let log = fs::read_to_string(&outcome.session_log_path).expect("log should be readable");

        assert_eq!(outcome.status, TaskStatus::Failed);
        assert!(recap.contains("Agent Run Timed Out"));
        assert!(recap.contains("idle watchdog"));
        assert!(recap.contains("long-running runner task"));
        assert!(recap.contains("Suggested next agent: runner"));
        assert!(log.contains("long_running_task_requested=true"));
    }

    /// M10 operation budget: reaching the soft total ceiling (`max_seconds`) is a
    /// graceful checkpoint — the task is marked `needs_user` with the accumulated
    /// recap, never `failed` and never a mid-work kill.
    #[tokio::test]
    async fn run_task_budget_ceiling_marks_needs_user_not_failed() {
        let root = std::env::temp_dir().join(format!("varda-run-budget-{}", std::process::id()));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Do it.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        // A 1s soft ceiling with a large idle window: the budget fires first.
        config.defaults.max_seconds = Some(MaxSeconds::Seconds(1));
        config.defaults.idle_timeout_seconds = 60;
        let client = PendingAgentClient;

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("task should stop at the budget cleanly");

        let recap = fs::read_to_string(&outcome.recap_path).expect("recap should be readable");

        assert_eq!(
            outcome.status,
            TaskStatus::NeedsUser,
            "a budget stop is a graceful checkpoint, not a failure"
        );
        assert!(recap.contains("Operation Budget Reached"));
        assert!(recap.contains("soft ceiling"));
    }

    struct PendingAgentClient;

    #[async_trait]
    impl AgentClient for PendingAgentClient {
        async fn run_task(&self, _request: AgentRunRequest) -> Result<AgentRunResult> {
            std::future::pending::<Result<AgentRunResult>>().await
        }
    }

    #[derive(Clone)]
    struct RecordingAgentClient {
        requests: std::sync::Arc<std::sync::Mutex<Vec<AgentRunRequest>>>,
        session_response: AgentRunResult,
        interpretation_response: AgentRunResult,
    }

    #[async_trait]
    impl AgentClient for RecordingAgentClient {
        async fn run_task(&self, request: AgentRunRequest) -> Result<AgentRunResult> {
            let interpret = request.interpret;
            self.requests.lock().unwrap().push(request);
            Ok(if interpret {
                self.interpretation_response.clone()
            } else {
                self.session_response.clone()
            })
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interactive_child_receives_host_notification_before_exit() {
        let root = std::env::temp_dir().join(format!("varda-live-notify-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let forwarded = root.join("forwarded");
        let forwarded_arg = forwarded.display().to_string();
        let mut config = test_config(root.join("operations").display().to_string());
        config.notify.command = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            r#"printf '%s' "$VARDA_NOTIFY_BODY" > "$1.tmp" && mv "$1.tmp" "$1""#.to_owned(),
            "host-notifier".to_owned(),
            forwarded_arg.clone(),
        ];
        let agent = config.agents.get_mut("codex").unwrap();
        agent.interactive_command = Some("/bin/sh".to_owned());
        agent.interactive_args = Some(vec![
            "-c".to_owned(),
            r#"
                set -eu
                printf '%s\n' 'Please enable the PR tool.' > "$VARDA_NOTIFY_OUTBOX.tmp"
                mv "$VARDA_NOTIFY_OUTBOX.tmp" "$VARDA_NOTIFY_OUTBOX"
                tries=0
                until [ -s "$1" ]; do
                  tries=$((tries + 1))
                  [ "$tries" -lt 100 ] || exit 1
                  sleep 0.1
                done
            "#.to_owned(),
            "interactive-child".to_owned(),
            forwarded_arg,
        ]);
        let client = crate::acp::AcpSubprocessClient::new("shell", agent);
        let mut frontmatter = default_frontmatter();
        frontmatter.project = Some(root.display().to_string());
        let request = AgentRunRequest {
            agent_name: "shell".to_owned(),
            role_instructions: None,
            task_path: "example.md".to_owned(),
            frontmatter,
            body: String::new(),
            timeout: Duration::from_secs(10),
            session_id: Uuid::new_v4().to_string(),
            session_log_path: None,
            interactive: true,
            interpret: false,
            stream: false,
            resume_command: None,
            orchestration_socket_path: None,
            orchestration_addr: None,
            notification_outbox: None,
        };

        let result = run_interactive_with_notifications(&config, &client, request).await;
        let message = fs::read_to_string(&forwarded);
        fs::remove_dir_all(&root).unwrap();
        result.expect("interactive child observed forwarding before exit");
        assert_eq!(message.unwrap(), "Blocked: Please enable the PR tool.");
    }

    #[tokio::test]
    async fn interactive_run_invokes_interpreter_pass() {
        let root = std::env::temp_dir().join(format!(
            "varda-run-interactive-interpret-{}",
            std::process::id()
        ));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Help interactively.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        config.git.auto_commit = false;
        let client = RecordingAgentClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            session_response: AgentRunResult {
                recap: "Interactive session completed.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
            interpretation_response: AgentRunResult {
                recap: "# Interpreted Recap\n\nDid the work.\n\nrequires_user: false".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = run_task(&config, "codex", None, &task_path, &client, true, false)
            .await
            .expect("interactive task should run and be interpreted");

        let recap = fs::read_to_string(&outcome.recap_path).expect("recap should be readable");
        let recorded = client.requests.lock().unwrap().clone();

        assert_eq!(
            recorded.len(),
            2,
            "expected one session call and one interpretation call"
        );
        assert!(
            recorded[0].interactive,
            "first call should be the interactive session"
        );
        assert!(!recorded[0].interpret);
        assert!(
            !recorded[1].interactive,
            "second call should not be interactive"
        );
        assert!(
            recorded[1].interpret,
            "second call should be the interpretation pass"
        );
        assert_eq!(
            recorded[1].agent_name, "codex",
            "with no interpreter_agent configured, the interpretation pass must run via the same agent"
        );
        assert!(recorded[1].body.contains("Session log"));
        assert!(recorded[1].body.contains("interactive Varda session"));
        assert_eq!(outcome.status, TaskStatus::Review);
        assert!(recap.contains("Interpreted Recap"));
        assert!(recap.contains("Did the work."));
    }

    struct InterpretationFailingClient {
        session_response: AgentRunResult,
    }

    #[async_trait]
    impl AgentClient for InterpretationFailingClient {
        async fn run_task(&self, request: AgentRunRequest) -> Result<AgentRunResult> {
            if request.interpret {
                anyhow::bail!("interpreter agent exited with a sandbox path error");
            }
            Ok(self.session_response.clone())
        }
    }

    #[tokio::test]
    async fn interpretation_pass_failure_routes_to_needs_user_not_review() {
        let root = std::env::temp_dir().join(format!(
            "varda-run-interpretation-failure-{}",
            std::process::id()
        ));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Help interactively.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        config.git.auto_commit = false;
        let client = InterpretationFailingClient {
            session_response: AgentRunResult {
                recap: "Interactive session completed.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = run_task(&config, "codex", None, &task_path, &client, true, false)
            .await
            .expect("run_task should tolerate a failing interpreter pass");

        let recap = fs::read_to_string(&outcome.recap_path).expect("recap should be readable");
        let session_log =
            fs::read_to_string(&outcome.session_log_path).expect("session log should be readable");

        assert_ne!(
            outcome.status,
            TaskStatus::Review,
            "an unknown outcome (interpreter pass failed) must never look like a clean, \
             reviewable run — that hides the failure with no recap and no notification"
        );
        assert_eq!(
            outcome.status,
            TaskStatus::NeedsUser,
            "an interpretation failure should stop the pipeline for a human, not silently pass"
        );
        assert!(
            recap.contains("interpreter agent exited with a sandbox path error"),
            "the recap must surface the interpretation error text: {recap}"
        );
        assert!(
            recap.contains(&outcome.session_log_path.display().to_string()),
            "the recap must point at the session log: {recap}"
        );
        assert!(
            session_log.contains("interpretation_error:"),
            "the session log must also carry the interpretation_error block: {session_log}"
        );
    }

    #[tokio::test]
    async fn interpreter_pass_routes_to_configured_interpreter_agent() {
        let root = std::env::temp_dir().join(format!(
            "varda-run-interpreter-routing-{}",
            std::process::id()
        ));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/shell");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: shell
requires_user: false
---

# Task

Help interactively.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        config.git.auto_commit = false;
        // The `shell` agent drives the interactive session with a bare `sh` command
        // that cannot write a Varda recap, so it delegates the interpretation pass
        // to the real `claude` agent via `interpreter_agent`.
        let base = config.agents.get("codex").cloned().expect("codex agent");
        // The interpreter agent's command is a distinguishable stub: it ignores
        // stdin and prints a recap carrying a unique marker. If the interpretation
        // pass truly dispatches through this agent's binary, that marker lands in
        // the recap file. If the old cosmetic behavior (dispatch through the
        // driving `shell` client, only relabeling `agent_name`) were still in
        // effect, `sh` would run instead and the marker would never appear.
        config.agents.insert(
            "claude".to_owned(),
            AgentConfig {
                untrusted: false,
                command: "sh".to_owned(),
                args: vec![
                    "-c".to_owned(),
                    "printf '# Interpreted Recap\\n\\nINTERPRETER_STUB_EXECUTED\\n\\nrequires_user: false\\n'".to_owned(),
                ],
                ..base.clone()
            },
        );
        config.agents.insert(
            "shell".to_owned(),
            AgentConfig {
                untrusted: false,
                command: "sh".to_owned(),
                interpreter_agent: Some("claude".to_owned()),
                ..base
            },
        );

        let client = RecordingAgentClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            session_response: AgentRunResult {
                recap: "Interactive session completed.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
            // Never returned: the interpretation pass must NOT flow through this
            // recording client — it must dispatch through the real interpreter
            // binary built above.
            interpretation_response: AgentRunResult {
                recap: "SHOULD_NOT_BE_USED".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = run_task(&config, "shell", None, &task_path, &client, true, false)
            .await
            .expect("interactive task should run and be interpreted");

        let recorded = client.requests.lock().unwrap().clone();
        // Only the interactive session goes through the passed-in (driving) client;
        // the interpretation pass is dispatched through the interpreter agent's own
        // binary, so the recording client sees exactly one call.
        assert_eq!(
            recorded.len(),
            1,
            "only the interactive session should flow through the driving client"
        );
        assert_eq!(
            recorded[0].agent_name, "shell",
            "the interactive session must run via the driving agent"
        );
        assert!(recorded[0].interactive);
        assert!(!recorded[0].interpret);

        // Command-level assertion: the interpreter agent's actual binary ran and
        // produced the recap, proving real dispatch (not a relabeled request).
        let recap = fs::read_to_string(&outcome.recap_path).expect("recap should be readable");
        assert!(
            recap.contains("INTERPRETER_STUB_EXECUTED"),
            "the interpreter agent's binary must actually run and emit the recap; got:\n{recap}"
        );
        assert!(
            !recap.contains("SHOULD_NOT_BE_USED"),
            "the interpretation pass must not fall back to the driving client's response"
        );
    }

    #[test]
    fn bare_shell_agent_skips_recap_unless_an_interpreter_is_named() {
        let mut config = test_config("/tmp/varda-bare-shell".to_owned());
        let base = config.agents.get("codex").cloned().expect("codex agent");
        let shell = AgentConfig {
            command: "sh".to_owned(),
            interactive_command: Some("/bin/sh".to_owned()),
            interactive_args: None,
            interpreter_agent: None,
            skip_recap: false,
            harness: None,
            ..base.clone()
        };
        config.agents.insert("dev-shell".to_owned(), shell.clone());
        // `sh -c 'claude …'` drives a real agent: interpret as usual.
        config.agents.insert(
            "wrapped".to_owned(),
            AgentConfig {
                interactive_args: Some(vec!["-c".to_owned(), "claude".to_owned()]),
                ..shell.clone()
            },
        );
        config.agents.insert(
            "interpreted-shell".to_owned(),
            AgentConfig {
                interpreter_agent: Some("codex".to_owned()),
                ..shell
            },
        );
        // No interactive command: the fallback `command` + `args` wrapper.
        config.agents.insert(
            "fallback-wrapped".to_owned(),
            AgentConfig {
                command: "sh".to_owned(),
                args: vec!["-c".to_owned(), "claude".to_owned()],
                interactive_command: None,
                interactive_args: None,
                interpreter_agent: None,
                skip_recap: false,
                harness: None,
                ..base.clone()
            },
        );
        config.agents.insert(
            "fallback-bare".to_owned(),
            AgentConfig {
                command: "bash".to_owned(),
                args: Vec::new(),
                interactive_command: None,
                interactive_args: None,
                interpreter_agent: None,
                skip_recap: false,
                harness: None,
                ..base.clone()
            },
        );
        assert!(!agent_skips_recap(&config, "fallback-wrapped"));
        assert!(agent_skips_recap(&config, "fallback-bare"));
        assert!(agent_skips_recap(&config, "dev-shell"));
        assert!(!agent_skips_recap(&config, "wrapped"));
        assert!(!agent_skips_recap(&config, "interpreted-shell"));
        assert!(!agent_skips_recap(&config, "codex"));
    }

    #[tokio::test]
    async fn skip_recap_agent_does_not_invoke_interpreter_pass() {
        let root =
            std::env::temp_dir().join(format!("varda-run-skip-recap-{}", std::process::id()));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/shell");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: shell
requires_user: false
---

# Task

Help interactively.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        config.git.auto_commit = false;
        // `skip_recap = true` must skip the interpreter pass entirely — no
        // `interpreter_agent` fallback, no self-interpretation via the driving agent.
        let base = config.agents.get("codex").cloned().expect("codex agent");
        config.agents.insert(
            "shell".to_owned(),
            AgentConfig {
                untrusted: false,
                command: "sh".to_owned(),
                skip_recap: true,
                harness: None,
                ..base
            },
        );

        let client = RecordingAgentClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            session_response: AgentRunResult {
                recap: "Interactive session completed.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
            // Never returned: with `skip_recap` set, no interpretation call of any
            // kind should happen, so this response must never surface.
            interpretation_response: AgentRunResult {
                recap: "SHOULD_NOT_BE_USED".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = run_task(&config, "shell", None, &task_path, &client, true, false)
            .await
            .expect("interactive task should run and close without an interpreter pass");

        let recorded = client.requests.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            1,
            "skip_recap must prevent any interpreter-pass agent invocation"
        );
        assert_eq!(recorded[0].agent_name, "shell");
        assert!(recorded[0].interactive);
        assert!(!recorded[0].interpret);

        assert_eq!(outcome.status, TaskStatus::Review);
        let recap = fs::read_to_string(&outcome.recap_path).expect("recap should be readable");
        assert!(
            recap.contains("interactive shell session"),
            "skip_recap must produce a minimal non-LLM recap note, got:\n{recap}"
        );
        assert!(
            !recap.contains("SHOULD_NOT_BE_USED"),
            "skip_recap must not dispatch any interpretation call, got:\n{recap}"
        );
    }

    #[tokio::test]
    async fn interactive_run_persists_resume_command_in_frontmatter() {
        let root = std::env::temp_dir().join(format!(
            "varda-run-interactive-resume-{}",
            std::process::id()
        ));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
---

# Task

Help interactively.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        config.git.auto_commit = false;
        let client = RecordingAgentClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            session_response: AgentRunResult {
                recap: "Interactive session completed.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: Some("codex resume abc-123".to_owned()),
            },
            interpretation_response: AgentRunResult {
                recap: "# Interpreted Recap\n\nDid the work.\n\nrequires_user: false".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        run_task(&config, "codex", None, &task_path, &client, true, false)
            .await
            .expect("interactive task should run");

        let task = crate::task::load_task(&task_path).expect("task should load");
        assert_eq!(
            task.frontmatter.agent_resume_commands,
            vec!["codex resume abc-123".to_owned()],
            "interactive resume command should be persisted in the task frontmatter"
        );

        let raw = fs::read_to_string(&task_path).expect("task file should be readable");
        assert!(raw.contains("agent_resume_commands:"));
        assert!(raw.contains("codex resume abc-123"));
    }

    #[tokio::test]
    async fn resume_interactive_task_uses_captured_command_then_interprets() {
        let root =
            std::env::temp_dir().join(format!("varda-run-captured-resume-{}", std::process::id()));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            r#"---
status: ready
project: /work/project
assignee: codex
requires_user: false
agent_resume_commands:
- codex resume abc-123
---

# Task

Help interactively.
"#,
        )
        .expect("task should be written");

        let mut config = test_config(operations_dir.display().to_string());
        config.git.auto_commit = false;
        let client = RecordingAgentClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            session_response: AgentRunResult {
                recap: "Interactive resume session completed.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
            interpretation_response: AgentRunResult {
                recap: "# Interpreted Recap\n\nResumed the work.\n\nrequires_user: false"
                    .to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = resume_interactive_task(
            &config,
            "codex",
            None,
            &task_path,
            &client,
            "codex resume abc-123".to_owned(),
        )
        .await
        .expect("captured resume command should run and be interpreted");

        let recorded = client.requests.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2);
        assert!(recorded[0].interactive);
        assert!(!recorded[0].interpret);
        assert_eq!(
            recorded[0].resume_command.as_deref(),
            Some("codex resume abc-123")
        );
        assert!(recorded[0].body.is_empty());
        assert!(!recorded[1].interactive);
        assert!(recorded[1].interpret);
        assert!(recorded[1].body.contains("Session log"));
        assert_eq!(outcome.status, TaskStatus::Review);
    }

    /// A client that replays a scripted list of responses, one per session call,
    /// recording each request. Used to drive the multi-hop auto-resume loop:
    /// early responses carry a `resume_command` ("more work"), the last does not.
    #[derive(Clone)]
    struct ScriptedResumeClient {
        requests: std::sync::Arc<std::sync::Mutex<Vec<AgentRunRequest>>>,
        responses: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<AgentRunResult>>>,
        /// Response handed back once the scripted queue is exhausted.
        fallback: AgentRunResult,
    }

    #[async_trait]
    impl AgentClient for ScriptedResumeClient {
        async fn run_task(&self, request: AgentRunRequest) -> Result<AgentRunResult> {
            self.requests.lock().unwrap().push(request);
            let next = self.responses.lock().unwrap().pop_front();
            Ok(next.unwrap_or_else(|| self.fallback.clone()))
        }
    }

    fn ready_task(dir_tag: &str) -> (PathBuf, Config) {
        let root = std::env::temp_dir().join(format!("varda-{dir_tag}-{}", Uuid::new_v4()));
        let operations_dir = root.join("operations");
        let task_dir = operations_dir.join("tasks/codex");
        fs::create_dir_all(&task_dir).expect("task directory should be created");
        let task_path = task_dir.join("example.md");
        fs::write(
            &task_path,
            "---\nstatus: ready\nproject: /work/project\nassignee: codex\nrequires_user: false\n---\n\n# Task\n\nDo it.\n",
        )
        .expect("task should be written");
        let config = test_config(operations_dir.display().to_string());
        (task_path, config)
    }

    /// M10 auto-resume: a resume-command-then-done script stitches ≥2 sessions
    /// into one COMPLETED task, preserving each hop's recap in order.
    #[tokio::test]
    async fn auto_resume_stitches_resume_then_done_into_completed_task() {
        let (task_path, mut config) = ready_task("run-autoresume");
        config.defaults.max_continuations = 8;
        let client = ScriptedResumeClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            responses: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::from(vec![
                    AgentRunResult {
                        recap: "# Hop one\n\nStarted the work.".to_owned(),
                        requires_user: false,
                        suggested_agent: None,
                        resume_command: Some("codex resume hop-1".to_owned()),
                    },
                    AgentRunResult {
                        recap: "# Hop two\n\nFinished the work.".to_owned(),
                        requires_user: false,
                        suggested_agent: None,
                        resume_command: None,
                    },
                ]),
            )),
            fallback: AgentRunResult {
                recap: "unexpected extra call".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("auto-resume task should run");

        let recorded = client.requests.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "expected two stitched sessions");
        assert!(recorded[0].resume_command.is_none(), "first hop is fresh");
        assert_eq!(
            recorded[1].resume_command.as_deref(),
            Some("codex resume hop-1"),
            "second hop must be seeded with the captured resume command"
        );

        let recap = fs::read_to_string(&outcome.recap_path).expect("recap readable");
        let hop_one = recap.find("Hop one").expect("hop one recap preserved");
        let hop_two = recap.find("Hop two").expect("hop two recap preserved");
        assert!(hop_one < hop_two, "recaps must be preserved in hop order");

        assert_eq!(
            outcome.status,
            TaskStatus::Review,
            "a stitched run completes"
        );
        let task = crate::task::load_task(&task_path).expect("task loads");
        assert_eq!(
            task.frontmatter.agent_session_ids.len(),
            2,
            "each hop records its own session id"
        );
    }

    #[tokio::test]
    async fn operator_inbox_is_delivered_once_to_the_next_continuation() {
        let (task_path, mut config) = ready_task("run-autoresume-inbox");
        config.defaults.max_continuations = 2;
        let project = task_path
            .parent()
            .expect("task has parent")
            .join("resident-workspace");
        fs::create_dir_all(project.join(".varda")).expect("inbox directory created");
        fs::write(
            project.join(".varda/INBOX.md"),
            "Re-check worker 'alpha' before merging. It's $HOME's `output`.\n",
        )
        .expect("inbox written");
        let mut task = crate::task::load_task(&task_path).expect("task loads");
        task.frontmatter.project = Some(project.display().to_string());
        crate::task::write_task(&task).expect("project persisted");

        let client = ScriptedResumeClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            responses: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::from(vec![
                    AgentRunResult {
                        recap: "hop one".to_owned(),
                        requires_user: false,
                        suggested_agent: None,
                        resume_command: Some("claude --resume abc \"{prompt}\"".to_owned()),
                    },
                    AgentRunResult {
                        recap: "hop two".to_owned(),
                        requires_user: false,
                        suggested_agent: None,
                        resume_command: Some("claude --resume abc \"{prompt}\"".to_owned()),
                    },
                    AgentRunResult {
                        recap: "done".to_owned(),
                        requires_user: true,
                        suggested_agent: None,
                        resume_command: Some("claude --resume abc \"{prompt}\"".to_owned()),
                    },
                ]),
            )),
            fallback: AgentRunResult {
                recap: "unexpected extra call".to_owned(),
                requires_user: true,
                suggested_agent: None,
                resume_command: None,
            },
        };
        let requests = client.requests.clone();

        run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("auto-resume with inbox runs");

        let recorded = requests.lock().unwrap();
        let first_resume = recorded[1]
            .resume_command
            .as_deref()
            .expect("first continuation has command");
        assert!(first_resume.contains("OPERATOR STEERING INPUT"));
        assert!(first_resume.contains("Re-check worker"));
        assert!(
            first_resume.contains("$HOME"),
            "shell metacharacters stay data"
        );
        assert!(!first_resume.contains("{prompt}"));
        assert_eq!(
            recorded[2].resume_command.as_deref(),
            Some("claude --resume abc"),
            "cleared inbox must not replay or leave an empty prompt argument"
        );
        assert_eq!(
            fs::read_to_string(project.join(".varda/INBOX.md")).expect("inbox readable"),
            "",
            "consumed inbox is cleared"
        );
    }

    #[test]
    fn missing_operator_inbox_is_a_noop_without_empty_argument() {
        let project = std::env::temp_dir().join(format!("varda-missing-inbox-{}", Uuid::new_v4()));
        fs::create_dir_all(&project).expect("project created");
        let command = consume_operator_inbox(
            "claude --resume abc \"{prompt}\"",
            Some(project.to_str().expect("utf8 path")),
        )
        .expect("missing inbox is accepted");
        assert_eq!(command, "claude --resume abc");
    }

    #[cfg(unix)]
    #[test]
    fn operator_inbox_refuses_symlinks_without_truncating_the_target() {
        use std::os::unix::fs::symlink;

        let project = std::env::temp_dir().join(format!("varda-symlink-inbox-{}", Uuid::new_v4()));
        fs::create_dir_all(project.join(".varda")).expect("inbox directory created");
        let target = project.join("do-not-truncate");
        fs::write(&target, "preserve me").expect("target written");
        symlink(&target, project.join(".varda/INBOX.md")).expect("symlink created");

        let error = consume_operator_inbox(
            "claude --resume abc \"{prompt}\"",
            Some(project.to_str().expect("utf8 path")),
        )
        .expect_err("symlink inbox must be refused");
        assert!(error.to_string().contains("failed to read"));
        assert_eq!(fs::read_to_string(target).expect("target readable"), "preserve me");
    }

    #[test]
    fn take_operator_inbox_labels_and_clears_once() {
        let project = std::env::temp_dir().join(format!("varda-take-inbox-{}", Uuid::new_v4()));
        fs::create_dir_all(project.join(".varda")).expect("inbox directory created");
        // Absent and blank inboxes deliver nothing.
        assert_eq!(take_operator_inbox(&project).expect("absent inbox"), None);
        fs::write(project.join(".varda/INBOX.md"), "  \n").expect("blank inbox");
        assert_eq!(take_operator_inbox(&project).expect("blank inbox"), None);

        fs::write(project.join(".varda/INBOX.md"), "Start on #1700.\n").expect("inbox written");
        let steering = take_operator_inbox(&project)
            .expect("inbox read")
            .expect("inbox has content");
        assert!(steering.starts_with("OPERATOR STEERING INPUT"), "{steering}");
        assert!(steering.ends_with("Start on #1700."), "{steering}");
        assert_eq!(
            fs::read_to_string(project.join(".varda/INBOX.md")).expect("inbox readable"),
            ""
        );
        assert_eq!(take_operator_inbox(&project).expect("cleared inbox"), None);
        fs::remove_dir_all(&project).ok();
    }

    #[cfg(unix)]
    #[test]
    fn shell_quoted_operator_input_stays_inert_when_actually_run_through_sh() {
        // The prior test only inspected the constructed resume STRING for the
        // presence of metacharacters; this proves they don't get expanded or
        // executed when that string is handed to a real shell, by round-tripping
        // it through `sh -c printf` and asserting the shell's output byte-for-byte
        // matches the untouched operator input.
        let hostile_input = "Re-check worker 'alpha'. It's $HOME's `whoami` and $(rm -rf /).";
        let quoted = crate::capability::shell_single_quote(hostile_input);

        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '%s' {quoted}"))
            .output()
            .expect("sh should run printf with the quoted operator input");
        assert!(output.status.success(), "shell command failed: {output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).expect("shell output is utf8"),
            hostile_input,
            "shell metacharacters in operator input must stay inert data, not be expanded/executed"
        );
    }

    /// A client that always reports more work, sleeping a fixed time per hop so the
    /// auto-resume loop's cumulative wall-clock advances between continuations.
    struct SleepyMoreWorkClient {
        hop_ms: u64,
    }

    #[async_trait]
    impl AgentClient for SleepyMoreWorkClient {
        async fn run_task(&self, _request: AgentRunRequest) -> Result<AgentRunResult> {
            tokio::time::sleep(Duration::from_millis(self.hop_ms)).await;
            Ok(AgentRunResult {
                recap: "# more work".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: Some("codex resume".to_owned()),
            })
        }
    }

    /// P2 regression: `max_seconds` is a TOTAL budget across auto-resume hops, not a
    /// per-hop one. With a 1s ceiling, 400ms/hop, and max_continuations=20, the loop
    /// must stop on the CUMULATIVE budget after ~2-3 hops ("Operation Budget Reached")
    /// — not run 20 * ~400ms because each hop was handed the full 1s again.
    #[tokio::test]
    async fn auto_resume_max_seconds_is_a_total_budget_across_hops() {
        let (task_path, mut config) = ready_task("run-autoresume-budget");
        config.defaults.max_seconds = Some(MaxSeconds::Seconds(1));
        config.defaults.idle_timeout_seconds = 60;
        config.defaults.max_continuations = 20;
        let client = SleepyMoreWorkClient { hop_ms: 400 };

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("budgeted auto-resume runs");

        let recap = fs::read_to_string(&outcome.recap_path).expect("recap readable");
        assert_eq!(outcome.status, TaskStatus::NeedsUser);
        assert!(
            recap.contains("Operation Budget Reached"),
            "must stop on the cumulative time budget, not the continuation cap: {recap}"
        );
        let task = crate::task::load_task(&task_path).expect("task loads");
        assert!(
            task.frontmatter.agent_session_ids.len() < 20,
            "cumulative budget must stop well before max_continuations; ran {} sessions",
            task.frontmatter.agent_session_ids.len()
        );
    }

    /// Regression: with auto-resume OFF (the default `max_continuations = 0`), a
    /// normally-completed agent whose session is RESUMABLE (`resume_command = Some`,
    /// exactly what real codex/copilot produce on every completion) is DONE — one
    /// session marked `review`, NOT looped to a cap or marked `needs_user`. Guards
    /// against the resume-capture fix un-masking a spurious multi-hop loop.
    #[tokio::test]
    async fn completed_resumable_agent_does_not_loop_when_autoresume_off() {
        let (task_path, config) = ready_task("run-no-autoresume");
        assert_eq!(
            config.defaults.max_continuations, 0,
            "auto-resume must be off by default"
        );
        // Always returns a resume command with requires_user=false — a completed,
        // resumable session, indistinguishable from "never done" to the old trigger.
        let client = SleepyMoreWorkClient { hop_ms: 0 };
        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("single completed run");
        assert_eq!(
            outcome.status,
            TaskStatus::Review,
            "a completed resumable session must NOT loop or become needs_user when auto-resume is off"
        );
        let task = crate::task::load_task(&task_path).expect("task loads");
        assert_eq!(
            task.frontmatter.agent_session_ids.len(),
            1,
            "exactly one session — no auto-resume"
        );
        assert_eq!(
            task.frontmatter.agent_resume_commands,
            vec!["codex resume".to_owned()],
            "headless resume commands must be persisted for `varda task resume`"
        );
    }

    /// M10 auto-resume cap: an agent that never reports done is stopped after
    /// `max_continuations` hops and marked `needs_user` (never an infinite loop).
    #[tokio::test]
    async fn auto_resume_is_capped_by_max_continuations() {
        let (task_path, mut config) = ready_task("run-autoresume-cap");
        config.defaults.max_continuations = 2;
        let client = ScriptedResumeClient {
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            responses: std::sync::Arc::new(
                std::sync::Mutex::new(std::collections::VecDeque::new()),
            ),
            // Every call reports more work: the loop must stop on the cap, not here.
            fallback: AgentRunResult {
                recap: "# Still working\n\nMore to do.".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: Some("codex resume again".to_owned()),
            },
        };

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("capped auto-resume should stop cleanly");

        let recorded = client.requests.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            3,
            "first session + max_continuations(2) continuations = 3 calls"
        );
        assert_eq!(
            outcome.status,
            TaskStatus::NeedsUser,
            "hitting the continuation cap with work remaining is a graceful checkpoint"
        );
        let recap = fs::read_to_string(&outcome.recap_path).expect("recap readable");
        assert!(recap.contains("Auto-Resume Limit Reached"));
    }

    /// An explicit per-task continuation bound enables unattended hops without
    /// changing the global default (`0`) used by ordinary headless workers.
    #[tokio::test]
    async fn per_task_max_continuations_drives_headless_resume_loop() {
        let (task_path, config) = ready_task("run-task-autoresume");
        assert_eq!(config.defaults.max_continuations, 0);

        let mut task = crate::task::load_task(&task_path).expect("task loads");
        task.frontmatter.bounds.max_continuations = Some(1);
        crate::task::write_task(&task).expect("task bound should be persisted");

        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = ScriptedResumeClient {
            requests: requests.clone(),
            responses: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::from(vec![
                    AgentRunResult {
                        recap: "# Resident hop one".to_owned(),
                        requires_user: false,
                        suggested_agent: None,
                        resume_command: Some("codex resume resident".to_owned()),
                    },
                    AgentRunResult {
                        recap: "# Resident drained backlog".to_owned(),
                        requires_user: true,
                        suggested_agent: None,
                        resume_command: Some("codex resume resident-again".to_owned()),
                    },
                ]),
            )),
            fallback: AgentRunResult {
                recap: "unexpected extra call".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("per-task auto-resume should run");

        let recorded = requests.lock().unwrap();
        assert_eq!(recorded.len(), 2, "one task-scoped continuation hop");
        assert_eq!(
            recorded[1].resume_command.as_deref(),
            Some("codex resume resident")
        );
        assert_eq!(outcome.status, TaskStatus::NeedsUser);
    }

    /// `requires_user` is the resident's explicit drained-backlog stop signal:
    /// even with a resume command and spare continuation capacity, it must stop.
    #[tokio::test]
    async fn requires_user_stops_auto_resume_on_first_hop() {
        let (task_path, mut config) = ready_task("run-autoresume-needs-user");
        config.defaults.max_continuations = 8;
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = ScriptedResumeClient {
            requests: requests.clone(),
            responses: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::from(vec![AgentRunResult {
                    recap: "# Push boundary\n\nOperator review is required.".to_owned(),
                    requires_user: true,
                    suggested_agent: None,
                    resume_command: Some("codex resume should-not-run".to_owned()),
                }]),
            )),
            fallback: AgentRunResult {
                recap: "unexpected continuation".to_owned(),
                requires_user: false,
                suggested_agent: None,
                resume_command: None,
            },
        };

        let outcome = run_task(&config, "codex", None, &task_path, &client, false, false)
            .await
            .expect("requires-user stop should run");

        assert_eq!(requests.lock().unwrap().len(), 1);
        assert_eq!(outcome.status, TaskStatus::NeedsUser);
        let task = crate::task::load_task(&task_path).expect("task loads");
        assert_eq!(task.frontmatter.agent_session_ids.len(), 1);
    }

    /// M10 per-task overrides: a task frontmatter bound wins over the config default.
    #[test]
    fn per_task_frontmatter_overrides_bounds() {
        let config = test_config("/tmp/unused".to_owned());
        let mut fm = crate::task::TaskFrontmatter {
            bounds: crate::task::TaskBounds::default(),
            ..default_frontmatter()
        };
        // Defaults come from config first.
        let base = OperationBounds::resolve(&config, &fm);
        assert_eq!(
            base.idle_timeout.as_secs(),
            config.defaults.idle_timeout_seconds
        );
        assert_eq!(base.max_continuations, config.defaults.max_continuations);

        // A per-task override wins for each of the four bounds.
        fm.bounds.idle_timeout = Some(7);
        fm.bounds.max_continuations = Some(1);
        fm.bounds.max_tool_calls = Some(42);
        fm.bounds.max_seconds = Some(crate::config::MaxSeconds::Seconds(123));
        let over = OperationBounds::resolve(&config, &fm);
        assert_eq!(over.idle_timeout.as_secs(), 7);
        assert_eq!(over.max_continuations, 1);
        assert_eq!(over.max_tool_calls, 42);
        assert_eq!(over.max_seconds, Some(123));
    }

    fn default_frontmatter() -> crate::task::TaskFrontmatter {
        crate::task::TaskFrontmatter {
            id: None,
            status: TaskStatus::Ready,
            project: None,
            mother_project: None,
            assignee: None,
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
            bounds: crate::task::TaskBounds::default(),
            requires_user: false,
            external: None,
        }
    }

    fn test_config(operations_dir: String) -> Config {
        Config {
            secrets: Default::default(),
            defaults: Defaults {
                timeout_seconds: 600,
                operations_dir,
                sandbox: None,
                // A generous idle window so the instant fake clients used by most
                // tests are never idle-limited; stall/budget tests set their own.
                idle_timeout_seconds: 30,
                ..Default::default()
            },
            routes: vec![Route {
                glob: "**".to_owned(),
                agents: vec!["codex".to_owned()],
                sandbox: None,
                mounts: Vec::new(),
                orchestration: None,
                env: BTreeMap::new(),
                verify: Vec::new(),
                untrusted: false,
            }],
            agents: BTreeMap::from([(
                "codex".to_owned(),
                AgentConfig {
                    requires_sandbox: false,
                    secrets: std::collections::BTreeMap::new(),
                    untrusted: false,
                    kind: AgentKind::Acp,
                    command: "codex".to_owned(),
                    args: vec![],
                    max_prompt_tokens: None,
                    working_dir: None,
                    env: BTreeMap::new(),
                    interactive_command: None,
                    interactive_args: None,
                    auth_token_env: None,
                    auth_token_target: None,
                    credentials: Vec::new(),
                    streams_output: Some(true),
                    resume_command_template: None,
                    interpreter_agent: None,
                    skip_recap: false,
                    harness: None,
                },
            )]),
            roles: std::collections::BTreeMap::new(),
            git: GitConfig { auto_commit: true },
            sandboxes: std::collections::BTreeMap::new(),
            orchestration: crate::orchestration::OrchestrationPolicy::default(),
            include: Vec::new(),
            requires_commands: Vec::new(),
            requires_secrets: Vec::new(),
            notify: Default::default(),
            trackers: Vec::new(),
        }
    }

    #[test]
    fn resumed_run_egress_label_distinguishes_default_from_task_override() {
        assert_eq!(super::active_egress_label(&[]), "(sandbox default)");
        assert_eq!(
            super::active_egress_label(&[
                "api.example.com".to_owned(),
                "crates.io:443".to_owned()
            ]),
            "api.example.com,crates.io:443"
        );
    }
}
