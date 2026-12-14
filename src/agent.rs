//! Agent execution abstractions.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;

use crate::task::TaskFrontmatter;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRunRequest {
    pub agent_name: String,
    pub role_instructions: Option<String>,
    pub task_path: String,
    pub frontmatter: TaskFrontmatter,
    pub body: String,
    pub timeout: Duration,
    pub session_id: String,
    pub session_log_path: Option<String>,
    /// When true, tee stdout to the terminal and forward terminal stdin to the agent.
    pub interactive: bool,
    /// When true, the agent should only interpret a prior session log into a Varda recap
    /// without performing any new work. Mutually exclusive with `interactive`.
    pub interpret: bool,
    /// When true and the parent stdout is a TTY, tee the agent's stdout to the parent
    /// terminal as the agent runs so the user sees progress. The full stdout is still
    /// captured for recap parsing. Ignored in interactive mode (which already tees).
    pub stream: bool,
    /// Concrete command captured from a prior interactive agent session. When set,
    /// interactive execution resumes that session instead of delivering the task prompt.
    pub resume_command: Option<String>,
    /// Sandbox-visible Unix socket for the host-gated nested-orchestration MCP
    /// broker. When present, Varda also exports it as `VARDA_MCP_SOCKET`. Used for
    /// `local`/`docker` primitives whose guest sees the socket through the project
    /// bind mount.
    pub orchestration_socket_path: Option<String>,
    /// Host `host:port` for the nested-orchestration MCP broker served over TCP,
    /// used for own-kernel microVM primitives (`microsandbox`) whose guest
    /// cannot `connect()` the bind-mounted Unix socket but reaches the host over
    /// TCP. When present, Varda exports it as `VARDA_MCP_ADDR` (and the port alone
    /// as `VARDA_MCP_PORT`). Mutually exclusive with `orchestration_socket_path`.
    pub orchestration_addr: Option<String>,
    /// Workspace mailbox exposed only once the interactive host watcher is ready.
    pub notification_outbox: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRunResult {
    pub recap: String,
    pub requires_user: bool,
    pub suggested_agent: Option<String>,
    /// Command the user can run to resume the agent session, when one was discovered.
    /// Populated for interactive runs from the per-agent `resume_command_template`
    /// in the config, with the discovered external session id substituted in.
    pub resume_command: Option<String>,
}

#[async_trait]
pub trait AgentClient: Send + Sync {
    async fn run_task(&self, request: AgentRunRequest) -> Result<AgentRunResult>;

    async fn plan_task(&self, request: AgentRunRequest) -> Result<AgentRunResult> {
        self.run_task(request).await
    }
}

pub fn build_planning_instructions(timeout: Duration) -> String {
    let minutes = timeout.as_secs() / 60;

    format!(
        r#"You are producing an execution plan for a task managed by Varda.

You have at most {minutes} minutes.

Analyze the task and produce a structured plan. Do NOT execute the task.

Your plan must include:
- A brief summary of what the task requires
- Numbered implementation steps in execution order
- Potential blockers or risks for each step
- Any open questions or ambiguities that should be resolved before starting

Format the plan as markdown starting with a `# Plan` heading."#
    )
}

pub fn build_agent_instructions(timeout: Duration) -> String {
    let minutes = timeout.as_secs() / 60;

    format!(
        r#"You are processing a task managed by Varda.

You have at most {minutes} minutes.

Read and follow all project instructions from CLAUDE.md, AGENTS.md, and copilot-instructions.md found in the project folder. When those files are present, Varda includes their contents below as Project instructions; treat them as mandatory task requirements.

Before the time limit expires, produce a concise recap for the end user.
The recap must include:
- what you completed
- what remains
- any blockers
- whether user interaction is required
- suggested next agent, if applicable

In your recap, include a section listing every file you created, modified, or deleted during this session.
Add a markdown heading called Files touched and list one absolute file path per line below it.
If no files were changed, write (none) under that heading.

After the run finishes, Varda stages and commits exactly the files you list under `Files touched`. You may leave your changes in the working tree, or commit them yourself if that makes the work clearer. This authorization is standing and does not depend on user confirmation.

If you create a git worktree, put it in `<repo>/.worktrees/<slug>` — never next to the repo, in `/tmp`, or in a session or scratch folder, where it is lost with the sandbox or session. If `git check-ignore -q .worktrees/` fails, first run `echo .worktrees/ >> .git/info/exclude` (local, never committed). List files changed in a worktree by their path inside it under `Files touched`; Varda commits them on that worktree's branch.

Never stop to ask for confirmation before editing files, running commands, or producing the git handoff. Do not present a plan and wait for approval. If you are unsure, make the safest reversible choice, proceed, and record the uncertainty in the recap.

This is a headless run: there is no human to approve commands interactively. If the permission layer blocks a command or tool you needed (for example a shell command that was not pre-authorized), do NOT guess around it. Add a markdown heading called `Blocked commands` and, below it, list each blocked command or tool — one per line, the exact command name or invocation (e.g. `msb` or `docker build`). Varda surfaces this list so the orchestrator can add those commands to the task's `allow_commands` allowlist and re-run automatically. If nothing was blocked, omit the heading (or write `(none)` under it).

This is a one-turn headless run. Run required verification commands, such as `cargo check`, `cargo test`, linters, or build commands, in the foreground and wait for their exit status before ending your turn. Do not background verification or end with a promise to continue after a monitor, notification, or future result; there is no human-attached continuation for this turn unless Varda explicitly starts a new one.

At the end of the recap, include exactly one bare machine-readable marker line whose content is either `requires_user: true` or `requires_user: false`.

If you need user input, stop and use the true marker."#
    )
}

/// Instructions for a `bare_result` headless run (scripted callers): no Varda
/// recap contract, so the agent's final message is exactly the answer.
pub fn build_bare_result_instructions(timeout: Duration) -> String {
    let minutes = timeout.as_secs() / 60;

    format!(
        r#"You are processing a task managed by Varda in a headless one-shot run.

You have at most {minutes} minutes. There is no human to approve commands interactively.

Read and follow all project instructions from CLAUDE.md, AGENTS.md, and copilot-instructions.md found in the project folder, when present.

Your final message is consumed verbatim by a script. Make it contain ONLY the answer to the task: no recap, no preamble, no file list, no status markers."#
    )
}

pub fn build_interactive_instructions() -> String {
    r#"You are running an interactive task session managed by Varda.

Read and follow all project instructions from CLAUDE.md, AGENTS.md, and copilot-instructions.md found in the project folder. When those files are present, Varda includes their contents below as Project instructions; treat them as mandatory task requirements.

Help the user accomplish the task. Collaborate with them as you normally would in an interactive shell session: ask clarifying questions when needed, take actions, and report results conversationally. There is no time limit.

If you are blocked waiting for the user (for a missing tool, credential, approval, or a decision only they can make), send one short explanation through `VARDA_NOTIFY_OUTBOX`. Use this only for blockers. Do not include secrets or add the outbox to your files touched. Publish one UTF-8 message by writing a temporary sibling file and renaming it over the outbox. Use this command in a POSIX shell.

```sh
if [ -n "${VARDA_NOTIFY_OUTBOX:-}" ]; then
  tmp=$(mktemp "${VARDA_NOTIFY_OUTBOX}.XXXXXX") &&
    printf '%s\n' 'Please enable the PR tool so I can open the pull request.' > "$tmp" &&
    chmod 644 "$tmp" && mv -f -- "$tmp" "$VARDA_NOTIFY_OUTBOX"
fi
```

In PowerShell, write with `[IO.File]::WriteAllText($tmp, $message)` to a unique sibling of `$env:VARDA_NOTIFY_OUTBOX` and publish with `Move-Item -LiteralPath $tmp -Destination $env:VARDA_NOTIFY_OUTBOX -Force`. The host sends the notification without an agent credential.

Commit and push as the work calls for it, on your own initiative. Varda commits the files reported by the interpreter pass after the session ends, so leaving changes in the working tree is also fine. Keep any commit you make scoped to your own work and leave unrelated user changes untouched.

Never ask the user to confirm a git commit or push, and never stop at "shall I commit this?" Do not ask for confirmation before editing files either: take the action and report it.

Do NOT produce a structured Varda recap, file list, or `requires_user` marker yourself. Once the session ends, Varda will pass the session log to a separate interpreter pass that produces those artifacts. Just focus on doing the work with the user."#.to_owned()
}

pub fn build_interpretation_instructions() -> String {
    r#"You are interpreting a completed interactive Varda session and producing the post-session recap.

A previous interactive session for this task has already ended. Your only job is to read the session log (and any referenced external transcripts you can access) and produce the recap that Varda needs.

Do NOT perform any new work. Do not edit, create, or delete files. Do not run commands beyond what is needed to read the session log or transcripts. Only summarize what already happened.

Produce a concise recap for the end user that includes:
- what was completed during the session
- what remains
- any blockers encountered
- whether user interaction is required to continue
- suggested next agent, if applicable

Include a section listing every file that was created, modified, or deleted during the session, based on what the session log shows.
Add a markdown heading called Files touched and list one absolute file path per line below it.
If no files were changed, write (none) under that heading.

Varda will use this list to stage and commit any changes left uncommitted after the run, so be precise: list only files that were actually touched and use absolute paths.

At the end of the recap, include exactly one bare machine-readable marker line whose content is either `requires_user: true` or `requires_user: false`."#.to_owned()
}

/// Parse the `Files touched` section of a recap into a list of absolute paths.
///
/// The recap convention is documented in `build_agent_instructions`: a markdown
/// heading whose text reads "Files touched" (any heading level), followed by one
/// path per line until the next heading or end of input. List markers (`-`, `*`,
/// `•`), backticks, and surrounding whitespace are stripped. Lines that read
/// `(none)` are ignored, as are non-absolute paths (which Varda cannot stage
/// safely without guessing the repository root).
pub fn parse_files_touched(recap: &str) -> Vec<PathBuf> {
    let mut in_section = false;
    let mut files = Vec::new();

    for line in recap.lines() {
        let trimmed = line.trim();

        if let Some(rest) = trimmed.strip_prefix('#') {
            let heading_text = rest.trim_start_matches('#').trim();
            in_section = heading_text.eq_ignore_ascii_case("files touched");
            continue;
        }

        if !in_section || trimmed.is_empty() {
            continue;
        }

        let path_str = trimmed
            .trim_start_matches(['-', '*', '•'])
            .trim()
            .trim_matches('`')
            .trim();

        if path_str.is_empty() || path_str.eq_ignore_ascii_case("(none)") {
            continue;
        }

        let path = PathBuf::from(path_str);
        if path.is_absolute() {
            files.push(path);
        }
    }

    files
}

/// Parse the `Blocked commands` section of a recap into a list of command
/// strings the agent reported as denied by its permission layer (M12).
///
/// Mirrors [`parse_files_touched`]'s convention: a markdown heading whose text
/// reads "Blocked commands" (any level), followed by one entry per line until
/// the next heading or end of input. List markers (`-`, `*`, `•`) and backticks
/// are stripped; `(none)` and empty lines are ignored. The result feeds the
/// structured `blocked_commands` field of the run outcome, so an orchestrator
/// can add the names to the task's `allow_commands` and re-run without guessing.
pub fn parse_blocked_commands(recap: &str) -> Vec<String> {
    let mut in_section = false;
    let mut commands = Vec::new();

    for line in recap.lines() {
        let trimmed = line.trim();

        if let Some(rest) = trimmed.strip_prefix('#') {
            let heading_text = rest.trim_start_matches('#').trim();
            in_section = heading_text.eq_ignore_ascii_case("blocked commands");
            continue;
        }

        if !in_section || trimmed.is_empty() {
            continue;
        }

        // The trailing machine-readable `requires_user:` marker may follow the
        // list within the same section (no intervening heading); it is never a
        // blocked command, so drop it.
        if trimmed
            .trim_start_matches(['#', '*', ' '])
            .to_ascii_lowercase()
            .starts_with("requires_user:")
        {
            continue;
        }

        let command = trimmed
            .trim_start_matches(['-', '*', '•'])
            .trim()
            .trim_matches('`')
            .trim();

        if command.is_empty() || command.eq_ignore_ascii_case("(none)") {
            continue;
        }

        let command = command.to_owned();
        if !commands.contains(&command) {
            commands.push(command);
        }
    }

    commands
}

pub fn recap_requires_user_interaction(recap: &str) -> bool {
    let mut previous_line_was_user_interaction_heading = false;

    for line in recap.lines() {
        let normalized = normalize_recap_line(line);

        if normalized.eq_ignore_ascii_case("requires_user: true") {
            return true;
        }

        if let Some(answer) = normalized
            .strip_prefix("user interaction required:")
            .or_else(|| normalized.strip_prefix("user interaction required -"))
        {
            if answer_starts_yes(answer) {
                return true;
            }
            continue;
        }

        if previous_line_was_user_interaction_heading {
            if normalized.is_empty() {
                continue;
            }
            if answer_starts_yes(&normalized) {
                return true;
            }
        }

        previous_line_was_user_interaction_heading =
            normalized.eq_ignore_ascii_case("user interaction required");
    }

    false
}

fn normalize_recap_line(line: &str) -> String {
    line.trim()
        .trim_start_matches('#')
        .trim()
        .trim_matches('*')
        .trim()
        .to_ascii_lowercase()
}

fn answer_starts_yes(answer: &str) -> bool {
    let answer = answer.trim_start();
    answer == "yes"
        || answer.strip_prefix("yes").is_some_and(|rest| {
            rest.starts_with(':')
                || rest.starts_with('.')
                || rest.starts_with('-')
                || rest.starts_with(',')
        })
}

#[cfg(test)]
pub mod fake {
    use super::*;

    #[derive(Debug, Clone)]
    pub struct FakeAgentClient {
        result: AgentRunResult,
    }

    impl FakeAgentClient {
        pub fn new(result: AgentRunResult) -> Self {
            Self { result }
        }
    }

    #[async_trait]
    impl AgentClient for FakeAgentClient {
        async fn run_task(&self, _request: AgentRunRequest) -> Result<AgentRunResult> {
            Ok(self.result.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::task::TaskStatus;

    use super::fake::FakeAgentClient;
    use super::*;

    #[test]
    fn bare_result_instructions_omit_recap_contract() {
        let text = build_bare_result_instructions(Duration::from_secs(600));
        assert!(text.contains("10 minutes"));
        assert!(!text.contains("Files touched"));
        assert!(!text.contains("requires_user"));
    }

    #[test]
    fn builds_time_limited_agent_instructions() {
        let instructions = build_agent_instructions(Duration::from_secs(600));

        assert!(instructions.contains("at most 10 minutes"));
        assert!(instructions.contains("produce a concise recap"));
        assert!(instructions.contains("Project instructions"));
        assert!(instructions.contains("Files touched"));
        assert!(instructions.contains("absolute file path"));
        assert!(instructions.contains("requires_user"));
        assert!(!instructions.contains("Do NOT run `git add`"));
        assert!(instructions.contains("commit them yourself"));
        assert!(instructions.contains("This authorization is standing"));
        assert!(instructions.contains("Never stop to ask for confirmation"));
        assert!(instructions.contains("<repo>/.worktrees/<slug>"));
        assert!(!instructions.contains("interactive git rule"));
        assert!(!instructions.contains("Agent field below is `tester`"));
    }

    #[test]
    fn parse_files_touched_extracts_absolute_paths() {
        let recap = "# Recap\n\n## Files touched\n\n- /tmp/a.txt\n- /tmp/b.txt\n* `/tmp/c.txt`\n\nrequires_user: false\n";
        let files = parse_files_touched(recap);
        assert_eq!(
            files,
            vec![
                PathBuf::from("/tmp/a.txt"),
                PathBuf::from("/tmp/b.txt"),
                PathBuf::from("/tmp/c.txt"),
            ]
        );
    }

    #[test]
    fn parse_files_touched_handles_none_marker_and_relative_paths() {
        let recap = "# Recap\n\n### Files touched\n\n(none)\n- relative/path.txt\n\n## Next steps\n\nNothing.\n";
        let files = parse_files_touched(recap);
        assert!(files.is_empty());
    }

    #[test]
    fn agent_instructions_describe_blocked_commands_reporting() {
        let instructions = build_agent_instructions(Duration::from_secs(600));
        assert!(instructions.contains("Blocked commands"));
        assert!(instructions.contains("allow_commands"));
        assert!(instructions.contains("headless run"));
    }

    #[test]
    fn parse_blocked_commands_extracts_and_dedups() {
        let recap = "# Recap\n\n## Blocked commands\n\n- msb\n- `docker build`\n- msb\n\nrequires_user: true\n";
        let blocked = parse_blocked_commands(recap);
        assert_eq!(blocked, vec!["msb".to_owned(), "docker build".to_owned()]);
    }

    #[test]
    fn parse_blocked_commands_handles_none_and_stops_at_next_heading() {
        let none = "## Blocked commands\n\n(none)\n\n## Files touched\n\n/tmp/x\n";
        assert!(parse_blocked_commands(none).is_empty());

        let stops = "## Blocked commands\n\nmsb\n\n## Other\n\ncargo\n";
        assert_eq!(parse_blocked_commands(stops), vec!["msb".to_owned()]);
    }

    #[test]
    fn parse_blocked_commands_absent_section_is_empty() {
        let recap = "# Recap\n\nAll good.\n\nrequires_user: false\n";
        assert!(parse_blocked_commands(recap).is_empty());
    }

    #[test]
    fn parse_files_touched_stops_at_next_heading() {
        let recap = "## Files touched\n\n/tmp/x\n\n## Other\n\n/tmp/should-not-be-included\n";
        let files = parse_files_touched(recap);
        assert_eq!(files, vec![PathBuf::from("/tmp/x")]);
    }

    #[test]
    fn interactive_instructions_omit_recap_requirements() {
        let instructions = build_interactive_instructions();

        assert!(instructions.contains("interactive task session"));
        assert!(instructions.contains("VARDA_NOTIFY_OUTBOX"));
        assert!(!instructions.contains("at most"));
        assert!(!instructions.contains("minutes."));
        assert!(!instructions.contains("Files touched"));
        assert!(!instructions.contains("do NOT run `git add`"));
        assert!(instructions.contains("on your own initiative"));
        assert!(instructions.contains("Never ask the user to confirm a git commit or push"));
        assert!(instructions.contains("Do NOT produce a structured Varda recap"));
        assert!(instructions.contains("interpreter pass"));
    }

    #[test]
    fn interpretation_instructions_request_recap_from_log() {
        let instructions = build_interpretation_instructions();

        assert!(instructions.contains("interpreting a completed interactive Varda session"));
        assert!(instructions.contains("Do NOT perform any new work"));
        assert!(instructions.contains("Files touched"));
        assert!(instructions.contains("requires_user"));
    }

    #[test]
    fn detects_requires_user_recap_markers() {
        assert!(recap_requires_user_interaction(
            "Completed nothing.\nrequires_user: true"
        ));
        assert!(recap_requires_user_interaction(
            "**User Interaction Required**\nYes: run the smoke suite locally."
        ));
        assert!(recap_requires_user_interaction(
            "User interaction required: yes, provide credentials."
        ));
        assert!(!recap_requires_user_interaction("requires_user: false"));
        assert!(!recap_requires_user_interaction(
            "User interaction required: no.\nContinue with codex."
        ));
    }

    #[tokio::test]
    async fn fake_agent_returns_configured_result() {
        let client = FakeAgentClient::new(AgentRunResult {
            recap: "done".to_owned(),
            requires_user: false,
            suggested_agent: Some("codex".to_owned()),
            resume_command: None,
        });

        let result = client
            .run_task(AgentRunRequest {
                agent_name: "codex".to_owned(),
                role_instructions: None,
                task_path: "task.md".to_owned(),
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
            })
            .await
            .expect("fake agent should return a result");

        assert_eq!(result.recap, "done");
        assert!(!result.requires_user);
        assert_eq!(result.suggested_agent.as_deref(), Some("codex"));
    }
}
