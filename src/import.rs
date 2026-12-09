//! `varda import claude <uuid>`: attach a Claude Code session that ran outside
//! Varda to a task, so the task carries the conversation (session id, transcript
//! path, resume command) exactly as if Varda had captured it from its own run.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::Config;
use crate::task;

/// A Claude Code transcript found on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeTranscript {
    pub session_id: String,
    pub path: PathBuf,
    /// The directory the session ran in (the transcript's first `cwd`).
    pub cwd: Option<PathBuf>,
    /// The first prompt the operator typed, for naming a new task.
    pub first_prompt: Option<String>,
}

/// Claude Code's config dir on the host: `$CLAUDE_CONFIG_DIR`, else `~/.claude`.
pub fn claude_config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".claude")
}

/// A session id is a UUID; refuse anything else so it can never name a path
/// outside `projects/`.
fn validate_session_id(session_id: &str) -> Result<()> {
    let shape = session_id.len() == 36
        && session_id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    if !shape {
        bail!(
            "'{session_id}' is not a Claude session id (a UUID like 0b47c9e8-45a5-421a-b1c4-e6968fa49ed8)"
        );
    }
    Ok(())
}

/// Find `<config_dir>/projects/*/<session_id>.jsonl` and read its cwd and first prompt.
pub fn find_claude_transcript(config_dir: &Path, session_id: &str) -> Result<ClaudeTranscript> {
    validate_session_id(session_id)?;
    let projects = config_dir.join("projects");
    let file_name = format!("{session_id}.jsonl");
    let entries = fs::read_dir(&projects)
        .with_context(|| format!("cannot read Claude sessions in {}", projects.display()))?;
    let path = entries
        .flatten()
        .map(|entry| entry.path().join(&file_name))
        .find(|path| path.is_file())
        .with_context(|| {
            format!(
                "no Claude session {session_id} under {}",
                projects.display()
            )
        })?;
    let content =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let (cwd, first_prompt) = transcript_meta(&content);
    Ok(ClaudeTranscript {
        session_id: session_id.to_owned(),
        path,
        cwd,
        first_prompt,
    })
}

fn transcript_meta(content: &str) -> (Option<PathBuf>, Option<String>) {
    let mut cwd = None;
    let mut first_prompt = None;
    for line in content.lines() {
        let Ok(record) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if cwd.is_none() {
            cwd = record["cwd"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
        }
        if first_prompt.is_none() && record["type"] == "user" && record["isMeta"] != true {
            first_prompt = prompt_text(&record["message"]["content"]);
        }
        if cwd.is_some() && first_prompt.is_some() {
            break;
        }
    }
    (cwd, first_prompt)
}

/// The operator's text in a user message, skipping tool results and the
/// `<command-…>`/`<system-reminder>` wrappers Claude Code injects as user turns.
fn prompt_text(content: &serde_json::Value) -> Option<String> {
    let text = match content {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Array(blocks) => blocks
            .iter()
            .filter(|block| block["type"] == "text")
            .filter_map(|block| block["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => return None,
    };
    let text = text.trim();
    (!text.is_empty() && !text.starts_with('<')).then(|| text.to_owned())
}

/// A task name from the first prompt: its first line, cut to 60 characters.
fn task_name(transcript: &ClaudeTranscript) -> String {
    let name: String = transcript
        .first_prompt
        .as_deref()
        .and_then(|prompt| prompt.lines().find(|line| !line.trim().is_empty()))
        .map(|line| line.trim().chars().take(60).collect())
        .unwrap_or_default();
    let name = name.trim().to_owned();
    if name.is_empty() {
        format!("claude session {}", &transcript.session_id[..8])
    } else {
        name
    }
}

pub struct ImportOptions<'a> {
    pub task: Option<&'a Path>,
    pub project: Option<&'a Path>,
    pub agent: Option<&'a str>,
    pub sandbox: Option<&'a str>,
    pub name: Option<&'a str>,
}

/// Attach the transcript to `options.task`, or to a new task created for it.
/// Returns the task path.
pub fn import_claude_session(
    config: &Config,
    transcript: &ClaudeTranscript,
    options: &ImportOptions<'_>,
) -> Result<PathBuf> {
    let (task_path, created) = match options.task {
        Some(task_ref) => (task::resolve_task_reference(config, task_ref)?, false),
        None => {
            let project = match options.project.or(transcript.cwd.as_deref()) {
                Some(path) => path.to_path_buf(),
                None => task::resolve_project_path(None)?,
            };
            if let Some(name) = options.sandbox
                && name != crate::config::DEFAULT_SANDBOX_PROVIDER
                && !config.sandboxes.contains_key(name)
            {
                bail!(
                    "sandbox '{name}' is not configured; add a `[sandboxes.{name}]` entry or use `local`"
                );
            }
            let name = options
                .name
                .map(str::to_owned)
                .unwrap_or_else(|| task_name(transcript));
            let description = format!(
                "Imported Claude session `{}`.\n\n{}",
                transcript.session_id,
                transcript.first_prompt.as_deref().unwrap_or("")
            );
            let path = task::create_task(
                config,
                &name,
                &project,
                options.agent,
                Some(description.trim_end()),
                options.sandbox,
            )?;
            (path, true)
        }
    };

    let resume_command = resume_command(
        config,
        &task::load_task(&task_path)?,
        &transcript.session_id,
    );
    let session_id = transcript.session_id.clone();
    let log = transcript.path.display().to_string();
    task::update_task_locked(&task_path, |doc| {
        let fm = &mut doc.frontmatter;
        if fm.agent_session_ids.last() == Some(&session_id) {
            return Ok(false);
        }
        fm.agent_session_ids.push(session_id);
        fm.agent_session_logs.push(log);
        if let Some(command) = resume_command {
            fm.agent_resume_commands.push(command);
        }
        // A new task stays in backlog: `varda task resume` (or the shell
        // aliases' `--id`) continues it; a headless `varda run` never picks it up.
        if created {
            fm.operator_secret_sandbox = options.sandbox.map(str::to_owned);
        }
        Ok(true)
    })?;
    Ok(task_path)
}

/// The task agent's `resume_command_template` filled for this session, when
/// the agent has one.
fn resume_command(config: &Config, doc: &task::TaskDocument, session_id: &str) -> Option<String> {
    let project = doc.frontmatter.project.as_deref()?;
    let assignee = doc.frontmatter.assignee.as_deref();
    // The route's agent when a route covers the project, else the assignee as named.
    let agent = crate::routing::match_route(config, Path::new(project), assignee)
        .map(|route| route.agent)
        .ok()
        .or_else(|| assignee.map(str::to_owned))?;
    let template = config
        .agents
        .get(&agent)?
        .resume_command_template
        .as_deref()?;
    Some(crate::runner::remove_empty_prompt_slot(
        &crate::acp::expand_resume_template(template, session_id, project),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0b47c9e8-45a5-421a-b1c4-e6968fa49ed8";

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "varda-import-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn session_id_must_be_a_uuid() {
        assert!(validate_session_id(ID).is_ok());
        assert!(validate_session_id("../../etc/passwd").is_err());
        assert!(validate_session_id("0b47c9e8x45a5-421a-b1c4-e6968fa49ed8").is_err());
        assert!(validate_session_id("").is_err());
    }

    #[test]
    fn finds_transcript_and_reads_cwd_and_first_prompt() {
        let dir = temp_dir("find");
        let project_dir = dir.join("projects").join("-work-app");
        fs::create_dir_all(&project_dir).unwrap();
        let lines = [
            r#"{"type":"summary","summary":"x"}"#,
            r#"{"type":"user","isMeta":true,"cwd":"/work/app","message":{"role":"user","content":"<command-name>/clear</command-name>"}}"#,
            r#"{"type":"user","cwd":"/work/app","message":{"role":"user","content":[{"type":"text","text":"Fix the login bug\nmore detail"}]}}"#,
        ];
        fs::write(project_dir.join(format!("{ID}.jsonl")), lines.join("\n")).unwrap();

        let found = find_claude_transcript(&dir, ID).unwrap();
        assert_eq!(found.path, project_dir.join(format!("{ID}.jsonl")));
        assert_eq!(found.cwd, Some(PathBuf::from("/work/app")));
        assert_eq!(
            found.first_prompt.as_deref(),
            Some("Fix the login bug\nmore detail")
        );
        assert_eq!(task_name(&found), "Fix the login bug");
    }

    #[test]
    fn missing_transcript_is_an_error() {
        let dir = temp_dir("missing");
        fs::create_dir_all(dir.join("projects/-a")).unwrap();
        let error = find_claude_transcript(&dir, ID).unwrap_err();
        assert!(error.to_string().contains("no Claude session"), "{error}");
    }

    #[test]
    fn task_name_falls_back_to_the_session_id() {
        let transcript = ClaudeTranscript {
            session_id: ID.to_owned(),
            path: PathBuf::new(),
            cwd: None,
            first_prompt: None,
        };
        assert_eq!(task_name(&transcript), "claude session 0b47c9e8");
    }
}
