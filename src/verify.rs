//! Host-side verification gate (#674): before a worker's `files_touched` is
//! committed, run the project's configured `verify` commands on the HOST. The
//! sandbox that produced the change is not a trustworthy witness to whether it
//! builds or tests clean — a warmed cache can let it build there while it
//! still fails on the host, and its own network/filesystem restrictions can
//! make it self-report failures that do not reproduce on the host either. The
//! host is the authority; the box is not.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// Result of running a route's configured `verify` commands against a
/// project's working tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// No `verify` command configured for the matched route; the gate did not run.
    Skipped,
    /// Every configured command exited zero, in order.
    Passed { commands: Vec<String> },
    /// A command exited non-zero. Combined stdout+stderr, for the recap and
    /// for whoever picks the task up next.
    Failed { command: String, output: String },
}

impl VerificationOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Skipped => "skipped",
            Self::Passed { .. } => "passed",
            Self::Failed { .. } => "failed",
        }
    }
}

/// A command that runs `line` through the platform shell: `sh -c` on Unix,
/// `cmd /C` on Windows.
fn shell_command(line: &str) -> Command {
    #[cfg(windows)]
    let (shell, flag) = ("cmd", "/C");
    #[cfg(not(windows))]
    let (shell, flag) = ("sh", "-c");
    let mut command = Command::new(shell);
    command.arg(flag).arg(line);
    command
}

/// Run `commands` in order inside `project_path`, stopping at the first
/// failure. Each entry is a full shell line executed via the platform shell (`sh -c` / `cmd /C`), so config
/// can use pipelines/flags freely (e.g. `cargo check --all-targets`).
pub fn run_verification(project_path: &Path, commands: &[String]) -> Result<VerificationOutcome> {
    if commands.is_empty() {
        return Ok(VerificationOutcome::Skipped);
    }
    for command in commands {
        let output = shell_command(command)
            .current_dir(project_path)
            .output()
            .with_context(|| {
                format!(
                    "failed to run verification command `{command}` in {}",
                    project_path.display()
                )
            })?;
        if !output.status.success() {
            let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
            combined.push_str(&String::from_utf8_lossy(&output.stderr));
            return Ok(VerificationOutcome::Failed {
                command: command.clone(),
                output: combined,
            });
        }
    }
    Ok(VerificationOutcome::Passed {
        commands: commands.to_vec(),
    })
}

/// Result of [`run_verification_bounded`]: how the sequence ended, with the
/// tail of the combined output of the command that ended it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedVerification {
    /// Commands started, in order (the last one is the one that ended the run).
    pub commands_run: Vec<String>,
    /// Exit code of the last command run. `None` when it timed out or was
    /// killed by a signal.
    pub exit_code: Option<i32>,
    /// The shared deadline passed and the last command was killed.
    pub timed_out: bool,
    /// Last `tail_lines` lines of the last command's combined stdout+stderr.
    pub output_tail: String,
}

impl BoundedVerification {
    pub fn passed(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }
}

/// [`run_verification`] under one shared `timeout` (task #1580): a hung build
/// or test is killed (its whole process group on Unix) instead of wedging the
/// caller. Output goes to a temp file rather than pipes, so a grandchild that
/// keeps a pipe open cannot outlive the deadline either. Stops at the first
/// failing command; `commands` must be non-empty.
pub fn run_verification_bounded(
    project_path: &Path,
    commands: &[String],
    timeout: Duration,
    tail_lines: usize,
) -> Result<BoundedVerification> {
    anyhow::ensure!(!commands.is_empty(), "no verification commands to run");
    let deadline = Instant::now() + timeout;
    let mut commands_run = Vec::new();
    let mut last = None;
    for command_line in commands {
        commands_run.push(command_line.clone());
        let log_path = std::env::temp_dir().join(format!(
            "varda-verify-{}-{}.log",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let log = fs::File::create(&log_path)
            .with_context(|| format!("failed to create {}", log_path.display()))?;
        let mut command = shell_command(command_line);
        command
            .current_dir(project_path)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let spawned = command.spawn().with_context(|| {
            format!(
                "failed to run verification command `{command_line}` in {}",
                project_path.display()
            )
        });
        let mut child = match spawned {
            Ok(child) => child,
            Err(error) => {
                let _ = fs::remove_file(&log_path);
                return Err(error);
            }
        };
        let (exit_code, timed_out) = loop {
            if let Some(status) = child.try_wait()? {
                break (status.code(), false);
            }
            if Instant::now() >= deadline {
                #[cfg(unix)]
                // SAFETY: the child leads its own process group (`process_group(0)`)
                // and is not yet reaped, so the id cannot name another group.
                unsafe {
                    libc::killpg(child.id() as libc::pid_t, libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                break (None, true);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let output = fs::read(&log_path).unwrap_or_default();
        let _ = fs::remove_file(&log_path);
        let result = BoundedVerification {
            commands_run: commands_run.clone(),
            exit_code,
            timed_out,
            output_tail: tail_lines_of(&String::from_utf8_lossy(&output), tail_lines),
        };
        let passed = result.passed();
        last = Some(result);
        if !passed {
            break;
        }
    }
    Ok(last.expect("commands is non-empty"))
}

/// The last `lines` lines of `text`.
pub fn tail_lines_of(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tempdir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "varda-verify-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn no_commands_is_skipped() {
        let dir = tempdir();
        let outcome = run_verification(&dir, &[]).unwrap();
        assert_eq!(outcome, VerificationOutcome::Skipped);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn all_commands_succeeding_is_passed() {
        let dir = tempdir();
        let outcome = run_verification(&dir, &["true".to_owned(), "true".to_owned()]).unwrap();
        assert_eq!(
            outcome,
            VerificationOutcome::Passed {
                commands: vec!["true".to_owned(), "true".to_owned()]
            }
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failing_command_is_failed_and_stops_the_sequence() {
        let dir = tempdir();
        let marker = dir.join("should-not-exist");
        let outcome = run_verification(
            &dir,
            &["exit 1".to_owned(), format!("touch {}", marker.display())],
        )
        .unwrap();
        match outcome {
            VerificationOutcome::Failed { command, .. } => assert_eq!(command, "exit 1"),
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(!marker.exists(), "sequence should stop at first failure");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn failure_output_captures_stderr() {
        let dir = tempdir();
        let outcome = run_verification(&dir, &["echo boom 1>&2; exit 1".to_owned()]).unwrap();
        match outcome {
            VerificationOutcome::Failed { output, .. } => {
                assert!(output.contains("boom"), "output was: {output}")
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        fs::remove_dir_all(&dir).ok();
    }

    /// Regression for the ef64e83 incident: a `Dockerfile.agents` change added
    /// `cargo fetch --locked` after copying only `Cargo.toml`/`Cargo.lock`, so
    /// `cargo` failed with "no targets specified in the manifest". The gate
    /// must refuse (report Failed), not silently pass, when the configured
    /// verification command fails this way.
    #[test]
    fn refuses_a_manifest_only_cargo_fetch_like_failure() {
        let dir = tempdir();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"regress\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        // No `src/`, so `cargo fetch` (if available) or our stand-in shell
        // check fails exactly as `ef64e83` did: no targets in the manifest.
        let outcome = run_verification(
            &dir,
            &[format!(
                "test -f {}/src/main.rs -o -f {}/src/lib.rs",
                dir.display(),
                dir.display()
            )],
        )
        .unwrap();
        assert!(
            matches!(outcome, VerificationOutcome::Failed { .. }),
            "expected the gate to refuse a manifest with no targets, got {outcome:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bounded_run_reports_exit_code_and_tail_and_stops_at_first_failure() {
        let dir = tempdir().join("bounded-fail");
        fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("should-not-exist");
        let result = run_verification_bounded(
            &dir,
            &[
                "echo one; echo two 1>&2; echo three; exit 3".to_owned(),
                format!("touch {}", marker.display()),
            ],
            Duration::from_secs(30),
            2,
        )
        .unwrap();
        assert_eq!(result.exit_code, Some(3));
        assert!(!result.timed_out);
        assert!(!result.passed());
        assert_eq!(result.commands_run.len(), 1);
        assert_eq!(result.output_tail.lines().count(), 2, "{}", result.output_tail);
        assert!(result.output_tail.ends_with("three"), "{}", result.output_tail);
        assert!(!marker.exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bounded_run_passes_when_every_command_succeeds() {
        let dir = tempdir().join("bounded-pass");
        fs::create_dir_all(&dir).unwrap();
        let result = run_verification_bounded(
            &dir,
            &["true".to_owned(), "echo ok".to_owned()],
            Duration::from_secs(30),
            10,
        )
        .unwrap();
        assert!(result.passed());
        assert_eq!(result.commands_run, ["true", "echo ok"]);
        assert_eq!(result.output_tail, "ok");
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn bounded_run_kills_a_hung_command_and_its_children_at_the_deadline() {
        let dir = tempdir().join("bounded-hang");
        fs::create_dir_all(&dir).unwrap();
        let started = Instant::now();
        // The background `sleep` would keep a pipe open past the leader's death;
        // the file-backed output and the process-group kill must not wait for it.
        let result = run_verification_bounded(
            &dir,
            &["echo started; sleep 30 & sleep 30".to_owned()],
            Duration::from_millis(500),
            10,
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
        assert!(result.timed_out);
        assert_eq!(result.exit_code, None);
        assert!(!result.passed());
        assert_eq!(result.output_tail, "started");
        fs::remove_dir_all(&dir).ok();
    }
}
