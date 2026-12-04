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

/// Hard cap on one verification command's log file. The code under test is
/// untrusted and can print without bound; past this the command's process
/// group is killed so a runaway cannot fill the host disk. Checked every poll
/// (~50 ms), so the file may overshoot by one poll interval of writes.
const MAX_VERIFY_LOG_BYTES: u64 = 16 * 1024 * 1024;
/// How much of the log's tail is read back into host memory. `output_tail` is
/// the last `tail_lines` lines of AT MOST this many bytes — a huge log is never
/// read whole.
const MAX_VERIFY_TAIL_BYTES: u64 = 1024 * 1024;

/// Result of [`run_verification_bounded`]: how the sequence ended, with the
/// tail of the combined output of the command that ended it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedVerification {
    /// Commands started, in order (the last one is the one that ended the run).
    pub commands_run: Vec<String>,
    /// Exit code of the last command run. `None` when it timed out, was killed
    /// for exceeding the output cap, or was killed by a signal.
    pub exit_code: Option<i32>,
    /// The shared deadline passed and the last command was killed.
    pub timed_out: bool,
    /// The last command's log exceeded [`MAX_VERIFY_LOG_BYTES`] and it was
    /// killed (with its process group) to bound host disk use.
    pub output_capped: bool,
    /// Last `tail_lines` lines of the last command's combined stdout+stderr,
    /// read from at most the last [`MAX_VERIFY_TAIL_BYTES`] of the log.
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
/// keeps a pipe open cannot outlive the deadline either. The log is capped at
/// [`MAX_VERIFY_LOG_BYTES`] (a flooding command is killed like a hung one) and
/// only its last [`MAX_VERIFY_TAIL_BYTES`] are read back, so untrusted output
/// can exhaust neither host disk nor host memory. Stops at the first failing
/// command; `commands` must be non-empty.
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
        let stdout = match log.try_clone() {
            Ok(clone) => clone,
            Err(error) => {
                let _ = fs::remove_file(&log_path);
                return Err(error).context("failed to clone the verification log handle");
            }
        };
        let mut command = shell_command(command_line);
        command
            .current_dir(project_path)
            .stdin(Stdio::null())
            .stdout(stdout)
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
        let (exit_code, timed_out, output_capped) = loop {
            match child.try_wait() {
                Ok(Some(status)) => break (status.code(), false, false),
                Ok(None) => {}
                Err(error) => {
                    // An early return must not leave the child (or its group)
                    // running behind it.
                    kill_process_group(&mut child);
                    let _ = fs::remove_file(&log_path);
                    return Err(error).context("failed to poll the verification command");
                }
            }
            let expired = Instant::now() >= deadline;
            let oversized = fs::metadata(&log_path)
                .map(|meta| meta.len() > MAX_VERIFY_LOG_BYTES)
                .unwrap_or(false);
            if expired || oversized {
                kill_process_group(&mut child);
                break (None, expired, oversized);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let output = read_log_tail(&log_path, MAX_VERIFY_TAIL_BYTES);
        let _ = fs::remove_file(&log_path);
        let result = BoundedVerification {
            commands_run: commands_run.clone(),
            exit_code,
            timed_out,
            output_capped,
            output_tail: tail_lines_of(&output, tail_lines),
        };
        let passed = result.passed();
        last = Some(result);
        if !passed {
            break;
        }
    }
    Ok(last.expect("commands is non-empty"))
}

/// SIGKILL the child's whole process group (Unix) and reap the child, so no
/// group member outlives the call. On non-Unix only the child itself is killed.
fn kill_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    // SAFETY: the child leads its own process group (`process_group(0)`) and is
    // not yet reaped, so the id cannot name another group.
    unsafe {
        libc::killpg(child.id() as libc::pid_t, libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Read at most the last `max_bytes` of `path` into memory, dropping the
/// leading partial line when the read started mid-line. A missing or
/// unreadable file reads as empty. The read is hard-bounded (`take`) even if
/// the file grows between the size check and the read.
fn read_log_tail(path: &Path, max_bytes: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let truncated = len > max_bytes;
    if truncated && file.seek(SeekFrom::End(-(max_bytes as i64))).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let _ = file.take(max_bytes).read_to_end(&mut bytes);
    let text = String::from_utf8_lossy(&bytes);
    if truncated {
        // The chunk starts mid-line: drop that partial first line. A chunk
        // with no newline at all is one giant line — keep it (bounded) rather
        // than report nothing.
        match text.find('\n') {
            Some(newline) => text[newline + 1..].to_owned(),
            None => text.into_owned(),
        }
    } else {
        text.into_owned()
    }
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

    #[cfg(unix)]
    #[test]
    fn bounded_run_kills_a_command_that_floods_output() {
        let dir = tempdir().join("bounded-flood");
        fs::create_dir_all(&dir).unwrap();
        let started = Instant::now();
        // ~40 MB in 100 KB chunks: crosses the 16 MiB log cap long before it
        // finishes, and finishes in seconds if the cap were missing (so the
        // 30 s timeout would not mask a regression).
        let result = run_verification_bounded(
            &dir,
            &["i=0; while [ $i -lt 400 ]; do head -c 100000 /dev/zero; i=$((i+1)); done".to_owned()],
            Duration::from_secs(30),
            10,
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(15), "{:?}", started.elapsed());
        assert!(result.output_capped, "{result:?}");
        assert!(!result.timed_out);
        assert_eq!(result.exit_code, None);
        assert!(!result.passed());
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn bounded_run_reads_only_a_bounded_tail_of_a_large_log() {
        let dir = tempdir().join("bounded-tail");
        fs::create_dir_all(&dir).unwrap();
        // ~2.2 MB of lines: above the 1 MiB read cap, below the 16 MiB kill cap.
        let result = run_verification_bounded(
            &dir,
            &[format!(
                "i=0; while [ $i -lt 20000 ]; do echo \"line-$i-{}\"; i=$((i+1)); done",
                "x".repeat(100)
            )],
            Duration::from_secs(30),
            3,
        )
        .unwrap();
        assert!(result.passed(), "{result:?}");
        assert!(!result.output_capped);
        let expected: Vec<String> = (19997..20000)
            .map(|i| format!("line-{i}-{}", "x".repeat(100)))
            .collect();
        assert_eq!(result.output_tail, expected.join("\n"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn log_tail_read_is_bounded_and_drops_the_partial_first_line() {
        let dir = tempdir().join("tail-read");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        let mut content = String::new();
        for i in 0..3000 {
            content.push_str(&format!("line-{i}-{}\n", "y".repeat(100)));
        }
        fs::write(&path, &content).unwrap();
        let tail = read_log_tail(&path, 1024);
        assert!(tail.len() <= 1024, "{}", tail.len());
        assert!(tail.lines().all(|line| line.starts_with("line-")), "{tail}");
        assert_eq!(
            tail.lines().last().unwrap(),
            format!("line-2999-{}", "y".repeat(100))
        );
        // A whole-file read (under the cap) is returned verbatim.
        assert_eq!(read_log_tail(&path, content.len() as u64), content);
        // Missing files read as empty, never error.
        assert_eq!(read_log_tail(&dir.join("absent"), 1024), "");
        fs::remove_dir_all(&dir).ok();
    }
}
