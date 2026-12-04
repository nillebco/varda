//! User notification support.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "macos", not(test)))]
use std::process::Command;
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;
use uuid::Uuid;

use crate::agent::AgentRunRequest;
use crate::config::Config;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NotificationRecord {
    pub kind: NotificationKind,
    pub task_path: String,
    pub recap_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub message: String,
    pub signal: NotificationSignal,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    NeedsUser,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NotificationSignal {
    pub title: String,
    pub body: String,
}

pub fn notify_user_interaction(
    config: &Config,
    task_path: &Path,
    recap_path: &Path,
) -> Result<PathBuf> {
    let signal = NotificationSignal {
        title: "Varda needs user input".to_string(),
        body: format!(
            "Task {} requires user interaction. See recap {}.",
            task_path.display(),
            recap_path.display()
        ),
    };
    let record = NotificationRecord {
        kind: NotificationKind::NeedsUser,
        task_path: task_path.display().to_string(),
        recap_path: recap_path.display().to_string(),
        session_id: None,
        message: signal.body.clone(),
        signal,
    };

    let path = write_notification(config, &record)?;
    emit_signal(&record.signal);

    Ok(path)
}

/// Notify the user that a running task is asking them a question (task #1583,
/// the broker's `request_user`). Same backend as an interactive agent's blocked
/// notification (#1592): a record under `operations/runs`, the desktop alert,
/// and the configured `notify.command`, each delivery bounded. The broker
/// supplies the question and session context directly; the question is
/// sanitized like an outbox message. Blocks until delivery finishes, so call it
/// from a blocking thread (the broker runs on `spawn_blocking`), never from an
/// async worker.
pub fn notify_request_user(
    config: &Config,
    task_path: &Path,
    recap_path: &Path,
    session_id: Option<&str>,
    task_id: u64,
    question: &str,
) -> Result<PathBuf> {
    let question = sanitize_message(question);
    let record = NotificationRecord {
        kind: NotificationKind::NeedsUser,
        task_path: task_path.display().to_string(),
        recap_path: recap_path.display().to_string(),
        session_id: session_id.map(str::to_owned),
        signal: NotificationSignal {
            title: format!("Varda task {task_id} asks you"),
            body: format!("{question} (answer: varda task resume {task_id})"),
        },
        message: question,
    };
    let path = write_notification(config, &record)?;
    let delivery = deliver_interactive(config, &record);
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.block_on(delivery),
        Err(_) => match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime.block_on(delivery),
            Err(error) => eprintln!("failed to deliver notification: {error}"),
        },
    }
    Ok(path)
}

/// Control characters dropped, capped at [`MAX_CHARS`], trimmed.
fn sanitize_message(text: &str) -> String {
    let message: String = text
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_CHARS)
        .collect();
    message.trim().to_owned()
}

pub const OUTBOX_ENV: &str = "VARDA_NOTIFY_OUTBOX";
const OUTBOX_DIR: &str = ".varda-notify";
const MAX_BYTES: u64 = 4096;
const MAX_CHARS: usize = 500;
const COOLDOWN: Duration = Duration::from_secs(30);
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);

pub fn interactive_outbox(request: &AgentRunRequest) -> Result<PathBuf> {
    // Runner-issued UUIDs scope the mailbox to this launch, including resumes.
    let id = Uuid::parse_str(&request.session_id).context("invalid notification session ID")?;
    let project = match request.frontmatter.project.as_deref() {
        Some(project) => std::path::absolute(project)?,
        None => std::env::current_dir()?,
    };
    Ok(project.join(OUTBOX_DIR).join(format!("{id}.message")))
}

pub struct InteractiveWatcher<'a> {
    config: &'a Config,
    outbox: Outbox,
    task_path: String,
    session_id: String,
    last_delivery: Option<Instant>,
    claimed: bool,
}

impl<'a> InteractiveWatcher<'a> {
    pub fn new(config: &'a Config, request: &AgentRunRequest, path: &Path) -> Result<Self> {
        Ok(Self {
            config,
            outbox: Outbox::new(path).with_context(|| {
                format!("failed to open notification mailbox {}", path.display())
            })?,
            task_path: request.task_path.clone(),
            session_id: request.session_id.clone(),
            last_delivery: None,
            claimed: false,
        })
    }

    pub async fn poll(&mut self) {
        let result = self.take_pending(Instant::now());
        match result {
            Ok(Some(record)) => deliver_interactive(self.config, &record).await,
            Ok(None) => {}
            Err(error) => eprintln!("failed to record interactive notification: {error:#}"),
        }
    }

    fn take_pending(&mut self, now: Instant) -> Result<Option<NotificationRecord>> {
        if self
            .last_delivery
            .is_some_and(|last| now.duration_since(last) < COOLDOWN)
        {
            return Ok(None);
        }
        // Move the submission out of the publish slot before reading it, so
        // deleting the delivered file cannot delete a concurrent publication.
        if !self.claimed {
            self.claimed = self.outbox.claim();
        }
        if !self.claimed {
            return Ok(None);
        }
        let Some(message) = self.outbox.read_message() else {
            self.clear_claim();
            return Ok(None);
        };
        let record = NotificationRecord {
            kind: NotificationKind::NeedsUser,
            task_path: self.task_path.clone(),
            recap_path: String::new(),
            session_id: Some(self.session_id.clone()),
            signal: NotificationSignal {
                title: "Varda needs user input".to_owned(),
                body: format!("Blocked: {message}"),
            },
            message,
        };
        write_notification(self.config, &record)?;
        self.last_delivery = Some(now);
        self.clear_claim();
        Ok(Some(record))
    }

    fn clear_claim(&mut self) {
        self.outbox.remove(&self.outbox.claimed);
        self.claimed = false;
    }

    pub fn discard(&self) {
        if self.claimed {
            self.outbox.remove(&self.outbox.claimed);
        }
        self.outbox.remove(&self.outbox.pending);
    }
}

async fn deliver_interactive(config: &Config, record: &NotificationRecord) {
    let configured = async {
        if let Some((program, args)) = config.notify.command.split_first() {
            let mut command = tokio::process::Command::new(program);
            command.args(args).envs([
                ("VARDA_NOTIFY_TITLE", record.signal.title.as_str()),
                ("VARDA_NOTIFY_BODY", record.signal.body.as_str()),
                ("VARDA_NOTIFY_TASK", record.task_path.as_str()),
                (
                    "VARDA_NOTIFY_SESSION",
                    record.session_id.as_deref().unwrap_or_default(),
                ),
            ]);
            run_notifier(command, "configured command").await;
        }
    };
    let platform = async {
        #[cfg(all(target_os = "macos", not(test)))]
        {
            let mut command = tokio::process::Command::new("/usr/bin/osascript");
            command.args(notification_args(&record.signal));
            run_notifier(command, "osascript").await;
        }
    };
    tokio::join!(configured, platform);
}

async fn run_notifier(mut command: tokio::process::Command, label: &str) {
    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match tokio::time::timeout(DELIVERY_TIMEOUT, command.status()).await {
        Ok(Ok(status)) if status.success() => {}
        Ok(Ok(status)) => eprintln!("notification {label} exited with status {status}"),
        Ok(Err(error)) => eprintln!("failed to run notification {label}: {error}"),
        Err(_) => eprintln!("notification {label} timed out"),
    }
}

#[cfg(unix)]
type OutboxPath = std::ffi::CString;
#[cfg(windows)]
type OutboxPath = PathBuf;

struct Outbox {
    pending: OutboxPath,
    claimed: OutboxPath,
    // Pin the directory so a guest cannot redirect the host's reads by
    // substituting a symlink or junction after initialization.
    #[cfg_attr(windows, allow(dead_code))]
    directory: File,
}

impl Outbox {
    fn new(path: &Path) -> io::Result<Self> {
        let parent = path.parent().expect("notification path has a parent");
        let created = match fs::create_dir(parent) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
            Err(error) => return Err(error),
        };
        let directory = open_outbox_dir(parent)?;
        #[cfg(unix)]
        if created {
            use std::os::unix::fs::PermissionsExt;
            // Guests can run under a different UID. Let them publish by exact
            // name without listing the directory or deleting other users' files.
            directory.set_permissions(fs::Permissions::from_mode(0o1733))?;
        }
        #[cfg(windows)]
        let _ = created; // The process container inherits workspace ACLs.

        let claimed = path.with_extension(format!("{}.claimed", Uuid::new_v4()));
        Ok(Self {
            pending: outbox_path(path)?,
            claimed: outbox_path(&claimed)?,
            directory,
        })
    }

    fn claim(&self) -> bool {
        if !self.pending_is_file() || !self.reserve_claim() {
            return false;
        }
        // The destination is a regular file. A directory swapped in after
        // the precheck cannot replace it and occupy the claim slot.
        if self.rename_to_claim() {
            return true;
        }
        self.remove(&self.claimed);
        false
    }

    fn read_message(&self) -> Option<String> {
        let file = self.open_message().ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.len() > MAX_BYTES || !is_plain_file(&file, &metadata) {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > MAX_BYTES {
            return None;
        }
        let message = sanitize_message(std::str::from_utf8(&bytes).ok()?);
        (!message.is_empty()).then_some(message)
    }
}

#[cfg(unix)]
fn outbox_path(path: &Path) -> io::Result<OutboxPath> {
    Ok(std::ffi::CString::new(
        path.file_name().unwrap().as_encoded_bytes(),
    )?)
}

#[cfg(windows)]
fn outbox_path(path: &Path) -> io::Result<OutboxPath> {
    Ok(path.to_owned())
}

#[cfg(unix)]
fn open_outbox_dir(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(unix)]
fn is_plain_file(_file: &File, metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() == 1
}

#[cfg(unix)]
impl Outbox {
    fn open_message(&self) -> io::Result<File> {
        use std::os::fd::{AsRawFd, FromRawFd};
        // SAFETY: the directory descriptor and NUL-terminated name are live.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                self.claimed.as_ptr(),
                libc::O_RDONLY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC
                    | libc::O_NOCTTY,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor owned by this caller.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn pending_is_file(&self) -> bool {
        use std::os::fd::AsRawFd;
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the live directory descriptor and name identify the leaf,
        // and fstatat initializes the output on success.
        unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                self.pending.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            ) == 0
                && metadata.assume_init().st_mode & libc::S_IFMT == libc::S_IFREG
        }
    }

    fn reserve_claim(&self) -> bool {
        use std::os::fd::{AsRawFd, FromRawFd};
        // SAFETY: openat receives a live directory descriptor and name and
        // creates a new file without opening pre-existing entries.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                self.claimed.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o600 as libc::c_int,
            )
        };
        if fd < 0 {
            return false;
        }
        // SAFETY: the successfully opened descriptor is now owned by File.
        drop(unsafe { File::from_raw_fd(fd) });
        true
    }

    fn rename_to_claim(&self) -> bool {
        use std::os::fd::AsRawFd;
        let dir = self.directory.as_raw_fd();
        // SAFETY: both names and the directory descriptor are live. renameat
        // moves the leaf entry itself without resolving a symlink.
        unsafe { libc::renameat(dir, self.pending.as_ptr(), dir, self.claimed.as_ptr()) == 0 }
    }

    fn remove(&self, path: &OutboxPath) {
        use std::os::fd::AsRawFd;
        // SAFETY: unlinkat removes the leaf name itself, without following links.
        unsafe { libc::unlinkat(self.directory.as_raw_fd(), path.as_ptr(), 0) };
    }
}

#[cfg(windows)]
fn open_outbox_dir(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let handle = OpenOptions::new()
        .read(true)
        // Deny replacement or renaming of the directory while this handle lives.
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = handle.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "notification outbox must be a plain directory",
        ));
    }
    Ok(handle)
}

#[cfg(windows)]
fn is_plain_file(file: &File, metadata: &fs::Metadata) -> bool {
    use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return false;
    }
    let mut information = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: the file handle is live and the API initializes the output on success.
    unsafe {
        GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) != 0
            && information.assume_init().nNumberOfLinks == 1
    }
}

#[cfg(windows)]
impl Outbox {
    fn open_message(&self) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&self.claimed)
    }

    fn pending_is_file(&self) -> bool {
        fs::symlink_metadata(&self.pending).is_ok_and(|metadata| metadata.is_file())
    }

    fn reserve_claim(&self) -> bool {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.claimed)
            .is_ok()
    }

    fn rename_to_claim(&self) -> bool {
        fs::rename(&self.pending, &self.claimed).is_ok()
    }

    fn remove(&self, path: &OutboxPath) {
        let _ = fs::remove_file(path);
    }
}

fn write_notification(config: &Config, record: &NotificationRecord) -> Result<PathBuf> {
    let runs_dir = Path::new(&config.defaults.operations_dir).join("runs");
    fs::create_dir_all(&runs_dir)
        .with_context(|| format!("failed to create runs directory {}", runs_dir.display()))?;

    let path = runs_dir.join(format!("{}.notification.json", Uuid::new_v4()));
    let json = serde_json::to_string_pretty(record).context("failed to serialize notification")?;
    fs::write(&path, format!("{json}\n"))
        .with_context(|| format!("failed to write notification at {}", path.display()))?;

    Ok(path)
}

fn emit_signal(signal: &NotificationSignal) {
    if let Err(error) = emit_platform_signal(signal) {
        eprintln!("failed to send notification signal: {error:#}");
    }
}

#[cfg(all(target_os = "macos", not(test)))]
fn emit_platform_signal(signal: &NotificationSignal) -> Result<()> {
    let status = Command::new("/usr/bin/osascript")
        .args(notification_args(signal))
        .status()
        .context("failed to run osascript")?;

    if !status.success() {
        anyhow::bail!("osascript exited with status {status}");
    }

    Ok(())
}

#[cfg(any(not(target_os = "macos"), test))]
fn emit_platform_signal(_signal: &NotificationSignal) -> Result<()> {
    Ok(())
}

#[cfg(all(target_os = "macos", not(test)))]
const NOTIFICATION_SCRIPT: &str = r#"
on run argv
    display notification (item 1 of argv) with title (item 2 of argv)
end run
"#;

#[cfg(all(target_os = "macos", not(test)))]
fn notification_args(signal: &NotificationSignal) -> [&str; 5] {
    ["-e", NOTIFICATION_SCRIPT, "--", &signal.body, &signal.title]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::config::{Defaults, GitConfig};

    use super::*;

    fn test_config(root: &Path) -> Config {
        Config {
            secrets: Default::default(),
            defaults: Defaults {
                timeout_seconds: 600,
                operations_dir: root.display().to_string(),
                sandbox: None,
                ..Default::default()
            },
            routes: vec![],
            agents: BTreeMap::new(),
            roles: BTreeMap::new(),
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

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("varda-notify-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn request(&self) -> AgentRunRequest {
            let mut frontmatter: crate::task::TaskFrontmatter = serde_yaml::from_str("{}").unwrap();
            frontmatter.project = Some(self.0.display().to_string());
            AgentRunRequest {
                agent_name: "test".to_owned(),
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
            }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn writes_user_interaction_notification() {
        let root = TestDir::new();
        let config = test_config(&root.0);
        let notification = notify_user_interaction(
            &config,
            Path::new(".varda/operations/tasks/example.md"),
            Path::new(".varda/operations/recaps/run.md"),
        )
        .expect("notification should write");

        let content = fs::read_to_string(notification).expect("notification should be readable");

        assert!(content.contains("\"kind\": \"needs_user\""));
        assert!(content.contains("requires user interaction"));
        assert!(content.contains("\"title\": \"Varda needs user input\""));
    }

    #[test]
    fn records_sanitized_message_and_removes_mailbox() {
        let root = TestDir::new();
        let config = test_config(&root.0);
        let request = root.request();
        let path = interactive_outbox(&request).unwrap();
        let mut watcher = InteractiveWatcher::new(&config, &request, &path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o1733);
        }
        let expected = "é".repeat(MAX_CHARS);
        fs::write(&path, format!("\r\n\0{expected}extra")).unwrap();

        let record = watcher.take_pending(Instant::now()).unwrap().unwrap();
        assert_eq!(record.message, expected);
        assert_eq!(record.signal.body, format!("Blocked: {expected}"));
        assert!(!path.exists());
        let serialized = fs::read_to_string(
            fs::read_dir(root.0.join("runs"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path(),
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(json["kind"], "needs_user");
        assert_eq!(json["session_id"], request.session_id);
        assert_eq!(json["task_path"], request.task_path);
        assert_eq!(json["message"], expected);
    }

    #[test]
    fn limits_each_session_and_collapses_pending_messages() {
        let root = TestDir::new();
        let config = test_config(&root.0);
        let request = root.request();
        let other_request = root.request();
        let path = interactive_outbox(&request).unwrap();
        let mut watcher = InteractiveWatcher::new(&config, &request, &path).unwrap();
        let mut other_watcher = InteractiveWatcher::new(
            &config,
            &other_request,
            &interactive_outbox(&other_request).unwrap(),
        )
        .unwrap();
        let now = Instant::now();

        fs::write(&path, "first").unwrap();
        assert!(other_watcher.take_pending(now).unwrap().is_none());
        // A new publication can land after the host claims the previous one.
        watcher.claimed = watcher.outbox.claim();
        assert!(watcher.claimed);
        fs::write(&path, "second").unwrap();
        assert_eq!(watcher.take_pending(now).unwrap().unwrap().message, "first");
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
        assert!(
            watcher
                .take_pending(now + Duration::from_secs(1))
                .unwrap()
                .is_none()
        );
        fs::write(&path, "latest").unwrap();
        assert_eq!(
            watcher
                .take_pending(now + COOLDOWN)
                .unwrap()
                .unwrap()
                .message,
            "latest"
        );
        assert!(!path.exists());
    }

    #[test]
    fn ignores_directories_oversized_files_and_hard_links() {
        let root = TestDir::new();
        let config = test_config(&root.0);
        let request = root.request();
        let path = interactive_outbox(&request).unwrap();
        let mut watcher = InteractiveWatcher::new(&config, &request, &path).unwrap();
        let external = root.0.join("external");
        let now = Instant::now();
        fs::create_dir(&path).unwrap();
        assert!(watcher.take_pending(now).unwrap().is_none());
        fs::remove_dir(&path).unwrap();
        fs::write(&path, vec![b'x'; MAX_BYTES as usize + 1]).unwrap();
        assert!(watcher.take_pending(now).unwrap().is_none());
        assert!(!path.exists());
        fs::write(&external, "private").unwrap();
        fs::hard_link(&external, &path).unwrap();
        assert!(watcher.take_pending(now).unwrap().is_none());
        assert!(!root.0.join("runs").exists());
        fs::write(&path, "valid after invalid entries").unwrap();
        assert!(watcher.take_pending(now).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_files_and_directories() {
        use std::os::unix::fs::symlink;

        let root = TestDir::new();
        let config = test_config(&root.0);
        let request = root.request();
        let outside = root.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let path = interactive_outbox(&request).unwrap();
        let parent = path.parent().unwrap();
        symlink(&outside, parent).unwrap();
        assert!(InteractiveWatcher::new(&config, &request, &path).is_err());
        fs::remove_file(parent).unwrap();
        let mut watcher = InteractiveWatcher::new(&config, &request, &path).unwrap();

        let target = outside.join("private");
        fs::write(&target, "private").unwrap();
        symlink(&target, &path).unwrap();
        assert!(watcher.take_pending(Instant::now()).unwrap().is_none());
        watcher.discard();
        assert!(path.symlink_metadata().is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "private");

        // A later rename cannot redirect the watcher's pinned directory.
        fs::rename(parent, root.0.join("retired")).unwrap();
        symlink(&outside, parent).unwrap();
        fs::write(outside.join(path.file_name().unwrap()), "private").unwrap();
        assert!(watcher.take_pending(Instant::now()).unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn forwards_message_as_environment_data() {
        let root = TestDir::new();
        let mut config = test_config(&root.0);
        let request = root.request();
        let forwarded_path = root.0.join("forwarded");
        config.notify.command = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            r#"printf '%s\n' "$VARDA_NOTIFY_TITLE" "$VARDA_NOTIFY_BODY" "$VARDA_NOTIFY_TASK" "$VARDA_NOTIFY_SESSION" > "$1""#.to_owned(),
            "notify".to_owned(),
            forwarded_path.display().to_string(),
        ];
        let path = interactive_outbox(&request).unwrap();
        let mut watcher = InteractiveWatcher::new(&config, &request, &path).unwrap();
        let message = r#"Need approval for $(echo inserted) and "quotes"."#;
        fs::write(path, message).unwrap();
        watcher.poll().await;
        assert_eq!(
            fs::read_to_string(forwarded_path).unwrap(),
            format!(
                "Varda needs user input\nBlocked: {message}\n{}\n{}\n",
                request.task_path, request.session_id
            ),
        );
    }

    #[test]
    fn request_user_notification_reuses_the_record_and_configured_command() {
        let root = TestDir::new();
        let mut config = test_config(&root.0);
        let forwarded_path = root.0.join("forwarded");
        config.notify.command = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            r#"printf '%s\n' "$VARDA_NOTIFY_TITLE" "$VARDA_NOTIFY_BODY" "$VARDA_NOTIFY_SESSION" > "$1""#.to_owned(),
            "notify".to_owned(),
            forwarded_path.display().to_string(),
        ];
        let record = notify_request_user(
            &config,
            Path::new("tasks/7.md"),
            Path::new("recaps/q.md"),
            Some("sess-1"),
            7,
            "Merge #12 onto main?\u{7}",
        )
        .unwrap();
        let content = fs::read_to_string(record).unwrap();
        assert!(content.contains("\"kind\": \"needs_user\""), "{content}");
        assert!(content.contains("\"message\": \"Merge #12 onto main?\""), "{content}");
        assert_eq!(
            fs::read_to_string(forwarded_path).unwrap(),
            "Varda task 7 asks you\nMerge #12 onto main? (answer: varda task resume 7)\nsess-1\n"
        );
    }
}
