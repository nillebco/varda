//! Host-side, per-lockfile vendored crates for offline `cargo` in a sandbox
//! (`[sandboxes.<name>] cargo_vendor = true`, docker + microsandbox).
//!
//! Before the box launches, the host (which has network) runs
//! `cargo vendor --locked --versioned-dirs` for the project's `Cargo.lock` into
//! `<varda_home>/cache/cargo-vendor/<key>/` unless that entry already exists,
//! where `<key>` hashes the lockfile together with the root `Cargo.toml`
//! ([`entry_key`]). An entry holds:
//!
//! - `crates/` — the vendor tree, bind-mounted read-only at [`GUEST_VENDOR_DIR`];
//! - `cargo-config/config.toml` — the source replacement pointing crates.io at
//!   [`GUEST_VENDOR_DIR`], bind-mounted read-only at [`GUEST_CONFIG_DIR`].
//!
//! `/.cargo/config.toml` is an ancestor of every guest cwd, so cargo picks the
//! replacement up for any invocation without rewriting the agent command or
//! touching the image's `$CARGO_HOME`. A vendor tree is fully extracted, so the
//! read-only mount works (unlike a read-only `~/.cargo/registry`).
//!
//! The project is not fully trusted (#1600): a symlinked `Cargo.lock` or
//! `Cargo.toml` is refused, git dependencies are refused unless the sandbox
//! sets `cargo_vendor_git = true` (they are fetched with the host user's git
//! credentials), and a path dependency whose manifest lies outside the project
//! root is refused — checked on every launch, cache hit or not.
//!
//! A failed vendor step never silently falls back: the full error is printed
//! and appended to the run's session log, and the box gets the fixed
//! [`FAILED_MESSAGE`] in [`ERROR_ENV`] (never the raw error, which can quote
//! host file contents) so the agent can report it; the launch proceeds with
//! whatever crate cache the image carries.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio::process::Command;

use super::SandboxContext;

/// Guest path of the read-only vendor tree.
pub(super) const GUEST_VENDOR_DIR: &str = "/opt/cargo-vendor";
/// Guest dir holding the source-replacement `config.toml` (an ancestor of every cwd).
pub(super) const GUEST_CONFIG_DIR: &str = "/.cargo";
/// Env var set in the box to the entry key when vendored crates are mounted.
pub(super) const KEY_ENV: &str = "VARDA_CARGO_VENDOR";
/// Env var set in the box when the host-side vendor step failed.
pub(super) const ERROR_ENV: &str = "VARDA_CARGO_VENDOR_ERROR";
/// The only failure text exported into the box. The detailed error stays on
/// the host (stderr + session log): it can quote host files (#1600).
pub(super) const FAILED_MESSAGE: &str = "varda's host-side cargo vendor step failed; the \
     details are in the varda session log on the host. Offline cargo builds use only the \
     image's crate cache.";
/// Cache entries kept (most recently used first); older unleased ones are pruned.
const KEEP: usize = 8;
/// Upper bound on the whole host-side step (lock wait + `cargo vendor` + check).
const TIMEOUT: Duration = Duration::from_secs(600);
const CRATES_DIR: &str = "crates";
const CONFIG_DIR: &str = "cargo-config";
/// Versions the [`entry_key`] derivation; bump when an entry's layout changes.
const KEY_DOMAIN: &[u8] = b"varda-cargo-vendor/v2\0";

pub(super) enum CargoVendor {
    Ready {
        /// `<cache>/<key>` — the entry directory.
        entry: PathBuf,
        key: String,
        /// Shared lock on `<entry>/.lease`: pins the entry against pruning until
        /// the sandbox session is dropped.
        _lease: File,
    },
    Failed(String),
}

impl CargoVendor {
    /// `None` when disabled or the project has no `Cargo.lock`. Never errors: a
    /// failure becomes [`CargoVendor::Failed`] after being reported loudly.
    /// `allow_git` is the sandbox's `cargo_vendor_git` opt-in.
    pub(super) async fn prepare(
        enabled: bool,
        allow_git: bool,
        ctx: &SandboxContext<'_>,
    ) -> Option<Self> {
        if !enabled {
            return None;
        }
        let lockfile = ctx.project_root.join("Cargo.lock");
        let bytes = match read_regular(&lockfile) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(err) => return Some(Self::fail(ctx, err)),
        };
        let result = match tokio::time::timeout(
            TIMEOUT,
            prepare_for(ctx.project_root, bytes, allow_git),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!(
                "timed out after {} seconds",
                TIMEOUT.as_secs()
            )),
        };
        Some(result.unwrap_or_else(|err| Self::fail(ctx, err)))
    }

    fn fail(ctx: &SandboxContext<'_>, err: anyhow::Error) -> Self {
        Self::report_failure(ctx.project_root, ctx.session_log_path, err)
    }

    /// Report `err` in full on the host; the box only ever sees [`FAILED_MESSAGE`].
    fn report_failure(project_root: &Path, session_log: Option<&str>, err: anyhow::Error) -> Self {
        let message = format!(
            "cargo vendor preparation failed for {}: {err:#}",
            project_root.display()
        );
        eprintln!(
            "ERROR: {message}\nERROR: the sandbox launches WITHOUT per-lockfile vendored crates; \
             offline cargo builds use only the image's crate cache and may fail."
        );
        if let Some(log) = session_log
            && let Err(err) =
                crate::acp::append_session_log(log, &format!("[varda] ERROR: {message}\n"))
        {
            eprintln!("warning: could not record the cargo vendor failure in {log}: {err:#}");
        }
        Self::Failed(FAILED_MESSAGE.to_owned())
    }

    /// Env the box gets: the key + `CARGO_NET_OFFLINE=true` when ready, the
    /// (fixed) error otherwise.
    pub(super) fn apply_env(&self, env: &mut BTreeMap<String, String>) {
        match self {
            Self::Ready { key, .. } => {
                env.insert("CARGO_NET_OFFLINE".to_owned(), "true".to_owned());
                env.insert(KEY_ENV.to_owned(), key.clone());
            }
            Self::Failed(message) => {
                env.insert(ERROR_ENV.to_owned(), message.clone());
            }
        }
    }

    /// Read-only `(host source, guest target)` binds; empty when failed.
    pub(super) fn mounts(&self) -> Vec<(PathBuf, &'static str)> {
        match self {
            Self::Ready { entry, .. } => vec![
                (entry.join(CRATES_DIR), GUEST_VENDOR_DIR),
                (entry.join(CONFIG_DIR), GUEST_CONFIG_DIR),
            ],
            Self::Failed(_) => Vec::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn ready_for_test(entry: PathBuf, key: &str, lease: File) -> Self {
        Self::Ready {
            entry,
            key: key.to_owned(),
            _lease: lease,
        }
    }
}

/// Read a regular file without following a symlink at `path` itself.
/// `Ok(None)` when it does not exist. A symlink is refused (#1600: a symlinked
/// `Cargo.lock` would otherwise read an arbitrary host file); on unix the open
/// also uses `O_NOFOLLOW`, so a swap after the check is refused too.
pub(super) fn read_regular(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(anyhow::Error::new(err).context(format!("inspecting {}", path.display())));
        }
    };
    anyhow::ensure!(
        !meta.file_type().is_symlink(),
        "{} is a symlink; cargo_vendor refuses a symlinked Cargo.lock/Cargo.toml",
        path.display()
    );
    anyhow::ensure!(meta.is_file(), "{} is not a regular file", path.display());
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("opening {} (not following symlinks)", path.display()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(bytes))
}

async fn prepare_for(
    project_root: &Path,
    lockfile_bytes: Vec<u8>,
    allow_git: bool,
) -> Result<CargoVendor> {
    let cache = crate::config::varda_home()?.join("cache/cargo-vendor");
    let root = project_root
        .canonicalize()
        .with_context(|| format!("resolving {}", project_root.display()))?;
    let lockfile = root.join("Cargo.lock");
    let manifest = root.join("Cargo.toml");
    let manifest_bytes = read_regular(&manifest)?
        .with_context(|| format!("{} not found", manifest.display()))?;
    check_lockfile_sources(&lockfile_bytes, allow_git)?;
    let expected = &lockfile_bytes;
    let key = entry_key(&lockfile_bytes, &manifest_bytes);
    let vendor_manifest = manifest.clone();
    let ready = prepare_entry(&cache, &key, |staging| async move {
        vendor_crates(&staging, &vendor_manifest).await?;
        let now = read_regular(&lockfile)?.context("Cargo.lock disappeared during vendoring")?;
        anyhow::ensure!(&now == expected, "Cargo.lock changed during vendoring");
        Ok(())
    })
    .await?;
    // Every launch, cache hit or not: the key covers only the root manifest,
    // and a path dep is resolved from the live tree.
    if let CargoVendor::Ready { entry, .. } = &ready {
        check_path_deps(entry, &manifest, &root).await?;
    }
    Ok(ready)
}

/// Cache key: lowercase hex sha256 over the lockfile AND the root manifest
/// (#1600: a lockfile alone let a project with a crafted identical lockfile
/// share another project's entry). Clones of one repo still share an entry.
pub(super) fn entry_key(lockfile: &[u8], manifest: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(KEY_DOMAIN);
    hasher.update((lockfile.len() as u64).to_le_bytes());
    hasher.update(lockfile);
    hasher.update(manifest);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Refuse git-sourced packages unless `allow_git` (`cargo_vendor_git = true`):
/// `cargo vendor` fetches them with the host user's git credentials (#1600).
/// The error never quotes the lockfile.
pub(super) fn check_lockfile_sources(lockfile: &[u8], allow_git: bool) -> Result<()> {
    if allow_git {
        return Ok(());
    }
    let lock: toml::Table = std::str::from_utf8(lockfile)
        .ok()
        .and_then(|text| toml::from_str(text).ok())
        .context("Cargo.lock is not valid UTF-8 TOML")?;
    let git = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|package| {
            package
                .get("source")
                .and_then(toml::Value::as_str)
                .is_some_and(|source| source.starts_with("git+"))
        })
        .count();
    anyhow::ensure!(
        git == 0,
        "Cargo.lock has {git} git dependenc{}; cargo_vendor refuses them unless the sandbox sets \
         `cargo_vendor_git = true` (they are fetched with the host user's git credentials)",
        if git == 1 { "y" } else { "ies" }
    );
    Ok(())
}

/// Refuse a path dependency whose manifest is outside `root` (#1600): cargo
/// resolves it on the host and its registry deps land in the shared entry.
/// Runs `cargo metadata` offline against the entry's vendor tree.
async fn check_path_deps(entry: &Path, manifest: &Path, root: &Path) -> Result<()> {
    // The entry's config points at the GUEST vendor dir; retarget a copy at
    // the host one. Lives in the system temp dir, never inside the entry.
    let guest = fs::read_to_string(entry.join(CONFIG_DIR).join("config.toml"))
        .context("reading the cache entry's cargo config")?;
    let host_crates = entry.join(CRATES_DIR);
    let host_config = TempFile(std::env::temp_dir().join(format!(
        "varda-cargo-vendor-check-{}.toml",
        uuid::Uuid::new_v4()
    )));
    fs::write(
        &host_config.0,
        retarget_config(
            &guest,
            host_crates
                .to_str()
                .context("cargo vendor cache path is not UTF-8")?,
        )?,
    )?;
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--offline", "--locked"])
        .arg("--config")
        .arg(&host_config.0)
        .arg("--manifest-path")
        .arg(manifest)
        // Same reason as `vendor_crates`: no project `.cargo/config.toml`.
        .current_dir(entry)
        .kill_on_drop(true)
        .output()
        .await
        .context("running host `cargo metadata` for the path-dependency check")?;
    anyhow::ensure!(
        output.status.success(),
        "cargo metadata exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let outside = path_deps_outside(&output.stdout, root)?;
    anyhow::ensure!(
        outside.is_empty(),
        "path dependencies outside the project root {}: {}; cargo_vendor refuses them",
        root.display(),
        outside
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// Point an entry's `[source.vendored-sources] directory` at `directory`
/// (no-op when the entry has no registry sources).
fn retarget_config(config: &str, directory: &str) -> Result<String> {
    let mut config: toml::Table = toml::from_str(config).context("parsing the entry config")?;
    if let Some(dir) = config
        .get_mut("source")
        .and_then(|sources| sources.get_mut("vendored-sources"))
        .and_then(|source| source.get_mut("directory"))
    {
        *dir = toml::Value::String(directory.to_owned());
    }
    Ok(toml::to_string(&config)?)
}

struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Manifests of path packages (`source: null`) in `cargo metadata` output
/// that are not under `root` (canonical). Symlinks are resolved first, so a
/// symlink inside the project pointing out of it counts as outside.
pub(super) fn path_deps_outside(metadata: &[u8], root: &Path) -> Result<Vec<PathBuf>> {
    let metadata: serde_json::Value =
        serde_json::from_slice(metadata).context("parsing cargo metadata output")?;
    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .context("cargo metadata output has no packages")?;
    let mut outside = Vec::new();
    for package in packages {
        if !package.get("source").is_none_or(serde_json::Value::is_null) {
            continue;
        }
        let manifest = package
            .get("manifest_path")
            .and_then(serde_json::Value::as_str)
            .map(PathBuf::from)
            .context("cargo metadata package has no manifest_path")?;
        // Fail closed: a manifest that cannot be resolved (e.g. its symlink
        // target was deleted after `cargo metadata` read it) is refused too,
        // so a timed deletion cannot smuggle an out-of-root path dep past the
        // check by falling back to the raw in-root path (#1619 review of #1600).
        match manifest.canonicalize() {
            Ok(resolved) if resolved.starts_with(root) => {}
            _ => outside.push(manifest),
        }
    }
    Ok(outside)
}

/// Populate `staging` with `crates/` and `cargo-config/config.toml`.
async fn vendor_crates(staging: &Path, manifest: &Path) -> Result<()> {
    // Cargo discovers `.cargo/config.toml` and `rust-toolchain.toml` from its
    // cwd, even with --manifest-path. Run inside the host-owned cache so a
    // project's config (aliases, credential providers, toolchain overrides)
    // cannot pick what runs on the host; cargo still resolves the manifests.
    let output = Command::new("cargo")
        .args(["vendor", "--locked", "--versioned-dirs", "--manifest-path"])
        .arg(manifest)
        .arg(CRATES_DIR)
        .current_dir(staging)
        .kill_on_drop(true)
        .output()
        .await
        .context("running host `cargo vendor` (is cargo on varda's PATH?)")?;
    anyhow::ensure!(
        output.status.success(),
        "cargo vendor exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    // A workspace with no registry dependencies emits no source config and may
    // not create the dir; the mount still needs it.
    fs::create_dir_all(staging.join(CRATES_DIR))?;
    let config_dir = staging.join(CONFIG_DIR);
    fs::create_dir(&config_dir)?;
    fs::write(
        config_dir.join("config.toml"),
        guest_config(&output.stdout, GUEST_VENDOR_DIR)?,
    )?;
    Ok(())
}

/// Rewrite `cargo vendor`'s emitted source-replacement config so the vendored
/// source points at `directory`, and force offline mode.
pub(super) fn guest_config(vendor_stdout: &[u8], directory: &str) -> Result<String> {
    let output = std::str::from_utf8(vendor_stdout)?.trim();
    let mut config: toml::Table = if output.is_empty() {
        toml::Table::new()
    } else {
        let mut config: toml::Table =
            toml::from_str(output).context("parsing cargo vendor output")?;
        let dir = config
            .get_mut("source")
            .and_then(|sources| sources.get_mut("vendored-sources"))
            .and_then(|source| source.get_mut("directory"))
            .context("cargo vendor did not emit a [source.vendored-sources] directory")?;
        *dir = toml::Value::String(directory.to_owned());
        config
    };
    let mut net = toml::Table::new();
    net.insert("offline".to_owned(), toml::Value::Boolean(true));
    config.insert("net".to_owned(), toml::Value::Table(net));
    Ok(toml::to_string(&config)?)
}

/// Get-or-create the entry `key` (an [`entry_key`]) under `root`, holding the cache lock
/// throughout: `populate` fills a staging dir that is atomically renamed into
/// place on success and removed on failure. Leases the entry and prunes the
/// cache down to [`KEEP`] entries.
pub(super) async fn prepare_entry<F, Fut>(
    root: &Path,
    key: &str,
    populate: F,
) -> Result<CargoVendor>
where
    F: FnOnce(PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let root = root.canonicalize()?;
    let key = key.to_owned();
    let entry = root.join(&key);
    let cache_lock = open_lock(&root.join(".lock"))?;
    loop {
        match cache_lock.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(TryLockError::Error(err)) => return Err(err.into()),
        }
    }

    if !entry.is_dir() {
        let staging = StagingDir(root.join(format!(".staging-{}", uuid::Uuid::new_v4())));
        fs::create_dir(&staging.0)?;
        populate(staging.0.clone()).await?;
        fs::rename(&staging.0, &entry).context("publishing the cargo vendor cache entry")?;
    }
    let lease = open_lock(&entry.join(".lease"))?;
    lease.lock_shared()?;
    lease.set_modified(SystemTime::now())?;
    if let Err(err) = prune(&root) {
        eprintln!("warning: could not prune the cargo vendor cache: {err:#}");
    }
    Ok(CargoVendor::Ready {
        entry,
        key,
        _lease: lease,
    })
}

fn open_lock(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

struct StagingDir(PathBuf);

impl Drop for StagingDir {
    fn drop(&mut self) {
        // No-op after a successful rename (the path is gone).
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Keep the [`KEEP`] most recently leased entries; delete older ones unless a
/// running session still holds their lease. Also removes orphaned staging dirs.
fn prune(root: &Path) -> Result<()> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".staging-") && entry.file_type()?.is_dir() {
            // A crashed or SIGKILLed run never reached the atomic rename, so its
            // staging dir is orphaned. Safe to remove: prune holds the exclusive
            // cache lock, so no populate is live. Ignore errors — a concurrently
            // dropping timeout future may be removing the same dir.
            let _ = fs::remove_dir_all(entry.path());
        } else if name.len() == 64
            && name.bytes().all(|byte| byte.is_ascii_hexdigit())
            && entry.file_type()?.is_dir()
        {
            let lease = open_lock(&entry.path().join(".lease"))?;
            entries.push((lease.metadata()?.modified()?, entry.path(), lease));
        }
    }
    entries.sort_unstable_by(|a, b| (&b.0, &b.1).cmp(&(&a.0, &a.1)));
    for (_, path, lease) in entries.into_iter().skip(KEEP) {
        match lease.try_lock() {
            Ok(()) => fs::remove_dir_all(path)?,
            Err(TryLockError::WouldBlock) => continue,
            Err(TryLockError::Error(err)) => return Err(err.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("varda-cargo-vendor-{tag}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_populate(
        calls: &AtomicUsize,
    ) -> impl FnOnce(PathBuf) -> std::future::Ready<Result<()>> + '_ {
        move |staging: PathBuf| {
            calls.fetch_add(1, Ordering::SeqCst);
            fs::create_dir_all(staging.join(CRATES_DIR).join("serde-1.0.0")).unwrap();
            fs::create_dir_all(staging.join(CONFIG_DIR)).unwrap();
            fs::write(staging.join(CONFIG_DIR).join("config.toml"), "").unwrap();
            std::future::ready(Ok(()))
        }
    }

    /// Entry key for a lockfile in a project with a fixed root manifest.
    fn key(lockfile: &[u8]) -> String {
        entry_key(lockfile, b"[package]\nname = \"p\"\n")
    }

    #[test]
    fn entry_key_covers_lockfile_and_manifest() {
        let k = entry_key(b"lock", b"manifest");
        assert_eq!(k.len(), 64);
        assert!(k.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(k, entry_key(b"lock", b"manifest"), "deterministic");
        // #1600: an identical (crafted) lockfile with a different manifest must
        // not share the entry.
        assert_ne!(k, entry_key(b"lock", b"other manifest"));
        assert_ne!(k, entry_key(b"lock2", b"manifest"));
        // Length-prefixed: moving bytes across the boundary changes the key.
        assert_ne!(entry_key(b"ab", b"c"), entry_key(b"a", b"bc"));
        // Not the bare lockfile hash (old v1 entries are never reused).
        use sha2::{Digest, Sha256};
        let bare: String = Sha256::digest(b"lock")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_ne!(k, bare);
    }

    #[tokio::test]
    async fn entry_is_keyed_by_lockfile_and_reused_when_present() {
        let root = scratch("reuse");
        let calls = AtomicUsize::new(0);
        let first = prepare_entry(&root, &key(b"lock-a"), fake_populate(&calls))
            .await
            .unwrap();
        let second = prepare_entry(&root, &key(b"lock-a"), fake_populate(&calls))
            .await
            .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "second prepare must reuse the entry"
        );
        let (
            CargoVendor::Ready {
                entry: e1, key: k1, ..
            },
            CargoVendor::Ready { entry: e2, .. },
        ) = (&first, &second)
        else {
            panic!("expected ready entries");
        };
        assert_eq!(e1, e2);
        assert_eq!(k1, &key(b"lock-a"));
        assert_eq!(
            e1,
            &root.canonicalize().unwrap().join(key(b"lock-a"))
        );
        assert!(e1.join(CRATES_DIR).join("serde-1.0.0").is_dir());

        prepare_entry(&root, &key(b"lock-b"), fake_populate(&calls))
            .await
            .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a new lockfile gets a new entry"
        );
        drop((first, second));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn failed_populate_publishes_nothing() {
        let root = scratch("fail");
        let result = prepare_entry(&root, &key(b"lock"), |staging: PathBuf| async move {
            fs::create_dir_all(staging.join(CRATES_DIR))?;
            anyhow::bail!("network down")
        })
        .await;
        assert!(result.is_err());
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != ".lock")
            .collect();
        assert!(
            leftovers.is_empty(),
            "no entry or staging dir left: {leftovers:?}"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn prune_keeps_newest_and_leased_entries() {
        let root = scratch("prune");
        let calls = AtomicUsize::new(0);
        // Hold the oldest entry's lease: it must survive pruning.
        let pinned = prepare_entry(&root, &key(b"lock-0"), fake_populate(&calls))
            .await
            .unwrap();
        let mut keys = vec![key(b"lock-0")];
        for i in 1..=KEEP + 2 {
            let lock = format!("lock-{i}");
            // Distinct mtimes so "newest" is well-defined.
            std::thread::sleep(Duration::from_millis(20));
            drop(
                prepare_entry(&root, &key(lock.as_bytes()), fake_populate(&calls))
                    .await
                    .unwrap(),
            );
            keys.push(key(lock.as_bytes()));
        }
        let root = root.canonicalize().unwrap();
        assert!(root.join(&keys[0]).is_dir(), "leased entry is never pruned");
        assert!(
            !root.join(&keys[1]).is_dir(),
            "old unleased entry is pruned"
        );
        for key in &keys[keys.len() - KEEP..] {
            assert!(root.join(key).is_dir(), "recent entry {key} kept");
        }
        drop(pinned);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn prune_removes_orphaned_staging_dirs() {
        let root = scratch("staging-orphan");
        // A staging dir left behind by a crashed/killed run (never renamed).
        let orphan = root.join(format!(".staging-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(orphan.join(CRATES_DIR).join("serde-1.0.0")).unwrap();
        let calls = AtomicUsize::new(0);
        let ready = prepare_entry(&root, &key(b"lock"), fake_populate(&calls))
            .await
            .unwrap();
        assert!(!orphan.exists(), "orphaned staging dir is cleaned up by prune");
        drop(ready);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn guest_config_points_crates_io_at_the_guest_vendor_dir() {
        let stdout = br#"
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "crates"
"#;
        let config: toml::Table =
            toml::from_str(&guest_config(stdout, GUEST_VENDOR_DIR).unwrap()).unwrap();
        assert_eq!(
            config["source"]["crates-io"]["replace-with"].as_str(),
            Some("vendored-sources")
        );
        assert_eq!(
            config["source"]["vendored-sources"]["directory"].as_str(),
            Some(GUEST_VENDOR_DIR)
        );
        assert_eq!(config["net"]["offline"].as_bool(), Some(true));
    }

    #[test]
    fn guest_config_without_registry_deps_is_offline_only() {
        let config: toml::Table =
            toml::from_str(&guest_config(b"\n", GUEST_VENDOR_DIR).unwrap()).unwrap();
        assert!(config.get("source").is_none());
        assert_eq!(config["net"]["offline"].as_bool(), Some(true));
    }

    #[test]
    fn ready_exposes_read_only_mounts_and_offline_env() {
        let root = scratch("env");
        let lease = open_lock(&root.join(".lease")).unwrap();
        let vendor = CargoVendor::ready_for_test(root.clone(), "k", lease);
        assert_eq!(
            vendor.mounts(),
            vec![
                (root.join(CRATES_DIR), GUEST_VENDOR_DIR),
                (root.join(CONFIG_DIR), GUEST_CONFIG_DIR)
            ]
        );
        let mut env = BTreeMap::new();
        vendor.apply_env(&mut env);
        assert_eq!(
            env.get("CARGO_NET_OFFLINE").map(String::as_str),
            Some("true")
        );
        assert_eq!(env.get(KEY_ENV).map(String::as_str), Some("k"));

        let failed = CargoVendor::Failed("boom".to_owned());
        assert!(failed.mounts().is_empty());
        let mut env = BTreeMap::new();
        failed.apply_env(&mut env);
        assert_eq!(env.get(ERROR_ENV).map(String::as_str), Some("boom"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_refuses_a_symlinked_lockfile() {
        let dir = scratch("symlink");
        let secret = dir.join("host-secret");
        fs::write(&secret, "TOP-SECRET").unwrap();
        let project = dir.join("proj");
        fs::create_dir_all(&project).unwrap();
        std::os::unix::fs::symlink(&secret, project.join("Cargo.lock")).unwrap();
        std::os::unix::fs::symlink(&secret, project.join("Cargo.toml")).unwrap();
        for name in ["Cargo.lock", "Cargo.toml"] {
            let err = read_regular(&project.join(name)).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains("symlink"), "{text}");
            assert!(!text.contains("TOP-SECRET"), "{text}");
        }
        fs::write(project.join("real.lock"), "x").unwrap();
        assert_eq!(
            read_regular(&project.join("real.lock")).unwrap(),
            Some(b"x".to_vec())
        );
        assert_eq!(read_regular(&project.join("absent")).unwrap(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failure_exports_only_the_fixed_message() {
        // The detailed error (which can quote host files) stays on the host.
        let failed = CargoVendor::report_failure(
            Path::new("/p"),
            None,
            anyhow::anyhow!("TOML parse error: TOP-SECRET-LINE"),
        );
        let mut env = BTreeMap::new();
        failed.apply_env(&mut env);
        let exported = &env[ERROR_ENV];
        assert_eq!(exported, FAILED_MESSAGE);
        assert!(!exported.contains("TOP-SECRET"));
        assert!(failed.mounts().is_empty());
    }

    const GIT_LOCK: &[u8] = br#"
version = 4

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "private"
version = "0.1.0"
source = "git+ssh://git@example.invalid/org/private.git#0123456789abcdef"
"#;

    #[test]
    fn git_dependencies_are_refused_unless_allowed() {
        let err = check_lockfile_sources(GIT_LOCK, false).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("cargo_vendor_git"), "{text}");
        assert!(!text.contains("example.invalid"), "no lockfile quoting: {text}");
        check_lockfile_sources(GIT_LOCK, true).unwrap();
        let registry_only = br#"
version = 4

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        check_lockfile_sources(registry_only, false).unwrap();
        // An unparsable lockfile is refused without echoing it.
        let err = check_lockfile_sources(b"TOP-SECRET = = =", false).unwrap_err();
        assert!(!err.to_string().contains("TOP-SECRET"));
    }

    #[test]
    fn path_deps_outside_the_root_are_flagged() {
        let dir = scratch("pathdeps").canonicalize().unwrap();
        let root = dir.join("proj");
        fs::create_dir_all(root.join("inner")).unwrap();
        fs::create_dir_all(dir.join("outside")).unwrap();
        for manifest in [
            root.join("Cargo.toml"),
            root.join("inner/Cargo.toml"),
            dir.join("outside/Cargo.toml"),
        ] {
            fs::write(&manifest, "").unwrap();
        }
        // `escape` is a symlink inside the root pointing outside it.
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("outside"), root.join("escape")).unwrap();
        let metadata = serde_json::json!({ "packages": [
            { "source": null, "manifest_path": root.join("Cargo.toml") },
            { "source": null, "manifest_path": root.join("inner/Cargo.toml") },
            { "source": "registry+https://github.com/rust-lang/crates.io-index",
              "manifest_path": "/somewhere/else/Cargo.toml" },
            { "source": null, "manifest_path": dir.join("outside/Cargo.toml") },
            { "source": null, "manifest_path": root.join("escape/Cargo.toml") },
        ]});
        let outside =
            path_deps_outside(serde_json::to_vec(&metadata).unwrap().as_slice(), &root).unwrap();
        let mut expected = vec![dir.join("outside/Cargo.toml")];
        if cfg!(unix) {
            expected.push(root.join("escape/Cargo.toml"));
        }
        assert_eq!(outside, expected);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A path-dep manifest that cannot be canonicalized (its symlink target
    /// vanished after `cargo metadata` read it) must be refused, not passed
    /// through on the raw in-root path (#1619: fail closed against a timed
    /// deletion that would otherwise smuggle an out-of-root dep past the check).
    #[cfg(unix)]
    #[test]
    fn path_deps_with_unresolvable_manifest_are_refused() {
        let dir = scratch("pathdeps-dangling").canonicalize().unwrap();
        let root = dir.join("proj");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("Cargo.toml"), "").unwrap();
        // `escape` points at a target that does not exist: canonicalize fails.
        std::os::unix::fs::symlink(dir.join("gone"), root.join("escape")).unwrap();
        let metadata = serde_json::json!({ "packages": [
            { "source": null, "manifest_path": root.join("Cargo.toml") },
            { "source": null, "manifest_path": root.join("escape/Cargo.toml") },
        ]});
        let outside =
            path_deps_outside(serde_json::to_vec(&metadata).unwrap().as_slice(), &root).unwrap();
        assert_eq!(outside, vec![root.join("escape/Cargo.toml")]);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Real `cargo metadata` (offline, path deps only, no network): an
    /// out-of-root path dependency is refused, an in-root one passes.
    #[tokio::test]
    async fn check_path_deps_runs_cargo_metadata_offline() {
        let dir = scratch("pathdeps-cargo").canonicalize().unwrap();
        let write_crate = |at: &Path, name: &str, deps: &str| {
            fs::create_dir_all(at.join("src")).unwrap();
            fs::write(at.join("src/lib.rs"), "").unwrap();
            fs::write(
                at.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     [dependencies]\n{deps}"
                ),
            )
            .unwrap();
        };
        let lock = |names: &[&str]| -> String {
            let mut lock = "version = 4\n".to_owned();
            for name in names {
                lock.push_str(&format!(
                    "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
                ));
                if *name == "proj" {
                    let deps: Vec<_> = names
                        .iter()
                        .filter(|n| **n != "proj")
                        .map(|n| format!("\"{n}\""))
                        .collect();
                    lock.push_str(&format!("dependencies = [{}]\n", deps.join(", ")));
                }
            }
            lock
        };
        let entry = dir.join("entry");
        fs::create_dir_all(entry.join(CRATES_DIR)).unwrap();
        fs::create_dir_all(entry.join(CONFIG_DIR)).unwrap();
        fs::write(
            entry.join(CONFIG_DIR).join("config.toml"),
            guest_config(b"", GUEST_VENDOR_DIR).unwrap(),
        )
        .unwrap();

        let good = dir.join("good");
        write_crate(&good.join("inner"), "inner", "");
        write_crate(&good, "proj", "inner = { path = \"inner\" }\n");
        fs::write(good.join("Cargo.lock"), lock(&["inner", "proj"])).unwrap();
        check_path_deps(&entry, &good.join("Cargo.toml"), &good)
            .await
            .unwrap();

        let bad = dir.join("bad");
        write_crate(&dir.join("outside"), "outside", "");
        write_crate(&bad, "proj", "outside = { path = \"../outside\" }\n");
        fs::write(bad.join("Cargo.lock"), lock(&["outside", "proj"])).unwrap();
        let err = check_path_deps(&entry, &bad.join("Cargo.toml"), &bad)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("outside the project root"),
            "{err:#}"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// End to end on the host (network): vendor THIS repo with the real
    /// `vendor_crates`, then `cargo check` it offline with only the generated
    /// source replacement (directory rewritten to the host path). Run with
    /// `cargo test --bins cargo_vendor_end_to_end -- --ignored`.
    #[tokio::test]
    #[ignore = "needs network and a full cargo check (minutes)"]
    async fn cargo_vendor_end_to_end_offline_check() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let work = repo.join("target/cargo-vendor-e2e");
        let _ = fs::remove_dir_all(&work);
        let staging = work.join("entry");
        fs::create_dir_all(&staging).unwrap();
        vendor_crates(&staging, &repo.join("Cargo.toml"))
            .await
            .unwrap();
        let guest = fs::read_to_string(staging.join(CONFIG_DIR).join("config.toml")).unwrap();
        assert!(guest.contains(GUEST_VENDOR_DIR));
        // The path-dependency check resolves offline against the vendor tree.
        let root = repo.canonicalize().unwrap();
        check_path_deps(&staging, &root.join("Cargo.toml"), &root)
            .await
            .unwrap();
        let host_config = staging.join("host-config.toml");
        let crates = staging.join(CRATES_DIR);
        fs::write(
            &host_config,
            guest.replace(GUEST_VENDOR_DIR, crates.to_str().unwrap()),
        )
        .unwrap();
        let status = Command::new("cargo")
            .args(["check", "--all-targets", "--config"])
            .arg(&host_config)
            .current_dir(repo)
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_TARGET_DIR", work.join("target"))
            .status()
            .await
            .unwrap();
        assert!(
            status.success(),
            "offline cargo check against the vendor tree failed"
        );
    }
}
