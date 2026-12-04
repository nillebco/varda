//! Host-side, per-lockfile vendored crates for offline `cargo` in a sandbox
//! (`[sandboxes.<name>] cargo_vendor = true`, docker + microsandbox).
//!
//! Before the box launches, the host (which has network) runs
//! `cargo vendor --locked --versioned-dirs` for the project's `Cargo.lock` into
//! `<varda_home>/cache/cargo-vendor/<sha256(Cargo.lock)>/` unless that entry
//! already exists. An entry holds:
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
//! A failed vendor step never silently falls back: it is printed, appended to
//! the run's session log, and exported to the box as
//! [`ERROR_ENV`] so the agent can report it; the launch proceeds with whatever
//! crate cache the image carries.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio::process::Command;

use super::SandboxContext;

/// Guest path of the read-only vendor tree.
pub(super) const GUEST_VENDOR_DIR: &str = "/opt/cargo-vendor";
/// Guest dir holding the source-replacement `config.toml` (an ancestor of every cwd).
pub(super) const GUEST_CONFIG_DIR: &str = "/.cargo";
/// Env var set in the box to the lockfile key when vendored crates are mounted.
pub(super) const KEY_ENV: &str = "VARDA_CARGO_VENDOR";
/// Env var set in the box when the host-side vendor step failed.
pub(super) const ERROR_ENV: &str = "VARDA_CARGO_VENDOR_ERROR";
/// Cache entries kept (most recently used first); older unleased ones are pruned.
const KEEP: usize = 8;
/// Upper bound on the whole host-side step (lock wait + `cargo vendor`).
const TIMEOUT: Duration = Duration::from_secs(600);
const CRATES_DIR: &str = "crates";
const CONFIG_DIR: &str = "cargo-config";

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
    pub(super) async fn prepare(enabled: bool, ctx: &SandboxContext<'_>) -> Option<Self> {
        if !enabled {
            return None;
        }
        let lockfile = ctx.project_root.join("Cargo.lock");
        let bytes = match fs::read(&lockfile) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return None,
            Err(err) => {
                return Some(Self::fail(
                    ctx,
                    anyhow::Error::new(err).context(format!("reading {}", lockfile.display())),
                ));
            }
        };
        let result = match tokio::time::timeout(TIMEOUT, prepare_for(ctx.project_root, bytes)).await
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
        let message = format!(
            "cargo vendor preparation failed for {}: {err:#}",
            ctx.project_root.display()
        );
        eprintln!(
            "ERROR: {message}\nERROR: the sandbox launches WITHOUT per-lockfile vendored crates; \
             offline cargo builds use only the image's crate cache and may fail."
        );
        if let Some(log) = ctx.session_log_path
            && let Err(err) =
                crate::acp::append_session_log(log, &format!("[varda] ERROR: {message}\n"))
        {
            eprintln!("warning: could not record the cargo vendor failure in {log}: {err:#}");
        }
        Self::Failed(message)
    }

    /// Env the box gets: the key + `CARGO_NET_OFFLINE=true` when ready, the
    /// error otherwise.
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

async fn prepare_for(project_root: &Path, lockfile_bytes: Vec<u8>) -> Result<CargoVendor> {
    let root = crate::config::varda_home()?.join("cache/cargo-vendor");
    let lockfile = project_root.join("Cargo.lock");
    let manifest = project_root
        .join("Cargo.toml")
        .canonicalize()
        .with_context(|| format!("resolving {}/Cargo.toml", project_root.display()))?;
    let expected = &lockfile_bytes;
    prepare_entry(&root, &lockfile_bytes, |staging| async move {
        vendor_crates(&staging, &manifest).await?;
        let now =
            fs::read(&lockfile).with_context(|| format!("re-reading {}", lockfile.display()))?;
        anyhow::ensure!(&now == expected, "Cargo.lock changed during vendoring");
        Ok(())
    })
    .await
}

/// Cache key for a lockfile: lowercase hex sha256 of its bytes.
pub(super) fn lockfile_key(lockfile: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(lockfile)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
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

/// Get-or-create the entry for `lockfile` under `root`, holding the cache lock
/// throughout: `populate` fills a staging dir that is atomically renamed into
/// place on success and removed on failure. Leases the entry and prunes the
/// cache down to [`KEEP`] entries.
pub(super) async fn prepare_entry<F, Fut>(
    root: &Path,
    lockfile: &[u8],
    populate: F,
) -> Result<CargoVendor>
where
    F: FnOnce(PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let root = root.canonicalize()?;
    let key = lockfile_key(lockfile);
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

    #[test]
    fn lockfile_key_is_sha256_hex() {
        assert_eq!(
            lockfile_key(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(lockfile_key(b"abc"), lockfile_key(b"abd"));
    }

    #[tokio::test]
    async fn entry_is_keyed_by_lockfile_and_reused_when_present() {
        let root = scratch("reuse");
        let calls = AtomicUsize::new(0);
        let first = prepare_entry(&root, b"lock-a", fake_populate(&calls))
            .await
            .unwrap();
        let second = prepare_entry(&root, b"lock-a", fake_populate(&calls))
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
        assert_eq!(k1, &lockfile_key(b"lock-a"));
        assert_eq!(
            e1,
            &root.canonicalize().unwrap().join(lockfile_key(b"lock-a"))
        );
        assert!(e1.join(CRATES_DIR).join("serde-1.0.0").is_dir());

        prepare_entry(&root, b"lock-b", fake_populate(&calls))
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
        let result = prepare_entry(&root, b"lock", |staging: PathBuf| async move {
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
        let pinned = prepare_entry(&root, b"lock-0", fake_populate(&calls))
            .await
            .unwrap();
        let mut keys = vec![lockfile_key(b"lock-0")];
        for i in 1..=KEEP + 2 {
            let lock = format!("lock-{i}");
            // Distinct mtimes so "newest" is well-defined.
            std::thread::sleep(Duration::from_millis(20));
            drop(
                prepare_entry(&root, lock.as_bytes(), fake_populate(&calls))
                    .await
                    .unwrap(),
            );
            keys.push(lockfile_key(lock.as_bytes()));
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
        let ready = prepare_entry(&root, b"lock", fake_populate(&calls))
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
