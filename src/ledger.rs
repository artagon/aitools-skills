use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use fd_lock::RwLock;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::paths::AppPaths;
use crate::targets::{HarnessId, Scope};

/// Frozen ownership ledger schema version (`schema_version: 1`).
pub const LEDGER_SCHEMA_VERSION: u32 = 1;

/// Concrete execution backend that deployed a formula or skill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    Apm,
    Symlink,
}

/// Packaging origin recorded for a formula entry in the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LedgerSourceKind {
    NativeApm,
    Phase1Cache,
    PkgshareSkills,
}

/// Single deployed skill destination tracked for pruning, drift checks, and transitions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SkillDeployment {
    pub target: HarnessId,
    pub backend: BackendKind,
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_target: Option<PathBuf>,
}

/// Per-skill integrity hash and deployment list stored inside a `LedgerEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillLedgerRecord {
    pub sha256: String,
    pub deployments: Vec<SkillDeployment>,
}

/// Ownership record for a single tap formula in the active scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub formula: String,
    pub version: String,
    pub backend: BackendKind,
    pub source_kind: LedgerSourceKind,
    /// Verbatim `opt/`-rooted or Phase-1-cache path registered with `apm` or linked.
    pub source_path: PathBuf,
    pub source_sha256: String,
    pub skills: BTreeMap<String, SkillLedgerRecord>,
}

/// Persisted registrar state options for the active scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerOptions {
    pub legacy_skill_paths: bool,
    pub antigravity_ide: bool,
    pub managed_apm_targets: BTreeSet<String>,
}

/// Versioned, scope-isolated atomic ownership ledger (`0o700` state dir, `0o600` files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub schema_version: u32,
    pub scope: Scope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_root: Option<PathBuf>,
    pub brew_prefix: PathBuf,
    pub options: LedgerOptions,
    pub entries: BTreeMap<String, LedgerEntry>,
}

impl Ledger {
    /// Construct an empty schema-v1 ledger for the given scope and Homebrew prefix.
    #[must_use]
    pub fn new(scope: Scope, project_root: Option<PathBuf>, brew_prefix: PathBuf) -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            scope,
            project_root,
            brew_prefix,
            options: LedgerOptions::default(),
            entries: BTreeMap::new(),
        }
    }

    /// Resolve the canonical ledger JSON file path for `scope` inside `XDG_STATE_HOME`.
    #[must_use]
    pub fn ledger_path(paths: &AppPaths, scope: Scope) -> PathBuf {
        match scope {
            Scope::User => paths.user_ledger_file(),
            Scope::Project => paths.project_ledger_file(&paths.project_dir),
        }
    }
}

/// Advisory file lock (`fd-lock`) guarding concurrent `sync`/`prune`/`uninstall` ledger mutations.
///
/// The exclusive OS lock (`flock` on Unix / `LockFileEx` on Windows) is acquired inside
/// [`LedgerLock::acquire`] and held continuously until this `LedgerLock` is dropped, without
/// requiring any `unsafe` code or leaking descriptors.
#[derive(Debug)]
pub struct LedgerLock {
    lock_path: PathBuf,
    release_tx: Option<mpsc::SyncSender<()>>,
    holder: Option<JoinHandle<()>>,
}

impl LedgerLock {
    /// Acquire an exclusive advisory lock on `<XDG_STATE_HOME>/aitools-skills/.lock`.
    ///
    /// Mutating commands MUST call this before reading and writing the ledger.
    /// Read-only commands and `--dry-run` MUST NEVER acquire a lock or create state directories.
    pub fn acquire(paths: &AppPaths) -> Result<Self, AppError> {
        let state_dir = paths.app_state_dir();
        ensure_private_dir(&state_dir)?;

        let lock_path = paths.ledger_lock_file();
        let file = open_private_lock_file(&lock_path)?;

        let mut rw = RwLock::new(file);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<std::io::Result<()>>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);

        let holder = thread::Builder::new()
            .name("aitools-ledger-lock".to_owned())
            .spawn(move || {
                let lock_result = loop {
                    match rw.write() {
                        Ok(guard) => break Ok(guard),
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => break Err(err),
                    }
                };
                match lock_result {
                    Ok(guard) => {
                        let _ = ready_tx.send(Ok(()));
                        let _ = release_rx.recv();
                        drop(guard);
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                    }
                }
            })
            .map_err(|err| AppError::io(&lock_path, err))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                lock_path,
                release_tx: Some(release_tx),
                holder: Some(holder),
            }),
            Ok(Err(io_err)) => {
                drop(release_tx);
                let _ = holder.join();
                Err(AppError::io(&lock_path, io_err))
            }
            Err(_) => {
                drop(release_tx);
                let _ = holder.join();
                Err(AppError::Ledger(format!(
                    "lock holder exited unexpectedly while locking `{}`",
                    lock_path.display()
                )))
            }
        }
    }

    /// Return the path of the held advisory lock file.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Read and validate the ledger while holding the advisory lock.
    pub fn read_ledger(&self, path: &Path) -> Result<Option<Ledger>, AppError> {
        read_ledger_unlocked(path)
    }

    /// Atomically write the ledger via sibling `NamedTempFile` rename (`0o700` dir / `0o600` file).
    pub fn write_ledger_atomic(&mut self, path: &Path, ledger: &Ledger) -> Result<(), AppError> {
        if ledger.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(AppError::UnsupportedLedgerVersion {
                found: ledger.schema_version,
                expected: LEDGER_SCHEMA_VERSION,
            });
        }

        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        ensure_private_dir(parent)?;

        let mut payload = serde_json::to_string_pretty(ledger)?;
        payload.push('\n');

        let mut temp = tempfile::Builder::new()
            .prefix(".ledger-")
            .suffix(".tmp")
            .tempfile_in(parent)
            .map_err(|err| AppError::io(parent, err))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| AppError::io(temp.path(), err))?;
        }

        temp.write_all(payload.as_bytes())
            .map_err(|err| AppError::io(temp.path(), err))?;
        temp.flush().map_err(|err| AppError::io(temp.path(), err))?;
        temp.as_file()
            .sync_all()
            .map_err(|err| AppError::io(temp.path(), err))?;

        temp.persist(path)
            .map_err(|err| AppError::io(path, err.error))?;
        Ok(())
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        drop(self.release_tx.take());
        if let Some(holder) = self.holder.take() {
            let _ = holder.join();
        }
    }
}

/// Read-only ledger inspection helper that never creates state directories or lock files.
pub fn read_ledger_unlocked(path: &Path) -> Result<Option<Ledger>, AppError> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AppError::io(path, err)),
    };

    // Inspect `schema_version` before full deserialization so future schema changes
    // fail closed with `UnsupportedLedgerVersion` rather than a generic field error.
    let value: serde_json::Value = serde_json::from_str(&raw)?;
    if let Some(raw_version) = value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        && raw_version != u64::from(LEDGER_SCHEMA_VERSION)
    {
        let found = u32::try_from(raw_version).unwrap_or(u32::MAX);
        return Err(AppError::UnsupportedLedgerVersion {
            found,
            expected: LEDGER_SCHEMA_VERSION,
        });
    }

    let ledger: Ledger = serde_json::from_value(value)?;
    if ledger.schema_version != LEDGER_SCHEMA_VERSION {
        return Err(AppError::UnsupportedLedgerVersion {
            found: ledger.schema_version,
            expected: LEDGER_SCHEMA_VERSION,
        });
    }

    Ok(Some(ledger))
}

fn ensure_private_dir(dir: &Path) -> Result<(), AppError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(AppError::Ledger(format!(
                "refusing to use symlinked state directory `{}`",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(AppError::Ledger(format!(
                "state path `{}` is not a directory",
                dir.display()
            )));
        }
    }

    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|err| AppError::io(dir, err))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| AppError::io(dir, err))?;
    }

    Ok(())
}

fn open_private_lock_file(lock_path: &Path) -> Result<File, AppError> {
    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::Ledger(format!(
            "refusing to lock symlinked lock file `{}`",
            lock_path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(lock_path)
        .map_err(|err| AppError::io(lock_path, err))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| AppError::io(lock_path, err))?;
    }

    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::ErrorKind;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use fd_lock::RwLock;
    use tempfile::TempDir;

    use super::*;
    use crate::paths::BrewPrefixSource;

    fn test_paths(root: &Path) -> AppPaths {
        AppPaths {
            home: root.join("home"),
            xdg_config_home: root.join("config"),
            xdg_state_home: root.join("state"),
            xdg_cache_home: root.join("cache"),
            xdg_data_home: root.join("data"),
            custom_xdg_config_home: true,
            opencode_skills_dir_override: None,
            brew_prefix: root.join("brew"),
            brew_prefix_source: BrewPrefixSource::CliFlag,
            project_dir: root.join("project"),
        }
    }

    fn sample_ledger(paths: &AppPaths, scope: Scope) -> Ledger {
        let project_root = (scope == Scope::Project).then(|| paths.project_dir.clone());
        let mut ledger = Ledger::new(scope, project_root, paths.brew_prefix.clone());
        ledger.options.legacy_skill_paths = true;
        ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());

        let mut skills = BTreeMap::new();
        skills.insert(
            "ripwire-usage".to_owned(),
            SkillLedgerRecord {
                sha256: "abc123".to_owned(),
                deployments: vec![SkillDeployment {
                    target: HarnessId::Claude,
                    backend: BackendKind::Symlink,
                    path: paths.home.join(".claude/skills/ripwire-usage"),
                    link_target: Some(
                        paths
                            .brew_opt_dir()
                            .join("ripwire/share/ripwire/skills/ripwire-usage"),
                    ),
                }],
            },
        );
        ledger.entries.insert(
            "ripwire".to_owned(),
            LedgerEntry {
                formula: "ripwire".to_owned(),
                version: "1.2.3".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: paths.brew_opt_dir().join("ripwire/share/ripwire"),
                source_sha256: "deadbeef".to_owned(),
                skills,
            },
        );
        ledger
    }

    #[test]
    fn read_ledger_unlocked_missing_returns_none_and_creates_nothing()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let ledger_path = Ledger::ledger_path(&paths, Scope::User);

        assert_eq!(read_ledger_unlocked(&ledger_path)?, None);
        assert!(!paths.xdg_state_home.exists());
        assert!(!paths.app_state_dir().exists());
        assert!(!paths.ledger_lock_file().exists());
        assert!(!ledger_path.exists());
        Ok(())
    }

    #[test]
    fn atomic_write_read_roundtrip_and_unix_permissions() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());

        for scope in [Scope::User, Scope::Project] {
            let ledger_path = Ledger::ledger_path(&paths, scope);
            let expected = sample_ledger(&paths, scope);

            let mut lock = LedgerLock::acquire(&paths)?;
            assert_eq!(lock.lock_path(), paths.ledger_lock_file());
            assert_eq!(lock.read_ledger(&ledger_path)?, None);

            lock.write_ledger_atomic(&ledger_path, &expected)?;
            let loaded = lock.read_ledger(&ledger_path)?;
            assert_eq!(loaded, Some(expected.clone()));

            let raw = fs::read_to_string(&ledger_path)?;
            assert!(raw.ends_with('\n'));
            // Deterministic rewrite produces identical bytes.
            lock.write_ledger_atomic(&ledger_path, &expected)?;
            assert_eq!(fs::read_to_string(&ledger_path)?, raw);

            #[cfg(unix)]
            {
                let state_mode = fs::metadata(paths.app_state_dir())?.permissions().mode() & 0o777;
                assert_eq!(state_mode, 0o700);
                let lock_mode = fs::metadata(lock.lock_path())?.permissions().mode() & 0o777;
                assert_eq!(lock_mode, 0o600);
                let ledger_mode = fs::metadata(&ledger_path)?.permissions().mode() & 0o777;
                assert_eq!(ledger_mode, 0o600);
                if let Some(parent) = ledger_path.parent() {
                    let parent_mode = fs::metadata(parent)?.permissions().mode() & 0o777;
                    assert_eq!(parent_mode, 0o700);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn unsupported_ledger_schema_version_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let ledger_path = Ledger::ledger_path(&paths, Scope::User);

        // Minimal future schema v99 payload (missing v1 fields).
        fs::create_dir_all(paths.app_state_dir())?;
        fs::write(&ledger_path, r#"{"schema_version": 99, "future": true}"#)?;
        let err = read_ledger_unlocked(&ledger_path);
        assert!(matches!(
            err,
            Err(AppError::UnsupportedLedgerVersion {
                found: 99,
                expected: LEDGER_SCHEMA_VERSION
            })
        ));

        // Full v1-shaped payload with schema_version: 99 also fails closed.
        let mut v99 = sample_ledger(&paths, Scope::User);
        v99.schema_version = 99;
        fs::write(&ledger_path, serde_json::to_string_pretty(&v99)?)?;
        let err = read_ledger_unlocked(&ledger_path);
        assert!(matches!(
            err,
            Err(AppError::UnsupportedLedgerVersion {
                found: 99,
                expected: LEDGER_SCHEMA_VERSION
            })
        ));

        // Writing an unsupported schema version also fails closed.
        let mut lock = LedgerLock::acquire(&paths)?;
        let write_err = lock.write_ledger_atomic(&ledger_path, &v99);
        assert!(matches!(
            write_err,
            Err(AppError::UnsupportedLedgerVersion {
                found: 99,
                expected: LEDGER_SCHEMA_VERSION
            })
        ));
        Ok(())
    }

    #[test]
    fn ledger_lock_holds_exclusive_os_lock_until_drop() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());

        let lock = LedgerLock::acquire(&paths)?;
        let lock_path = lock.lock_path().to_path_buf();

        // Another open file description must observe contention while `lock` is held.
        let probe_file = OpenOptions::new().read(true).write(true).open(&lock_path)?;
        let mut probe_rw = RwLock::new(probe_file);
        match probe_rw.try_write() {
            Err(err) => assert_eq!(err.kind(), ErrorKind::WouldBlock),
            Ok(_) => {
                return Err("expected WouldBlock while LedgerLock is held".into());
            }
        }

        // A competing `LedgerLock::acquire` blocks until `lock` is dropped.
        let waiter_paths = paths.clone();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || -> Result<(), AppError> {
            let acquired = LedgerLock::acquire(&waiter_paths)?;
            let _ = tx.send(());
            drop(acquired);
            Ok(())
        });

        // Give the waiter a moment; it must not acquire while we hold `lock`.
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());

        drop(lock);
        // Once dropped, the waiter acquires immediately.
        rx.recv_timeout(Duration::from_secs(5))?;
        match handle.join() {
            Ok(res) => res?,
            Err(_) => return Err("waiter thread panicked".into()),
        }

        // After both are dropped, non-blocking lock acquisition succeeds cleanly.
        let _guard = probe_rw.try_write()?;
        Ok(())
    }
}
