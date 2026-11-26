use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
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
        let state_dir_id = ensure_private_dir(&state_dir)?;

        let lock_path = paths.ledger_lock_file();
        let (file, lock_fd_id) = open_private_lock_file(&lock_path)?;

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
            Ok(Ok(())) => {
                let lock = Self {
                    lock_path: lock_path.clone(),
                    release_tx: Some(release_tx),
                    holder: Some(holder),
                };
                // While holding the exclusive lock, verify that neither the state directory nor
                // the `.lock` path was replaced or redirected while waiting for lock acquisition.
                verify_dir_identity(&state_dir, state_dir_id)?;
                verify_lock_file_identity(&lock_path, lock_fd_id)?;
                Ok(lock)
            }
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

    /// Read and validate the ledger while holding the advisory lock, enforcing scope/project binding.
    pub fn read_ledger_for_scope(
        &self,
        path: &Path,
        expected_scope: Scope,
        expected_project_root: Option<&Path>,
    ) -> Result<Option<Ledger>, AppError> {
        read_ledger_for_scope(path, expected_scope, expected_project_root)
    }

    /// Atomically write the ledger via sibling `NamedTempFile` rename (`0o700` dir / `0o600` file).
    pub fn write_ledger_atomic(&mut self, path: &Path, ledger: &Ledger) -> Result<(), AppError> {
        if ledger.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(AppError::UnsupportedLedgerVersion {
                found: ledger.schema_version,
                expected: LEDGER_SCHEMA_VERSION,
            });
        }
        validate_ledger_internal_binding(ledger)?;
        reject_parent_traversal(path, "ledger path")?;
        reject_redirected_ledger_target(path)?;

        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        if parent.file_name() == Some(OsStr::new("projects"))
            && let Some(state_root) = parent.parent()
            && !state_root.as_os_str().is_empty()
        {
            ensure_private_dir(state_root)?;
        }
        let parent_id = ensure_private_dir(parent)?;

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

        // Re-verify parent directory and destination path immediately before atomic rename.
        verify_dir_identity(parent, parent_id)?;
        reject_redirected_ledger_target(path)?;

        temp.persist(path)
            .map_err(|err| AppError::io(path, err.error))?;

        // Sync parent directory entry for crash durability (propagating any error).
        sync_verified_dir(parent, parent_id)?;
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
    reject_parent_traversal(path, "ledger path")?;
    if !verify_existing_ledger_parents_for_read(path)? {
        return Ok(None);
    }

    let lstat_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AppError::io(path, err)),
    };
    if lstat_meta.file_type().is_symlink() {
        return Err(AppError::Ledger(format!(
            "refusing to read symlinked ledger `{}`",
            path.display()
        )));
    }
    if !lstat_meta.is_file() {
        return Err(AppError::Ledger(format!(
            "refusing to read non-regular ledger file `{}`",
            path.display()
        )));
    }

    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(AppError::Ledger(format!(
                "ledger `{}` vanished or was redirected during open",
                path.display()
            )));
        }
        Err(err) => return Err(AppError::io(path, err)),
    };
    let fd_meta = file.metadata().map_err(|err| AppError::io(path, err))?;
    if !fd_meta.is_file() || fs_identity(&fd_meta) != fs_identity(&lstat_meta) {
        return Err(AppError::Ledger(format!(
            "ledger `{}` changed identity or became non-regular during open",
            path.display()
        )));
    }

    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|err| AppError::io(path, err))?;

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
    validate_ledger_internal_binding(&ledger)?;

    Ok(Some(ledger))
}

/// Read-only ledger inspection helper that enforces expected `scope` and `project_root` binding.
pub fn read_ledger_for_scope(
    path: &Path,
    expected_scope: Scope,
    expected_project_root: Option<&Path>,
) -> Result<Option<Ledger>, AppError> {
    let Some(ledger) = read_ledger_unlocked(path)? else {
        return Ok(None);
    };
    validate_ledger_scope_binding(&ledger, expected_scope, expected_project_root)?;
    Ok(Some(ledger))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FsIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn fs_identity(meta: &fs::Metadata) -> FsIdentity {
    FsIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
fn fs_identity(_meta: &fs::Metadata) -> FsIdentity {
    FsIdentity { dev: 0, ino: 0 }
}

fn validate_ledger_internal_binding(ledger: &Ledger) -> Result<(), AppError> {
    match ledger.scope {
        Scope::User => {
            if let Some(root) = &ledger.project_root {
                return Err(AppError::Ledger(format!(
                    "user-scope ledger must not specify project_root (`{}`)",
                    root.display()
                )));
            }
        }
        Scope::Project => match &ledger.project_root {
            Some(root) if !root.as_os_str().is_empty() => {}
            _ => {
                return Err(AppError::Ledger(
                    "project-scope ledger is missing a non-empty project_root".to_owned(),
                ));
            }
        },
    }
    Ok(())
}

fn validate_ledger_scope_binding(
    ledger: &Ledger,
    expected_scope: Scope,
    expected_project_root: Option<&Path>,
) -> Result<(), AppError> {
    validate_ledger_internal_binding(ledger)?;
    if ledger.scope != expected_scope {
        return Err(AppError::Ledger(format!(
            "ledger scope mismatch: found `{}`, expected `{expected_scope}`",
            ledger.scope
        )));
    }
    match expected_scope {
        Scope::User => {
            if expected_project_root.is_some() {
                return Err(AppError::Ledger(
                    "user-scope ledger verification must not specify an expected project_root"
                        .to_owned(),
                ));
            }
        }
        Scope::Project => {
            let expected_root = expected_project_root
                .filter(|root| !root.as_os_str().is_empty())
                .ok_or_else(|| {
                    AppError::Ledger(
                        "project-scope ledger verification requires a non-empty expected project_root"
                            .to_owned(),
                    )
                })?;
            if ledger.project_root.as_deref() != Some(expected_root) {
                return Err(AppError::Ledger(format!(
                    "ledger project_root mismatch: found `{:?}`, expected `{}`",
                    ledger.project_root,
                    expected_root.display()
                )));
            }
        }
    }
    Ok(())
}

fn reject_parent_traversal(path: &Path, label: &str) -> Result<(), AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::Ledger(format!("{label} must not be empty")));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AppError::Ledger(format!(
            "{label} contains parent-directory traversal: `{}`",
            path.display()
        )));
    }
    Ok(())
}

/// Verify existing immediate ledger parent directories without creating any directory.
/// Returns `Ok(false)` if a parent directory does not exist (clean missing ledger).
fn verify_existing_ledger_parents_for_read(path: &Path) -> Result<bool, AppError> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(true);
    };
    if parent.file_name() == Some(OsStr::new("projects"))
        && let Some(state_root) = parent.parent()
        && !state_root.as_os_str().is_empty()
        && !check_existing_dir_not_symlink(state_root)?
    {
        return Ok(false);
    }
    check_existing_dir_not_symlink(parent)
}

fn check_existing_dir_not_symlink(dir: &Path) -> Result<bool, AppError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::Ledger(format!(
            "refusing to use symlinked state directory `{}`",
            dir.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(AppError::Ledger(format!(
            "state path `{}` is not a directory",
            dir.display()
        ))),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(AppError::io(dir, err)),
    }
}

fn reject_redirected_ledger_target(path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::Ledger(format!(
            "refusing to overwrite symlinked ledger `{}`",
            path.display()
        ))),
        Ok(meta) if !meta.is_file() => Err(AppError::Ledger(format!(
            "refusing to overwrite non-regular ledger path `{}`",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AppError::io(path, err)),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<FsIdentity, AppError> {
    reject_parent_traversal(dir, "state directory")?;

    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(AppError::Ledger(format!(
                "refusing to use symlinked state directory `{}`",
                dir.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(AppError::Ledger(format!(
                "state path `{}` is not a directory",
                dir.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            create_private_dir_components(dir)?;
        }
        Err(err) => return Err(AppError::io(dir, err)),
    }

    let lstat_meta = fs::symlink_metadata(dir).map_err(|err| AppError::io(dir, err))?;
    if lstat_meta.file_type().is_symlink() {
        return Err(AppError::Ledger(format!(
            "refusing to use symlinked state directory `{}`",
            dir.display()
        )));
    }
    if !lstat_meta.is_dir() {
        return Err(AppError::Ledger(format!(
            "state path `{}` is not a directory",
            dir.display()
        )));
    }

    let dir_file = File::open(dir).map_err(|err| AppError::io(dir, err))?;
    let fd_meta = dir_file.metadata().map_err(|err| AppError::io(dir, err))?;
    let expected_id = fs_identity(&lstat_meta);
    if !fd_meta.is_dir() || fs_identity(&fd_meta) != expected_id {
        return Err(AppError::Ledger(format!(
            "state directory `{}` changed identity or became a symlink during open",
            dir.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dir_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|err| AppError::io(dir, err))?;
    }

    Ok(expected_id)
}

fn create_private_dir_components(dir: &Path) -> Result<(), AppError> {
    let mut missing = Vec::new();
    let mut cursor = dir;
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if !meta.is_dir() && !meta.file_type().is_symlink() {
                    return Err(AppError::Ledger(format!(
                        "state ancestor `{}` is not a directory",
                        cursor.display()
                    )));
                }
                if meta.file_type().is_symlink() {
                    let target_meta =
                        fs::metadata(cursor).map_err(|err| AppError::io(cursor, err))?;
                    if !target_meta.is_dir() {
                        return Err(AppError::Ledger(format!(
                            "state ancestor `{}` is not a directory",
                            cursor.display()
                        )));
                    }
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing.push(cursor);
                match cursor.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() && parent != cursor => {
                        cursor = parent;
                    }
                    _ => break,
                }
            }
            Err(err) => return Err(AppError::io(cursor, err)),
        }
    }

    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    for component in missing.into_iter().rev() {
        match builder.create(component) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(component)
                    .map_err(|io_err| AppError::io(component, io_err))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(AppError::Ledger(format!(
                        "state directory `{}` became a symlink or non-directory during creation",
                        component.display()
                    )));
                }
            }
            Err(err) => return Err(AppError::io(component, err)),
        }
    }
    Ok(())
}

fn verify_dir_identity(dir: &Path, expected: FsIdentity) -> Result<(), AppError> {
    let meta = fs::symlink_metadata(dir).map_err(|err| AppError::io(dir, err))?;
    if meta.file_type().is_symlink() {
        return Err(AppError::Ledger(format!(
            "refusing to use symlinked state directory `{}`",
            dir.display()
        )));
    }
    if !meta.is_dir() || fs_identity(&meta) != expected {
        return Err(AppError::Ledger(format!(
            "state directory `{}` changed identity before operation completed",
            dir.display()
        )));
    }
    Ok(())
}

fn sync_verified_dir(dir: &Path, expected: FsIdentity) -> Result<(), AppError> {
    let lstat_meta = fs::symlink_metadata(dir).map_err(|err| AppError::io(dir, err))?;
    if lstat_meta.file_type().is_symlink()
        || !lstat_meta.is_dir()
        || fs_identity(&lstat_meta) != expected
    {
        return Err(AppError::Ledger(format!(
            "state directory `{}` changed identity before directory sync",
            dir.display()
        )));
    }
    let dir_file = File::open(dir).map_err(|err| AppError::io(dir, err))?;
    let fd_meta = dir_file.metadata().map_err(|err| AppError::io(dir, err))?;
    if !fd_meta.is_dir() || fs_identity(&fd_meta) != expected {
        return Err(AppError::Ledger(format!(
            "state directory `{}` changed identity during directory sync open",
            dir.display()
        )));
    }
    dir_file.sync_all().map_err(|err| AppError::io(dir, err))?;
    Ok(())
}

fn open_private_lock_file(lock_path: &Path) -> Result<(File, FsIdentity), AppError> {
    reject_parent_traversal(lock_path, "lock path")?;
    match fs::symlink_metadata(lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(AppError::Ledger(format!(
                "refusing to lock symlinked lock file `{}`",
                lock_path.display()
            )));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(AppError::Ledger(format!(
                "refusing to lock non-regular lock file `{}`",
                lock_path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(AppError::io(lock_path, err)),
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

    let fd_meta = file
        .metadata()
        .map_err(|err| AppError::io(lock_path, err))?;
    let lstat_meta = fs::symlink_metadata(lock_path).map_err(|err| AppError::io(lock_path, err))?;
    if lstat_meta.file_type().is_symlink() {
        return Err(AppError::Ledger(format!(
            "refusing to lock symlinked lock file `{}`",
            lock_path.display()
        )));
    }
    let fd_id = fs_identity(&fd_meta);
    if !fd_meta.is_file() || !lstat_meta.is_file() || fd_id != fs_identity(&lstat_meta) {
        return Err(AppError::Ledger(format!(
            "lock file `{}` changed identity or became non-regular during open",
            lock_path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| AppError::io(lock_path, err))?;
    }

    Ok((file, fd_id))
}

fn verify_lock_file_identity(lock_path: &Path, expected: FsIdentity) -> Result<(), AppError> {
    let meta = match fs::symlink_metadata(lock_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(AppError::Ledger(format!(
                "lock file `{}` was unlinked while acquiring lock",
                lock_path.display()
            )));
        }
        Err(err) => return Err(AppError::io(lock_path, err)),
    };
    if meta.file_type().is_symlink() {
        return Err(AppError::Ledger(format!(
            "lock file `{}` was replaced with a symlink while acquiring lock",
            lock_path.display()
        )));
    }
    if !meta.is_file() || fs_identity(&meta) != expected {
        return Err(AppError::Ledger(format!(
            "lock file `{}` was replaced with a different inode while acquiring lock",
            lock_path.display()
        )));
    }
    Ok(())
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

    #[cfg(unix)]
    #[test]
    fn symlinked_and_dangling_ledger_fail_closed_on_read_and_write()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let ledger_path = Ledger::ledger_path(&paths, Scope::User);
        let other_ledger = tmp.path().join("other-valid-ledger.json");
        let valid = sample_ledger(&paths, Scope::User);
        fs::write(&other_ledger, serde_json::to_string_pretty(&valid)?)?;

        let mut lock = LedgerLock::acquire(&paths)?;

        // 1. Symlink pointing to another valid schema-v1 ledger fails closed on read and write.
        symlink(&other_ledger, &ledger_path)?;
        assert!(matches!(
            read_ledger_unlocked(&ledger_path),
            Err(AppError::Ledger(_))
        ));
        assert!(matches!(
            lock.read_ledger(&ledger_path),
            Err(AppError::Ledger(_))
        ));
        assert!(matches!(
            lock.write_ledger_atomic(&ledger_path, &valid),
            Err(AppError::Ledger(_))
        ));
        // Original link and target remain untouched.
        assert!(fs::symlink_metadata(&ledger_path)?.file_type().is_symlink());
        fs::remove_file(&ledger_path)?;

        // 2. Dangling symlink at ledger path fails closed (never treated as fresh/None).
        symlink(tmp.path().join("does-not-exist.json"), &ledger_path)?;
        assert!(matches!(
            read_ledger_unlocked(&ledger_path),
            Err(AppError::Ledger(_))
        ));
        assert!(matches!(
            lock.read_ledger(&ledger_path),
            Err(AppError::Ledger(_))
        ));
        assert!(matches!(
            lock.write_ledger_atomic(&ledger_path, &valid),
            Err(AppError::Ledger(_))
        ));
        fs::remove_file(&ledger_path)?;

        // 3. Symlinked projects parent directory fails closed on read and write.
        let outside_dir = tmp.path().join("outside-projects");
        fs::create_dir_all(&outside_dir)?;
        let project_ledger = Ledger::ledger_path(&paths, Scope::Project);
        let projects_parent = project_ledger
            .parent()
            .ok_or("expected projects parent dir")?;
        symlink(&outside_dir, projects_parent)?;
        assert!(matches!(
            read_ledger_unlocked(&project_ledger),
            Err(AppError::Ledger(_))
        ));
        let proj_sample = sample_ledger(&paths, Scope::Project);
        assert!(matches!(
            lock.write_ledger_atomic(&project_ledger, &proj_sample),
            Err(AppError::Ledger(_))
        ));
        Ok(())
    }

    #[test]
    fn scope_and_project_root_mismatch_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let user_path = Ledger::ledger_path(&paths, Scope::User);
        let proj_path = Ledger::ledger_path(&paths, Scope::Project);
        let user_ledger = sample_ledger(&paths, Scope::User);
        let proj_ledger = sample_ledger(&paths, Scope::Project);

        let mut lock = LedgerLock::acquire(&paths)?;
        lock.write_ledger_atomic(&user_path, &user_ledger)?;
        lock.write_ledger_atomic(&proj_path, &proj_ledger)?;

        // Matching bindings succeed.
        assert_eq!(
            read_ledger_for_scope(&user_path, Scope::User, None)?,
            Some(user_ledger.clone())
        );
        assert_eq!(
            lock.read_ledger_for_scope(&proj_path, Scope::Project, Some(&paths.project_dir))?,
            Some(proj_ledger.clone())
        );

        // User ledger loaded as Project scope fails closed.
        assert!(matches!(
            read_ledger_for_scope(&user_path, Scope::Project, Some(&paths.project_dir)),
            Err(AppError::Ledger(_))
        ));

        // Project ledger loaded as User scope fails closed.
        assert!(matches!(
            lock.read_ledger_for_scope(&proj_path, Scope::User, None),
            Err(AppError::Ledger(_))
        ));

        // Project ledger loaded for a different project_root fails closed.
        let other_project = tmp.path().join("other-project");
        assert!(matches!(
            read_ledger_for_scope(&proj_path, Scope::Project, Some(&other_project)),
            Err(AppError::Ledger(_))
        ));

        // Internally inconsistent ledger (user scope with project_root) fails closed on load/write.
        let mut bogus_user = user_ledger;
        bogus_user.project_root = Some(paths.project_dir.clone());
        assert!(matches!(
            lock.write_ledger_atomic(&user_path, &bogus_user),
            Err(AppError::Ledger(_))
        ));
        fs::write(&user_path, serde_json::to_string_pretty(&bogus_user)?)?;
        assert!(matches!(
            read_ledger_unlocked(&user_path),
            Err(AppError::Ledger(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_state_dir_and_lock_file_fail_closed_in_acquire()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        fs::create_dir_all(&paths.xdg_state_home)?;

        // 1. Symlinked state directory is rejected without modifying target permissions.
        let target_dir = tmp.path().join("real-target-dir");
        fs::create_dir_all(&target_dir)?;
        fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755))?;
        symlink(&target_dir, paths.app_state_dir())?;
        assert!(matches!(
            LedgerLock::acquire(&paths),
            Err(AppError::Ledger(_))
        ));
        assert_eq!(
            fs::metadata(&target_dir)?.permissions().mode() & 0o777,
            0o755
        );
        fs::remove_file(paths.app_state_dir())?;

        // 2. Symlinked `.lock` file is rejected without modifying target file permissions.
        fs::create_dir_all(paths.app_state_dir())?;
        let target_file = tmp.path().join("victim-file");
        fs::write(&target_file, b"keep-perms")?;
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o644))?;
        symlink(&target_file, paths.ledger_lock_file())?;
        assert!(matches!(
            LedgerLock::acquire(&paths),
            Err(AppError::Ledger(_))
        ));
        assert_eq!(
            fs::metadata(&target_file)?.permissions().mode() & 0o777,
            0o644
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn lock_file_replaced_while_waiting_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());

        let lock1 = LedgerLock::acquire(&paths)?;
        let lock_path = lock1.lock_path().to_path_buf();

        let waiter_paths = paths.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let handle = thread::spawn(move || -> Result<(), AppError> {
            let _ = started_tx.send(());
            let _lock2 = LedgerLock::acquire(&waiter_paths)?;
            Ok(())
        });

        started_rx.recv_timeout(Duration::from_secs(5))?;
        // Allow waiter thread to open the original `.lock` inode and block on flock.
        thread::sleep(Duration::from_millis(80));

        // Replace `.lock` with a fresh inode while lock1 is still held.
        let replacement = paths.app_state_dir().join(".lock-replacement");
        fs::write(&replacement, b"")?;
        fs::rename(&replacement, &lock_path)?;

        // Release lock1; waiter wakes on the unlinked inode and must reject the inode mismatch.
        drop(lock1);
        match handle.join() {
            Ok(result) => assert!(matches!(result, Err(AppError::Ledger(_)))),
            Err(_) => return Err("waiter thread panicked".into()),
        }
        Ok(())
    }

    #[test]
    fn sync_verified_dir_propagates_errors_on_identity_mismatch_or_missing_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let missing = tmp.path().join("missing-dir");
        assert!(matches!(
            sync_verified_dir(&missing, FsIdentity { dev: 0, ino: 0 }),
            Err(AppError::Io { .. })
        ));

        #[cfg(unix)]
        {
            let real_dir = tmp.path().join("real-dir");
            fs::create_dir_all(&real_dir)?;
            let actual = fs_identity(&fs::symlink_metadata(&real_dir)?);
            let wrong = FsIdentity {
                dev: actual.dev,
                ino: actual.ino.wrapping_add(1),
            };
            assert!(matches!(
                sync_verified_dir(&real_dir, wrong),
                Err(AppError::Ledger(_))
            ));
            sync_verified_dir(&real_dir, actual)?;
        }
        Ok(())
    }
}
