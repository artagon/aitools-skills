use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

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
#[derive(Debug)]
pub struct LedgerLock {
    _lock: RwLock<File>,
    lock_path: PathBuf,
}

impl LedgerLock {
    /// Acquire an exclusive advisory lock on `<XDG_STATE_HOME>/aitools-skills/.lock`.
    ///
    /// Mutating commands MUST call this before reading and writing the ledger.
    /// Read-only commands and `--dry-run` MUST NEVER acquire a lock or create state directories.
    pub fn acquire(_paths: &AppPaths) -> Result<Self, AppError> {
        Err(AppError::NotImplemented("ledger::LedgerLock::acquire"))
    }

    /// Return the path of the held advisory lock file.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Read and validate the ledger while holding the advisory lock.
    pub fn read_ledger(&self, _path: &Path) -> Result<Option<Ledger>, AppError> {
        Err(AppError::NotImplemented("ledger::LedgerLock::read_ledger"))
    }

    /// Atomically write the ledger via sibling `NamedTempFile` rename (`0o700` dir / `0o600` file).
    pub fn write_ledger_atomic(&mut self, _path: &Path, _ledger: &Ledger) -> Result<(), AppError> {
        Err(AppError::NotImplemented(
            "ledger::LedgerLock::write_ledger_atomic",
        ))
    }
}

/// Read-only ledger inspection helper that never creates state directories or lock files.
pub fn read_ledger_unlocked(_path: &Path) -> Result<Option<Ledger>, AppError> {
    Err(AppError::NotImplemented("ledger::read_ledger_unlocked"))
}
