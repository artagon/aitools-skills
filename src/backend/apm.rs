use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::backend::{ActionPhase, ActionResult, SkillBackend, SyncAction};
use crate::error::AppError;
use crate::ledger::BackendKind;
use crate::paths::{AppPaths, EnvLookup};

/// Discovery metadata for an `apm` binary on `$PATH`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApmProbeInfo {
    pub available: bool,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    /// Additional `apm` executables on `$PATH` (detects `microsoft/apm/apm` vs `homebrew/core/apm` shadowing).
    pub shadowed_paths: Vec<PathBuf>,
}

/// Result of invoking `apm audit --ci` in `~/.apm` (user scope) or `<project_dir>` (project scope).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApmAuditResult {
    pub exit_code: i32,
    pub working_dir: PathBuf,
    pub stdout: String,
    pub stderr: String,
}

/// OpenAPM (`apm`) subprocess backend enforcing all verified `apm` invariants:
/// - Never invoked during `--dry-run` or `diff`.
/// - Never passes `--legacy-skill-paths` or bare `--target all`.
/// - Prunes stale/migrated/transitioning packages FIRST (`apm uninstall`), then runs single-call `apm install`.
#[derive(Debug, Default, Clone)]
pub struct ApmBackend {
    pub binary_path: Option<PathBuf>,
    pub offline: bool,
}

impl ApmBackend {
    /// Probe `$PATH` for `apm`, its version, and any shadowing binaries.
    pub fn probe(_env: &dyn EnvLookup) -> Result<ApmProbeInfo, AppError> {
        Err(AppError::NotImplemented("backend::apm::probe"))
    }

    /// Execute `apm audit --ci` inside `working_dir` (`~/.apm` for user scope, `<project_dir>` for project scope).
    pub fn run_audit_ci(&self, _working_dir: &Path) -> Result<ApmAuditResult, AppError> {
        Err(AppError::NotImplemented("backend::apm::run_audit_ci"))
    }
}

impl SkillBackend for ApmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Apm
    }

    fn apply_phase(
        &self,
        _paths: &AppPaths,
        _phase: ActionPhase,
        _actions: &[SyncAction],
        _dry_run: bool,
    ) -> Result<Vec<ActionResult>, AppError> {
        Err(AppError::NotImplemented("backend::apm::apply_phase"))
    }
}
