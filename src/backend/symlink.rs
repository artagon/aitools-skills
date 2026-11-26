use std::path::Path;

use crate::backend::{ActionPhase, ActionResult, SkillBackend, SyncAction};
use crate::error::AppError;
use crate::ledger::BackendKind;
use crate::paths::AppPaths;

/// Native `opt_pkgshare` symlink backend (zero copies, instant `brew upgrade` propagation).
///
/// Never canonicalizes `opt/<formula>` into versioned `Cellar/<formula>/<version>/` paths,
/// preserves hand-edited real copies, and enforces TOCTOU `(dev, ino)` checks before unlinking.
#[derive(Debug, Default, Clone, Copy)]
pub struct SymlinkBackend;

impl SymlinkBackend {
    /// Verify that a symlink source resides inside `<brew_prefix>/opt/` and never `Cellar/`.
    pub fn verify_opt_source(_brew_prefix: &Path, _source: &Path) -> Result<(), AppError> {
        Err(AppError::NotImplemented(
            "backend::symlink::verify_opt_source",
        ))
    }

    /// Check whether an installed skill directory differs from its ledger-recorded SHA-256 digest.
    pub fn is_hand_edited(_path: &Path, _expected_sha256: &str) -> Result<bool, AppError> {
        Err(AppError::NotImplemented("backend::symlink::is_hand_edited"))
    }
}

impl SkillBackend for SymlinkBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Symlink
    }

    fn apply_phase(
        &self,
        _paths: &AppPaths,
        _phase: ActionPhase,
        _actions: &[SyncAction],
        _dry_run: bool,
    ) -> Result<Vec<ActionResult>, AppError> {
        Err(AppError::NotImplemented("backend::symlink::apply_phase"))
    }
}
