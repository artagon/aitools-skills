use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::discovery::DiscoveryResult;
use crate::error::{AppError, Diagnostic};
use crate::ledger::Ledger;
use crate::paths::AppPaths;
use crate::targets::{HarnessId, ResolvedTargets};

/// POSIX `(dev, ino)` identity captured before unlinking/replacing entries to prevent TOCTOU swaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

/// Capture the `(dev, ino)` identity of `path` using `symlink_metadata` (never following symlinks).
///
/// Returns `Ok(None)` if `path` does not exist.
pub fn capture_file_identity(path: &Path) -> Result<Option<FileIdentity>, AppError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(identity_from_metadata(&meta))),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AppError::io(path, err)),
    }
}

/// Verify that `path` still refers to the exact `(dev, ino)` captured prior to mutation.
pub fn verify_file_identity(path: &Path, expected: FileIdentity) -> Result<bool, AppError> {
    Ok(capture_file_identity(path)? == Some(expected))
}

#[cfg(unix)]
fn identity_from_metadata(meta: &fs::Metadata) -> FileIdentity {
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
fn identity_from_metadata(_meta: &fs::Metadata) -> FileIdentity {
    FileIdentity { dev: 0, ino: 0 }
}

/// Origin classification for an existing filesystem destination path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DestOrigin {
    Missing,
    /// Verified Homebrew-owned symlink (`<brew_prefix>/opt/...`, `<brew_prefix>/Cellar/...`, or manifest-v1).
    HomebrewSymlink {
        link_target: PathBuf,
        identity: Option<FileIdentity>,
    },
    /// Symlink owned and recorded by `aitools-skills` ledger.
    LedgerSymlink {
        formula: String,
        link_target: PathBuf,
        identity: Option<FileIdentity>,
    },
    /// Real directory deployed by OpenAPM and tracked in our ownership ledger.
    LedgerApmDir {
        formula: String,
    },
    /// Non-Homebrew / external symlink (ALWAYS fails closed even when `--force` is passed).
    ForeignSymlink {
        link_target: PathBuf,
        identity: Option<FileIdentity>,
    },
    /// Dangling symlink whose target no longer exists.
    BrokenSymlink {
        link_target: PathBuf,
        is_homebrew_owned: bool,
        identity: Option<FileIdentity>,
    },
    /// Unmanaged real directory (fails closed unless `--force`).
    UnmanagedDir {
        identity: Option<FileIdentity>,
    },
    /// Unmanaged regular file or other non-directory entry.
    UnmanagedFile {
        identity: Option<FileIdentity>,
    },
    /// A symlinked ancestor directory component inside a user-controlled destination path.
    SymlinkedAncestor {
        ancestor: PathBuf,
    },
}

/// Skill-name collision discovered across multiple selected formulae.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollisionRecord {
    pub skill_name: String,
    pub providers: Vec<String>,
    pub chosen_formula: Option<String>,
    pub resolved: bool,
    pub deduped_identical: bool,
}

/// Per-destination preflight inspection result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestCheck {
    pub formula: String,
    pub skill_name: String,
    pub target: HarnessId,
    pub destination_path: PathBuf,
    pub origin: DestOrigin,
    /// True when a verified Homebrew symlink must be removed prior to `apm install`.
    pub requires_homebrew_symlink_cleanup: bool,
    pub blocking: bool,
}

/// Controls governing preflight collision resolution and conflict gating.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreflightOptions {
    pub force: bool,
    pub include_generic: bool,
    pub dedupe_identical: bool,
    pub prefer_formulae: Vec<String>,
    /// Harnesses transitioning away from APM (teardown scheduled before symlink creation).
    pub transitioning_apm_targets: BTreeSet<HarnessId>,
}

/// Complete fail-closed preflight verification report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    /// Winning `(skill_name -> formula_name)` mapping after collision & generic gating.
    pub selected_skills: BTreeMap<String, String>,
    pub collisions: Vec<CollisionRecord>,
    pub dest_checks: Vec<DestCheck>,
    /// Verified Homebrew symlinks safe to remove before `apm install`, paired with `(dev, ino)`.
    pub homebrew_symlinks_to_remove: Vec<(PathBuf, Option<FileIdentity>)>,
    pub diagnostics: Vec<Diagnostic>,
    pub blocked: bool,
}

/// Classify a single destination path against Homebrew ownership rules and the ledger.
pub fn classify_destination(
    _paths: &AppPaths,
    _dest_path: &Path,
    _ledger: Option<&Ledger>,
) -> Result<DestOrigin, AppError> {
    Err(AppError::NotImplemented("preflight::classify_destination"))
}

/// Run fail-closed skill collision detection, generic skill gating, and destination checks.
pub fn run_preflight(
    _paths: &AppPaths,
    _discovery: &DiscoveryResult,
    _targets: &ResolvedTargets,
    _ledger: Option<&Ledger>,
    _options: &PreflightOptions,
) -> Result<PreflightReport, AppError> {
    Err(AppError::NotImplemented("preflight::run_preflight"))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn toctou_file_identity_detects_missing_and_replaced_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let file_path = tmp.path().join("skill.txt");

        assert_eq!(capture_file_identity(&file_path)?, None);

        fs::write(&file_path, b"v1")?;
        let first_id = capture_file_identity(&file_path)?.ok_or_else(|| AppError::Operational {
            command: "test".to_owned(),
            message: "expected file identity".to_owned(),
            diagnostics: Vec::new(),
        })?;
        assert!(verify_file_identity(&file_path, first_id)?);

        // Replace with a brand-new inode via atomic rename.
        let replacement = tmp.path().join("skill.tmp");
        fs::write(&replacement, b"v2")?;
        fs::rename(&replacement, &file_path)?;

        let second_id = capture_file_identity(&file_path)?;
        assert!(second_id.is_some());
        if cfg!(unix) {
            assert_ne!(second_id, Some(first_id));
            assert!(!verify_file_identity(&file_path, first_id)?);
        }
        Ok(())
    }
}
