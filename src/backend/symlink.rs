use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf, absolute};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::backend::{ActionPhase, ActionResult, ActionStatus, SkillBackend, SyncAction};
use crate::discovery::hash_skill_tree;
use crate::error::AppError;
use crate::ledger::BackendKind;
use crate::paths::AppPaths;
use crate::preflight::{DestOrigin, FileIdentity, classify_destination, verify_file_identity};

static TEMP_LINK_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Native `opt_pkgshare` symlink backend (zero copies, instant `brew upgrade` propagation).
///
/// Never canonicalizes `opt/<formula>` into versioned `Cellar/<formula>/<version>/` paths,
/// preserves hand-edited real copies, and enforces TOCTOU `(dev, ino)` checks before unlinking.
#[derive(Debug, Default, Clone, Copy)]
pub struct SymlinkBackend;

impl SymlinkBackend {
    /// Verify that a symlink source resides inside `<brew_prefix>/opt/` and never `Cellar/`.
    pub fn verify_opt_source(brew_prefix: &Path, source: &Path) -> Result<(), AppError> {
        if brew_prefix.as_os_str().is_empty() {
            return Err(AppError::Symlink(
                "Homebrew prefix must not be empty".to_owned(),
            ));
        }
        if source.as_os_str().is_empty() {
            return Err(AppError::Symlink(
                "symlink source path must not be empty".to_owned(),
            ));
        }
        if brew_prefix
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(AppError::Symlink(format!(
                "Homebrew prefix contains parent-directory traversal: {}",
                brew_prefix.display()
            )));
        }
        for component in source.components() {
            if matches!(component, Component::ParentDir) {
                return Err(AppError::Symlink(format!(
                    "symlink source contains parent-directory traversal: {}",
                    source.display()
                )));
            }
            if matches!(component, Component::Normal(name) if name == "Cellar") {
                return Err(AppError::Symlink(format!(
                    "symlink source must never point into Cellar: {}",
                    source.display()
                )));
            }
        }

        let opt_root = brew_prefix.join("opt");
        let relative = source.strip_prefix(&opt_root).map_err(|_| {
            AppError::Symlink(format!(
                "symlink source `{}` is outside `{}`",
                source.display(),
                opt_root.display()
            ))
        })?;

        if !relative
            .components()
            .any(|component| matches!(component, Component::Normal(_)))
        {
            return Err(AppError::Symlink(format!(
                "symlink source `{}` must point to a formula path inside `{}`",
                source.display(),
                opt_root.display()
            )));
        }

        // Check existence without canonicalizing `opt/<formula>` into `Cellar/<version>`.
        match fs::metadata(source) {
            Ok(meta) if meta.is_dir() => Ok(()),
            Ok(_) => Err(AppError::Symlink(format!(
                "symlink source `{}` is not a directory",
                source.display()
            ))),
            Err(err) if err.kind() == ErrorKind::NotFound => Err(AppError::Symlink(format!(
                "symlink source `{}` does not exist",
                source.display()
            ))),
            Err(err) => Err(AppError::io(source, err)),
        }
    }

    /// Check whether an installed skill directory differs from its ledger-recorded SHA-256 digest.
    pub fn is_hand_edited(path: &Path, expected_sha256: &str) -> Result<bool, AppError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(AppError::io(path, err)),
        };

        if meta.file_type().is_symlink() {
            return Ok(false);
        }
        if meta.is_dir() {
            let actual = hash_skill_tree(path)?;
            return Ok(actual != expected_sha256);
        }
        // A regular file or other non-directory replaced a deployed skill directory.
        Ok(true)
    }
}

impl SkillBackend for SymlinkBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Symlink
    }

    fn apply_phase(
        &self,
        paths: &AppPaths,
        phase: ActionPhase,
        actions: &[SyncAction],
        dry_run: bool,
    ) -> Result<Vec<ActionResult>, AppError> {
        let mut results = Vec::new();
        for action in actions {
            if action.phase() != phase || !is_symlink_action(action) {
                continue;
            }
            if dry_run {
                results.push(ActionResult {
                    action: action.clone(),
                    status: ActionStatus::Planned,
                    detail: Some("dry-run: no filesystem mutation performed".to_owned()),
                });
                continue;
            }

            let result = match action {
                SyncAction::RemoveHomebrewSymlink {
                    path,
                    expected_identity,
                    ..
                } => apply_remove_symlink(paths, path, *expected_identity, true, action)?,
                SyncAction::PruneSymlink {
                    path,
                    expected_identity,
                    ..
                } => apply_remove_symlink(paths, path, *expected_identity, false, action)?,
                SyncAction::CreateOrUpdateSymlink {
                    source_dir,
                    destination_path,
                    overwrite_unmanaged_dir,
                    ..
                } => apply_create_or_update_symlink(
                    paths,
                    source_dir,
                    destination_path,
                    *overwrite_unmanaged_dir,
                    action,
                )?,
                _ => continue,
            };
            results.push(result);
        }
        Ok(results)
    }
}

const fn is_symlink_action(action: &SyncAction) -> bool {
    matches!(
        action,
        SyncAction::RemoveHomebrewSymlink { .. }
            | SyncAction::PruneSymlink { .. }
            | SyncAction::CreateOrUpdateSymlink { .. }
    )
}

fn apply_remove_symlink(
    paths: &AppPaths,
    path: &Path,
    expected_identity: Option<FileIdentity>,
    require_homebrew_origin: bool,
    action: &SyncAction,
) -> Result<ActionResult, AppError> {
    check_ancestors_safe(paths, path, false)?;

    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(expected) = expected_identity {
                return Err(AppError::Symlink(format!(
                    "TOCTOU mismatch at `{}`: expected symlink identity ({}, {}) vanished before unlink",
                    path.display(),
                    expected.dev,
                    expected.ino
                )));
            }
            return Ok(ActionResult {
                action: action.clone(),
                status: ActionStatus::Skipped,
                detail: Some("symlink already absent".to_owned()),
            });
        }
        Err(err) => return Err(AppError::io(path, err)),
    };

    if !meta.file_type().is_symlink() {
        return Err(AppError::Symlink(format!(
            "refusing to unlink non-symlink at `{}`",
            path.display()
        )));
    }

    if let Some(expected) = expected_identity
        && !verify_file_identity(path, expected)?
    {
        return Err(AppError::Symlink(format!(
            "TOCTOU identity mismatch at `{}`: expected ({}, {}) changed before unlink",
            path.display(),
            expected.dev,
            expected.ino
        )));
    }

    if require_homebrew_origin {
        match classify_destination(paths, path, None)? {
            DestOrigin::HomebrewSymlink { .. }
            | DestOrigin::BrokenSymlink {
                is_homebrew_owned: true,
                ..
            } => {}
            other => {
                return Err(AppError::Symlink(format!(
                    "refusing to remove non-Homebrew symlink at `{}` (classified as {other:?})",
                    path.display()
                )));
            }
        }
    }

    fs::remove_file(path).map_err(|err| AppError::io(path, err))?;
    Ok(ActionResult {
        action: action.clone(),
        status: ActionStatus::Applied,
        detail: Some("removed symlink".to_owned()),
    })
}

fn apply_create_or_update_symlink(
    paths: &AppPaths,
    source_dir: &Path,
    destination_path: &Path,
    overwrite_unmanaged_dir: bool,
    action: &SyncAction,
) -> Result<ActionResult, AppError> {
    SymlinkBackend::verify_opt_source(&paths.brew_prefix, source_dir)?;
    // Verify existing ancestors and create any missing parent directories component-by-component.
    check_ancestors_safe(paths, destination_path, true)?;

    match fs::symlink_metadata(destination_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let current_target = fs::read_link(destination_path)
                .map_err(|err| AppError::io(destination_path, err))?;
            if current_target == source_dir {
                return Ok(ActionResult {
                    action: action.clone(),
                    status: ActionStatus::Skipped,
                    detail: Some("symlink already points to opt source".to_owned()),
                });
            }

            // Never overwrite a foreign symlink, even when `--force` (`overwrite_unmanaged_dir`) is true.
            match classify_destination(paths, destination_path, None)? {
                DestOrigin::HomebrewSymlink { .. }
                | DestOrigin::BrokenSymlink {
                    is_homebrew_owned: true,
                    ..
                } => {}
                DestOrigin::SymlinkedAncestor { ancestor } => {
                    return Err(AppError::Symlink(format!(
                        "refusing to replace symlink at `{}`: symlinked ancestor `{}`",
                        destination_path.display(),
                        ancestor.display()
                    )));
                }
                DestOrigin::ForeignSymlink { link_target, .. }
                | DestOrigin::BrokenSymlink {
                    link_target,
                    is_homebrew_owned: false,
                    ..
                } => {
                    return Err(AppError::Symlink(format!(
                        "refusing to overwrite foreign symlink `{}` -> `{}`",
                        destination_path.display(),
                        link_target.display()
                    )));
                }
                other => {
                    return Err(AppError::Symlink(format!(
                        "refusing to replace unexpected destination `{}` ({other:?})",
                        destination_path.display()
                    )));
                }
            }

            atomic_replace_symlink(source_dir, destination_path)?;
            Ok(ActionResult {
                action: action.clone(),
                status: ActionStatus::Applied,
                detail: Some("atomically updated managed symlink".to_owned()),
            })
        }
        Ok(meta) if meta.is_dir() => {
            if !overwrite_unmanaged_dir {
                return Err(AppError::Symlink(format!(
                    "refusing to overwrite real directory `{}` without --force",
                    destination_path.display()
                )));
            }
            replace_real_dir_with_symlink(source_dir, destination_path)?;
            Ok(ActionResult {
                action: action.clone(),
                status: ActionStatus::Applied,
                detail: Some("replaced real directory with opt symlink".to_owned()),
            })
        }
        Ok(_) => {
            if !overwrite_unmanaged_dir {
                return Err(AppError::Symlink(format!(
                    "refusing to overwrite existing file `{}` without --force",
                    destination_path.display()
                )));
            }
            atomic_replace_symlink(source_dir, destination_path)?;
            Ok(ActionResult {
                action: action.clone(),
                status: ActionStatus::Applied,
                detail: Some("replaced existing file with opt symlink".to_owned()),
            })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            create_symlink_fresh(source_dir, destination_path)?;
            Ok(ActionResult {
                action: action.clone(),
                status: ActionStatus::Applied,
                detail: Some("created opt symlink".to_owned()),
            })
        }
        Err(err) => Err(AppError::io(destination_path, err)),
    }
}

/// Inspect every ancestor below the nearest trusted root (`home`, `project_dir`, `xdg_config_home`,
/// and explicit `opencode_skills_dir_override`). Fails closed with `AppError::Symlink` if any
/// ancestor is a symlink, a non-directory, or escapes its trusted root.
///
/// When `create_missing` is `true`, missing ancestor directories are created one component at a time
/// only after verifying every preceding ancestor.
fn check_ancestors_safe(
    paths: &AppPaths,
    dest_path: &Path,
    create_missing: bool,
) -> Result<(), AppError> {
    let absolute_dest: PathBuf = absolute(dest_path)
        .map_err(|err| AppError::io(dest_path, err))?
        .components()
        .collect();
    if matches!(
        absolute_dest.components().next_back(),
        Some(Component::ParentDir)
    ) {
        return Err(AppError::Symlink(format!(
            "destination ends in a parent-directory component: {}",
            dest_path.display()
        )));
    }

    let mut trusted_roots: Vec<PathBuf> = Vec::new();
    for root in [&paths.home, &paths.project_dir, &paths.xdg_config_home] {
        if !root.as_os_str().is_empty() {
            let normalized: PathBuf = absolute(root)
                .map_err(|err| AppError::io(root, err))?
                .components()
                .collect();
            trusted_roots.push(normalized);
        }
    }
    if let Some(override_dir) = &paths.opencode_skills_dir_override
        && !override_dir.as_os_str().is_empty()
    {
        let normalized: PathBuf = absolute(override_dir)
            .map_err(|err| AppError::io(override_dir, err))?
            .components()
            .collect();
        trusted_roots.push(normalized);
    }

    let mut ancestors = Vec::new();
    let mut matched_root: Option<&Path> = None;
    for ancestor in absolute_dest.ancestors().skip(1) {
        if let Some(root) = trusted_roots.iter().find(|root| root.as_path() == ancestor) {
            matched_root = Some(root.as_path());
            break;
        }
        if ancestor.parent().is_none() {
            break;
        }
        ancestors.push(ancestor);
    }

    if create_missing && let Some(root) = matched_root {
        match fs::symlink_metadata(root) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(root).map_err(|io_err| AppError::io(root, io_err))?;
            }
            Err(err) => return Err(AppError::io(root, err)),
        }
    }

    let mut depth = 0usize;
    for ancestor in ancestors.into_iter().rev() {
        if ancestor.file_name().is_none() {
            if depth == 0 {
                return Err(AppError::Symlink(format!(
                    "destination leaves its trusted root: {}",
                    dest_path.display()
                )));
            }
            depth -= 1;
        } else {
            depth += 1;
        }

        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(AppError::Symlink(format!(
                    "refusing to traverse symlinked ancestor `{}` for `{}`",
                    ancestor.display(),
                    dest_path.display()
                )));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(AppError::Symlink(format!(
                    "ancestor `{}` is not a directory for `{}`",
                    ancestor.display(),
                    dest_path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create_missing {
                    return Ok(());
                }
                match fs::create_dir(ancestor) {
                    Ok(()) => {}
                    Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                        let recheck = fs::symlink_metadata(ancestor)
                            .map_err(|io_err| AppError::io(ancestor, io_err))?;
                        if recheck.file_type().is_symlink() || !recheck.is_dir() {
                            return Err(AppError::Symlink(format!(
                                "ancestor `{}` became a symlink or non-directory during creation",
                                ancestor.display()
                            )));
                        }
                    }
                    Err(create_err) => return Err(AppError::io(ancestor, create_err)),
                }
            }
            Err(err) => return Err(AppError::io(ancestor, err)),
        }
    }

    Ok(())
}

#[cfg(unix)]
fn create_symlink_fresh(source_dir: &Path, destination_path: &Path) -> Result<(), AppError> {
    std::os::unix::fs::symlink(source_dir, destination_path)
        .map_err(|err| AppError::io(destination_path, err))
}

#[cfg(not(unix))]
fn create_symlink_fresh(_source_dir: &Path, _destination_path: &Path) -> Result<(), AppError> {
    Err(AppError::Symlink(
        "native symlink backend is only supported on Unix platforms".to_owned(),
    ))
}

#[cfg(unix)]
fn create_sibling_temp_symlink(source_dir: &Path, parent: &Path) -> Result<PathBuf, AppError> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_LINK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".aitools-link-{pid}-{seq}.tmp"));
        match std::os::unix::fs::symlink(source_dir, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(AppError::io(&candidate, err)),
        }
    }
    Err(AppError::Symlink(format!(
        "failed to allocate unique temporary symlink inside `{}`",
        parent.display()
    )))
}

#[cfg(unix)]
fn atomic_replace_symlink(source_dir: &Path, destination_path: &Path) -> Result<(), AppError> {
    let parent = destination_path.parent().ok_or_else(|| {
        AppError::Symlink(format!(
            "destination `{}` has no parent directory",
            destination_path.display()
        ))
    })?;
    let temp_link = create_sibling_temp_symlink(source_dir, parent)?;
    if let Err(err) = fs::rename(&temp_link, destination_path) {
        let _ = fs::remove_file(&temp_link);
        return Err(AppError::io(destination_path, err));
    }
    Ok(())
}

#[cfg(not(unix))]
fn atomic_replace_symlink(_source_dir: &Path, _destination_path: &Path) -> Result<(), AppError> {
    Err(AppError::Symlink(
        "native symlink backend is only supported on Unix platforms".to_owned(),
    ))
}

#[cfg(unix)]
fn replace_real_dir_with_symlink(
    source_dir: &Path,
    destination_path: &Path,
) -> Result<(), AppError> {
    let parent = destination_path.parent().ok_or_else(|| {
        AppError::Symlink(format!(
            "destination `{}` has no parent directory",
            destination_path.display()
        ))
    })?;
    let temp_link = create_sibling_temp_symlink(source_dir, parent)?;
    let backup_dir = allocate_sibling_backup_path(parent)?;

    if let Err(err) = fs::rename(destination_path, &backup_dir) {
        let _ = fs::remove_file(&temp_link);
        return Err(AppError::io(destination_path, err));
    }
    if let Err(err) = fs::rename(&temp_link, destination_path) {
        let _ = fs::remove_file(&temp_link);
        let _ = fs::rename(&backup_dir, destination_path);
        return Err(AppError::io(destination_path, err));
    }
    fs::remove_dir_all(&backup_dir).map_err(|err| AppError::io(&backup_dir, err))?;
    Ok(())
}

#[cfg(not(unix))]
fn replace_real_dir_with_symlink(
    _source_dir: &Path,
    _destination_path: &Path,
) -> Result<(), AppError> {
    Err(AppError::Symlink(
        "native symlink backend is only supported on Unix platforms".to_owned(),
    ))
}

#[cfg(unix)]
fn allocate_sibling_backup_path(parent: &Path) -> Result<PathBuf, AppError> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_LINK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".aitools-replace-{pid}-{seq}.tmp"));
        match fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(err) => return Err(AppError::io(&candidate, err)),
        }
    }
    Err(AppError::Symlink(format!(
        "failed to allocate unique backup directory name inside `{}`",
        parent.display()
    )))
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;
    use crate::paths::BrewPrefixSource;
    use crate::preflight::capture_file_identity;
    use crate::targets::HarnessId;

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

    #[cfg(unix)]
    fn setup_opt_skill(paths: &AppPaths, formula: &str, skill: &str) -> Result<PathBuf, AppError> {
        let cellar_formula = paths.brew_cellar_dir().join(formula).join("1.0.0");
        let cellar_skill = cellar_formula
            .join("share")
            .join(formula)
            .join("skills")
            .join(skill);
        fs::create_dir_all(&cellar_skill).map_err(|err| AppError::io(&cellar_skill, err))?;
        fs::write(cellar_skill.join("SKILL.md"), b"# Skill\n")
            .map_err(|err| AppError::io(cellar_skill.join("SKILL.md"), err))?;

        let opt_dir = paths.brew_opt_dir();
        fs::create_dir_all(&opt_dir).map_err(|err| AppError::io(&opt_dir, err))?;
        let opt_formula = opt_dir.join(formula);
        if fs::symlink_metadata(&opt_formula).is_err() {
            symlink(&cellar_formula, &opt_formula)
                .map_err(|err| AppError::io(&opt_formula, err))?;
        }
        Ok(opt_formula
            .join("share")
            .join(formula)
            .join("skills")
            .join(skill))
    }

    #[cfg(unix)]
    #[test]
    fn verify_opt_source_accepts_opt_and_rejects_cellar_and_traversal()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let opt_skill = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;

        // Valid opt/<formula>/... path (even though opt/ripwire symlinks to Cellar).
        SymlinkBackend::verify_opt_source(&paths.brew_prefix, &opt_skill)?;

        // Reject Cellar path.
        let cellar_skill = paths
            .brew_cellar_dir()
            .join("ripwire/1.0.0/share/ripwire/skills/ripwire-usage");
        assert!(matches!(
            SymlinkBackend::verify_opt_source(&paths.brew_prefix, &cellar_skill),
            Err(AppError::Symlink(_))
        ));

        // Reject `..` traversal.
        let traversal = paths
            .brew_opt_dir()
            .join("ripwire/../ripwire/share/ripwire/skills/ripwire-usage");
        assert!(matches!(
            SymlinkBackend::verify_opt_source(&paths.brew_prefix, &traversal),
            Err(AppError::Symlink(_))
        ));

        // Reject missing path under opt/.
        let missing = paths
            .brew_opt_dir()
            .join("ripwire/share/ripwire/skills/nope");
        assert!(matches!(
            SymlinkBackend::verify_opt_source(&paths.brew_prefix, &missing),
            Err(AppError::Symlink(_))
        ));

        // Reject bare `<brew_prefix>/opt` directory itself.
        assert!(matches!(
            SymlinkBackend::verify_opt_source(&paths.brew_prefix, &paths.brew_opt_dir()),
            Err(AppError::Symlink(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dry_run_makes_zero_writes_and_live_apply_is_idempotent()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;
        let dest = paths.home.join(".claude/skills/ripwire-usage");

        let action = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Claude,
            source_dir: source_dir.clone(),
            destination_path: dest.clone(),
            overwrite_unmanaged_dir: false,
        };

        let backend = SymlinkBackend;
        let planned = backend.apply_phase(
            &paths,
            ActionPhase::ApplySymlinks,
            std::slice::from_ref(&action),
            true,
        )?;
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].status, ActionStatus::Planned);
        assert!(!paths.home.exists());
        assert!(!dest.exists());

        // Live apply creates verbatim opt/ symlink (never Cellar/).
        let applied = backend.apply_phase(
            &paths,
            ActionPhase::ApplySymlinks,
            std::slice::from_ref(&action),
            false,
        )?;
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].status, ActionStatus::Applied);
        let link_target = fs::read_link(&dest)?;
        assert_eq!(link_target, source_dir);
        assert!(
            !link_target
                .components()
                .any(|c| matches!(c, Component::Normal(n) if n == "Cellar"))
        );

        // Idempotent rerun skips.
        let rerun = backend.apply_phase(
            &paths,
            ActionPhase::ApplySymlinks,
            std::slice::from_ref(&action),
            false,
        )?;
        assert_eq!(rerun.len(), 1);
        assert_eq!(rerun[0].status, ActionStatus::Skipped);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn toctou_inode_swap_fails_closed_for_prune_and_remove_homebrew()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;

        let backend = SymlinkBackend;

        // 1. PruneSymlink TOCTOU swap fails closed.
        let prune_dest = skills_dir.join("prune-target");
        symlink(&source_dir, &prune_dest)?;
        let original_id = capture_file_identity(&prune_dest)?;
        assert!(original_id.is_some());

        let swap_tmp = skills_dir.join(".swap-tmp");
        symlink(&source_dir, &swap_tmp)?;
        fs::rename(&swap_tmp, &prune_dest)?;
        assert_ne!(capture_file_identity(&prune_dest)?, original_id);

        let prune_action = SyncAction::PruneSymlink {
            phase: ActionPhase::PruneSymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Claude,
            path: prune_dest.clone(),
            expected_identity: original_id,
        };
        let err = backend.apply_phase(&paths, ActionPhase::PruneSymlinks, &[prune_action], false);
        assert!(matches!(err, Err(AppError::Symlink(_))));
        assert!(fs::symlink_metadata(&prune_dest).is_ok());

        // 2. RemoveHomebrewSymlink TOCTOU swap fails closed.
        let hb_dest = skills_dir.join("hb-target");
        symlink(&source_dir, &hb_dest)?;
        let hb_id = capture_file_identity(&hb_dest)?;
        assert!(hb_id.is_some());

        let swap_hb = skills_dir.join(".swap-hb");
        symlink(&source_dir, &swap_hb)?;
        fs::rename(&swap_hb, &hb_dest)?;

        let hb_action = SyncAction::RemoveHomebrewSymlink {
            phase: ActionPhase::CleanupHomebrewSymlinks,
            path: hb_dest.clone(),
            expected_identity: hb_id,
        };
        let err = backend.apply_phase(
            &paths,
            ActionPhase::CleanupHomebrewSymlinks,
            &[hb_action],
            false,
        );
        assert!(matches!(err, Err(AppError::Symlink(_))));
        assert!(fs::symlink_metadata(&hb_dest).is_ok());

        // Matching identity removes cleanly.
        let fresh_id = capture_file_identity(&hb_dest)?;
        let ok_action = SyncAction::RemoveHomebrewSymlink {
            phase: ActionPhase::CleanupHomebrewSymlinks,
            path: hb_dest.clone(),
            expected_identity: fresh_id,
        };
        let res = backend.apply_phase(
            &paths,
            ActionPhase::CleanupHomebrewSymlinks,
            &[ok_action],
            false,
        )?;
        assert_eq!(res[0].status, ActionStatus::Applied);
        assert!(fs::symlink_metadata(&hb_dest).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn foreign_symlink_and_symlinked_ancestor_fail_closed_even_with_force()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside)?;

        let backend = SymlinkBackend;

        // 1. Foreign symlink at destination fails closed even with overwrite_unmanaged_dir = true.
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;
        let foreign_dest = skills_dir.join("ripwire-usage");
        symlink(&outside, &foreign_dest)?;

        let force_action = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Claude,
            source_dir: source_dir.clone(),
            destination_path: foreign_dest.clone(),
            overwrite_unmanaged_dir: true,
        };
        assert!(matches!(
            backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[force_action], false),
            Err(AppError::Symlink(_))
        ));
        assert_eq!(fs::read_link(&foreign_dest)?, outside);

        // 2. Symlinked ancestor below `$HOME` fails closed even with overwrite_unmanaged_dir = true.
        let linked_parent = paths.home.join(".codex");
        symlink(&outside, &linked_parent)?;
        let nested_dest = linked_parent.join("skills/ripwire-usage");

        let ancestor_action = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Codex,
            source_dir: source_dir.clone(),
            destination_path: nested_dest.clone(),
            overwrite_unmanaged_dir: true,
        };
        assert!(matches!(
            backend.apply_phase(
                &paths,
                ActionPhase::ApplySymlinks,
                &[ancestor_action],
                false
            ),
            Err(AppError::Symlink(_))
        ));
        assert!(!outside.join("skills").exists());

        // 3. Real directory fails without force, succeeds with overwrite_unmanaged_dir = true.
        let real_dir = skills_dir.join("unmanaged-skill");
        fs::create_dir_all(&real_dir)?;
        fs::write(real_dir.join("SKILL.md"), b"custom")?;
        let no_force = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Claude,
            source_dir: source_dir.clone(),
            destination_path: real_dir.clone(),
            overwrite_unmanaged_dir: false,
        };
        assert!(matches!(
            backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[no_force], false),
            Err(AppError::Symlink(_))
        ));
        assert!(fs::symlink_metadata(&real_dir)?.is_dir());

        let with_force = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Claude,
            source_dir: source_dir.clone(),
            destination_path: real_dir.clone(),
            overwrite_unmanaged_dir: true,
        };
        let replaced =
            backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[with_force], false)?;
        assert_eq!(replaced[0].status, ActionStatus::Applied);
        assert_eq!(fs::read_link(&real_dir)?, source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn is_hand_edited_detects_real_dir_drift_and_ignores_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;

        let copied = tmp.path().join("copied-skill");
        fs::create_dir_all(&copied)?;
        fs::write(copied.join("SKILL.md"), b"# Skill\n")?;
        let expected_hash = hash_skill_tree(&copied)?;

        // Clean real directory matches expected digest.
        assert!(!SymlinkBackend::is_hand_edited(&copied, &expected_hash)?);

        // Modified real directory is flagged as hand-edited.
        fs::write(copied.join("SKILL.md"), b"# Locally modified\n")?;
        assert!(SymlinkBackend::is_hand_edited(&copied, &expected_hash)?);

        // Missing path returns false.
        assert!(!SymlinkBackend::is_hand_edited(
            &tmp.path().join("missing"),
            &expected_hash
        )?);

        // Symlink returns false even with arbitrary digest.
        let link = tmp.path().join("linked-skill");
        symlink(&source_dir, &link)?;
        assert!(!SymlinkBackend::is_hand_edited(&link, "different-digest")?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn atomically_replaces_existing_and_broken_homebrew_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let old_src = setup_opt_skill(&paths, "old-formula", "shared-skill")?;
        let new_src = setup_opt_skill(&paths, "new-formula", "shared-skill")?;
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;
        let dest = skills_dir.join("shared-skill");
        symlink(&old_src, &dest)?;

        let backend = SymlinkBackend;
        let update_action = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "new-formula".to_owned(),
            skill: "shared-skill".to_owned(),
            target: HarnessId::Claude,
            source_dir: new_src.clone(),
            destination_path: dest.clone(),
            overwrite_unmanaged_dir: false,
        };
        let res = backend.apply_phase(
            &paths,
            ActionPhase::ApplySymlinks,
            std::slice::from_ref(&update_action),
            false,
        )?;
        assert_eq!(res[0].status, ActionStatus::Applied);
        assert_eq!(fs::read_link(&dest)?, new_src);

        // Broken Homebrew symlink is also replaced cleanly.
        let broken_dest = skills_dir.join("broken-hb");
        symlink(
            paths
                .brew_opt_dir()
                .join("removed/share/removed/skills/broken-hb"),
            &broken_dest,
        )?;
        let repair_action = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "new-formula".to_owned(),
            skill: "shared-skill".to_owned(),
            target: HarnessId::Claude,
            source_dir: new_src.clone(),
            destination_path: broken_dest.clone(),
            overwrite_unmanaged_dir: false,
        };
        let repaired =
            backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[repair_action], false)?;
        assert_eq!(repaired[0].status, ActionStatus::Applied);
        assert_eq!(fs::read_link(&broken_dest)?, new_src);
        Ok(())
    }
}
