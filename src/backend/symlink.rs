use std::fs::{self, DirBuilder, File};
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::backend::{ActionPhase, ActionResult, ActionStatus, SkillBackend, SyncAction};
use crate::discovery::hash_skill_tree;
use crate::error::AppError;
use crate::ledger::BackendKind;
use crate::paths::AppPaths;
use crate::preflight::{
    DestOrigin, FileIdentity, capture_file_identity, classify_destination, verify_file_identity,
};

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
        if !brew_prefix.is_absolute() {
            return Err(AppError::Symlink(format!(
                "Homebrew prefix must be an absolute path: {}",
                brew_prefix.display()
            )));
        }
        if source.as_os_str().is_empty() {
            return Err(AppError::Symlink(
                "symlink source path must not be empty".to_owned(),
            ));
        }
        if !source.is_absolute() {
            return Err(AppError::Symlink(format!(
                "symlink source path must be absolute: {}",
                source.display()
            )));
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
            if let SyncAction::RemoveHomebrewSymlink {
                path,
                expected_identity: None,
                ..
            }
            | SyncAction::PruneSymlink {
                path,
                expected_identity: None,
                ..
            } = action
            {
                return Err(AppError::Symlink(format!(
                    "refusing to unlink `{}` without verified expected_identity",
                    path.display()
                )));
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
                    target,
                    source_dir,
                    destination_path,
                    overwrite_unmanaged_dir,
                    ..
                } => {
                    if *target == crate::targets::HarnessId::Opencode
                        && let Some(override_dir) = &paths.opencode_skills_dir_override
                    {
                        validate_opencode_override_path(override_dir)?;
                    }
                    apply_create_or_update_symlink(
                        paths,
                        source_dir,
                        destination_path,
                        *overwrite_unmanaged_dir,
                        action,
                    )?
                }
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

fn validate_opencode_override_path(override_dir: &Path) -> Result<(), AppError> {
    if override_dir.as_os_str().is_empty() {
        return Err(AppError::Symlink(
            "OPENCODE_SKILLS_DIR override must not be empty".to_owned(),
        ));
    }
    if !override_dir.is_absolute() {
        return Err(AppError::Symlink(format!(
            "OPENCODE_SKILLS_DIR override must be an absolute path: {}",
            override_dir.display()
        )));
    }
    if override_dir
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AppError::Symlink(format!(
            "OPENCODE_SKILLS_DIR override contains parent-directory traversal: {}",
            override_dir.display()
        )));
    }
    Ok(())
}

fn validate_destination_path(dest_path: &Path) -> Result<PathBuf, AppError> {
    if dest_path.as_os_str().is_empty() {
        return Err(AppError::Symlink(
            "destination path must not be empty".to_owned(),
        ));
    }
    if !dest_path.is_absolute() {
        return Err(AppError::Symlink(format!(
            "destination path must be absolute: {}",
            dest_path.display()
        )));
    }
    let mut normalized = PathBuf::new();
    for component in dest_path.components() {
        match component {
            Component::ParentDir => {
                return Err(AppError::Symlink(format!(
                    "destination path contains parent-directory traversal: {}",
                    dest_path.display()
                )));
            }
            Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    if normalized.file_name().is_none() || normalized.parent().is_none() {
        return Err(AppError::Symlink(format!(
            "destination path `{}` must name an entry inside a parent directory",
            dest_path.display()
        )));
    }
    Ok(normalized)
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

fn capture_verified_dir_identity(dir: &Path) -> Result<FileIdentity, AppError> {
    let lstat_meta = fs::symlink_metadata(dir).map_err(|err| AppError::io(dir, err))?;
    if lstat_meta.file_type().is_symlink() {
        return Err(AppError::Symlink(format!(
            "refusing to operate inside symlinked parent directory `{}`",
            dir.display()
        )));
    }
    if !lstat_meta.is_dir() {
        return Err(AppError::Symlink(format!(
            "parent path `{}` is not a directory",
            dir.display()
        )));
    }
    let dir_file = File::open(dir).map_err(|err| AppError::io(dir, err))?;
    let fd_meta = dir_file.metadata().map_err(|err| AppError::io(dir, err))?;
    let id = identity_from_metadata(&lstat_meta);
    if !fd_meta.is_dir() || identity_from_metadata(&fd_meta) != id {
        return Err(AppError::Symlink(format!(
            "parent directory `{}` changed identity during verification",
            dir.display()
        )));
    }
    Ok(id)
}

fn verify_dir_unchanged(dir: &Path, expected: FileIdentity) -> Result<(), AppError> {
    let meta = fs::symlink_metadata(dir).map_err(|err| AppError::io(dir, err))?;
    if meta.file_type().is_symlink() || !meta.is_dir() || identity_from_metadata(&meta) != expected
    {
        return Err(AppError::Symlink(format!(
            "TOCTOU mismatch: parent directory `{}` changed before mutation",
            dir.display()
        )));
    }
    Ok(())
}

fn apply_remove_symlink(
    paths: &AppPaths,
    path: &Path,
    expected_identity: Option<FileIdentity>,
    require_homebrew_origin: bool,
    action: &SyncAction,
) -> Result<ActionResult, AppError> {
    let dest_path = validate_destination_path(path)?;
    let expected = expected_identity.ok_or_else(|| {
        AppError::Symlink(format!(
            "refusing to unlink `{}` without verified expected_identity",
            dest_path.display()
        ))
    })?;

    check_ancestors_safe(paths, &dest_path, false)?;

    let parent = dest_path.parent().ok_or_else(|| {
        AppError::Symlink(format!(
            "destination `{}` has no parent directory",
            dest_path.display()
        ))
    })?;

    let meta = match fs::symlink_metadata(&dest_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(AppError::Symlink(format!(
                "TOCTOU mismatch at `{}`: expected symlink identity ({}, {}) vanished before unlink",
                dest_path.display(),
                expected.dev,
                expected.ino
            )));
        }
        Err(err) => return Err(AppError::io(&dest_path, err)),
    };

    if !meta.file_type().is_symlink() {
        return Err(AppError::Symlink(format!(
            "refusing to unlink non-symlink at `{}`",
            dest_path.display()
        )));
    }

    if !verify_file_identity(&dest_path, expected)? {
        return Err(AppError::Symlink(format!(
            "TOCTOU identity mismatch at `{}`: expected ({}, {}) changed before unlink",
            dest_path.display(),
            expected.dev,
            expected.ino
        )));
    }

    let parent_identity = capture_verified_dir_identity(parent)?;

    if require_homebrew_origin {
        match classify_destination(paths, &dest_path, None)? {
            DestOrigin::HomebrewSymlink { .. }
            | DestOrigin::BrokenSymlink {
                is_homebrew_owned: true,
                ..
            } => {}
            other => {
                return Err(AppError::Symlink(format!(
                    "refusing to remove non-Homebrew symlink at `{}` (classified as {other:?})",
                    dest_path.display()
                )));
            }
        }
    }

    stage_and_unlink_verified_symlink(&dest_path, expected, parent_identity)?;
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
    let dest_path = validate_destination_path(destination_path)?;
    // Verify existing ancestors and create any missing parent directories component-by-component.
    check_ancestors_safe(paths, &dest_path, true)?;

    let parent = dest_path.parent().ok_or_else(|| {
        AppError::Symlink(format!(
            "destination `{}` has no parent directory",
            dest_path.display()
        ))
    })?;
    let parent_identity = capture_verified_dir_identity(parent)?;

    match fs::symlink_metadata(&dest_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let expected_link_identity = identity_from_metadata(&meta);
            let current_target =
                fs::read_link(&dest_path).map_err(|err| AppError::io(&dest_path, err))?;
            if current_target == source_dir {
                return Ok(ActionResult {
                    action: action.clone(),
                    status: ActionStatus::Skipped,
                    detail: Some("symlink already points to opt source".to_owned()),
                });
            }

            // Never overwrite a foreign symlink, even when `--force` (`overwrite_unmanaged_dir`) is true.
            match classify_destination(paths, &dest_path, None)? {
                DestOrigin::HomebrewSymlink { .. }
                | DestOrigin::BrokenSymlink {
                    is_homebrew_owned: true,
                    ..
                } => {}
                DestOrigin::SymlinkedAncestor { ancestor } => {
                    return Err(AppError::Symlink(format!(
                        "refusing to replace symlink at `{}`: symlinked ancestor `{}`",
                        dest_path.display(),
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
                        dest_path.display(),
                        link_target.display()
                    )));
                }
                other => {
                    return Err(AppError::Symlink(format!(
                        "refusing to replace unexpected destination `{}` ({other:?})",
                        dest_path.display()
                    )));
                }
            }

            atomic_replace_symlink(
                source_dir,
                &dest_path,
                expected_link_identity,
                parent_identity,
            )?;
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
                    dest_path.display()
                )));
            }
            let expected_dir_identity = identity_from_metadata(&meta);
            replace_real_dir_with_symlink(
                source_dir,
                &dest_path,
                expected_dir_identity,
                parent_identity,
            )?;
            Ok(ActionResult {
                action: action.clone(),
                status: ActionStatus::Applied,
                detail: Some("replaced real directory with opt symlink".to_owned()),
            })
        }
        Ok(_) => Err(AppError::Symlink(format!(
            "refusing to overwrite unmanaged non-directory entry `{}` (--force only replaces unmanaged directories)",
            dest_path.display()
        ))),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            verify_dir_unchanged(parent, parent_identity)?;
            create_symlink_fresh(source_dir, &dest_path)?;
            Ok(ActionResult {
                action: action.clone(),
                status: ActionStatus::Applied,
                detail: Some("created opt symlink".to_owned()),
            })
        }
        Err(err) => Err(AppError::io(&dest_path, err)),
    }
}

/// Inspect every ancestor below the nearest verified root (`home`, `project_dir`, `xdg_config_home`)
/// or from `/` when outside those roots (such as `opencode_skills_dir_override`).
///
/// Never skips ancestor symlink verification for `opencode_skills_dir_override`, rejects any
/// relative path or `..` component, and allows macOS `/var -> private/var` and `/tmp -> private/tmp`
/// symlinks ONLY at the top level.
///
/// When `create_missing` is `true`, missing ancestor directories are created one component at a time
/// only after verifying every preceding ancestor.
fn check_ancestors_safe(
    paths: &AppPaths,
    dest_path: &Path,
    create_missing: bool,
) -> Result<(), AppError> {
    let normalized_dest = validate_destination_path(dest_path)?;

    let mut trusted_roots: Vec<PathBuf> = Vec::new();
    for root in [&paths.home, &paths.project_dir, &paths.xdg_config_home] {
        if !root.as_os_str().is_empty()
            && root.is_absolute()
            && !root
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            let normalized: PathBuf = root
                .components()
                .filter(|component| !matches!(component, Component::CurDir))
                .collect();
            trusted_roots.push(normalized);
        }
    }

    let mut ancestors_below_root = Vec::new();
    let mut matched_root: Option<&Path> = None;
    for ancestor in normalized_dest.ancestors().skip(1) {
        if let Some(root) = trusted_roots.iter().find(|root| root.as_path() == ancestor) {
            matched_root = Some(root.as_path());
            break;
        }
        if ancestor.parent().is_none() {
            break;
        }
        ancestors_below_root.push(ancestor);
    }

    if let Some(root) = matched_root {
        match fs::symlink_metadata(root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(AppError::Symlink(format!(
                    "refusing to traverse symlinked root directory `{}` for `{}`",
                    root.display(),
                    dest_path.display()
                )));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(AppError::Symlink(format!(
                    "root `{}` is not a directory for `{}`",
                    root.display(),
                    dest_path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create_missing {
                    return Ok(());
                }
                walk_and_verify_from_fs_root(root, dest_path, true)?;
            }
            Err(err) => return Err(AppError::io(root, err)),
        }

        // Below a verified trusted root, zero symlinks are permitted at any component.
        for ancestor in ancestors_below_root.into_iter().rev() {
            if !verify_or_create_dir_component(ancestor, dest_path, create_missing, false)? {
                return Ok(());
            }
        }
        return Ok(());
    }

    // Outside trusted roots (including `opencode_skills_dir_override`): walk every component
    // from filesystem root `/` down to `normalized_dest.parent()`.
    if let Some(parent) = normalized_dest.parent() {
        walk_and_verify_from_fs_root(parent, dest_path, create_missing)?;
    }
    Ok(())
}

/// Walk every directory component from `/` down to `target_dir` inclusive, allowing only
/// macOS top-level `/var -> private/var` and `/tmp -> private/tmp` symlinks.
fn walk_and_verify_from_fs_root(
    target_dir: &Path,
    dest_path: &Path,
    create_missing: bool,
) -> Result<(), AppError> {
    let mut components = Vec::new();
    for ancestor in target_dir.ancestors() {
        if ancestor.parent().is_none() {
            break;
        }
        components.push(ancestor);
    }
    for component in components.into_iter().rev() {
        if !verify_or_create_dir_component(component, dest_path, create_missing, true)? {
            return Ok(());
        }
    }
    Ok(())
}

/// Verify a single directory component is not a symlink (or is an allowed macOS top-level symlink
/// when `allow_macos_top_level` is true). Returns `Ok(false)` when missing and `!create_missing`.
fn verify_or_create_dir_component(
    ancestor: &Path,
    dest_path: &Path,
    create_missing: bool,
    allow_macos_top_level: bool,
) -> Result<bool, AppError> {
    match fs::symlink_metadata(ancestor) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if allow_macos_top_level && is_allowed_macos_top_level_symlink(ancestor) {
                return Ok(true);
            }
            Err(AppError::Symlink(format!(
                "refusing to traverse symlinked ancestor `{}` for `{}`",
                ancestor.display(),
                dest_path.display()
            )))
        }
        Ok(meta) if !meta.is_dir() => Err(AppError::Symlink(format!(
            "ancestor `{}` is not a directory for `{}`",
            ancestor.display(),
            dest_path.display()
        ))),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if !create_missing {
                return Ok(false);
            }
            match fs::create_dir(ancestor) {
                Ok(()) => Ok(true),
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                    let recheck = fs::symlink_metadata(ancestor)
                        .map_err(|io_err| AppError::io(ancestor, io_err))?;
                    if recheck.file_type().is_symlink() || !recheck.is_dir() {
                        return Err(AppError::Symlink(format!(
                            "ancestor `{}` became a symlink or non-directory during creation",
                            ancestor.display()
                        )));
                    }
                    Ok(true)
                }
                Err(create_err) => Err(AppError::io(ancestor, create_err)),
            }
        }
        Err(err) => Err(AppError::io(ancestor, err)),
    }
}

fn is_allowed_macos_top_level_symlink(path: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let expected_targets: &[&Path] = if path == Path::new("/var") {
        &[Path::new("private/var"), Path::new("/private/var")]
    } else if path == Path::new("/tmp") {
        &[Path::new("private/tmp"), Path::new("/private/tmp")]
    } else {
        return false;
    };
    let Ok(link_target) = fs::read_link(path) else {
        return false;
    };
    expected_targets.contains(&link_target.as_path())
        && fs::metadata(path).is_ok_and(|meta| meta.is_dir())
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
fn create_private_staging_dir(parent: &Path, prefix: &str) -> Result<PathBuf, AppError> {
    use std::os::unix::fs::DirBuilderExt;

    let pid = std::process::id();
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    for _ in 0..64 {
        let seq = TEMP_LINK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".aitools-{prefix}-{pid}-{seq}.tmp"));
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(AppError::io(&candidate, err)),
        }
    }
    Err(AppError::Symlink(format!(
        "failed to allocate private staging directory inside `{}`",
        parent.display()
    )))
}

#[cfg(unix)]
fn stage_and_unlink_verified_symlink(
    destination_path: &Path,
    expected_identity: FileIdentity,
    expected_parent_identity: FileIdentity,
) -> Result<(), AppError> {
    let parent = destination_path.parent().ok_or_else(|| {
        AppError::Symlink(format!(
            "destination `{}` has no parent directory",
            destination_path.display()
        ))
    })?;
    let staging_dir = create_private_staging_dir(parent, "unlink")?;
    let staged_entry = staging_dir.join("target");

    if let Err(err) = verify_dir_unchanged(parent, expected_parent_identity) {
        let _ = fs::remove_dir(&staging_dir);
        return Err(err);
    }
    if capture_file_identity(destination_path)? != Some(expected_identity) {
        let _ = fs::remove_dir(&staging_dir);
        return Err(AppError::Symlink(format!(
            "TOCTOU identity mismatch at `{}`: expected ({}, {}) changed before staging unlink",
            destination_path.display(),
            expected_identity.dev,
            expected_identity.ino
        )));
    }

    if let Err(err) = fs::rename(destination_path, &staged_entry) {
        let _ = fs::remove_dir(&staging_dir);
        return Err(AppError::io(destination_path, err));
    }

    let staged_meta = match fs::symlink_metadata(&staged_entry) {
        Ok(meta) => meta,
        Err(err) => return Err(AppError::io(&staged_entry, err)),
    };
    if !staged_meta.file_type().is_symlink()
        || identity_from_metadata(&staged_meta) != expected_identity
    {
        let recovered = restore_staged_if_absent(&staged_entry, destination_path, &staging_dir);
        return Err(AppError::Symlink(format!(
            "TOCTOU mismatch while unlinking `{}`: moved entry did not match expected symlink identity ({}, {}); {}",
            destination_path.display(),
            expected_identity.dev,
            expected_identity.ino,
            recovered
        )));
    }

    fs::remove_file(&staged_entry).map_err(|err| AppError::io(&staged_entry, err))?;
    let _ = fs::remove_dir(&staging_dir);
    Ok(())
}

#[cfg(not(unix))]
fn stage_and_unlink_verified_symlink(
    _destination_path: &Path,
    _expected_identity: FileIdentity,
    _expected_parent_identity: FileIdentity,
) -> Result<(), AppError> {
    Err(AppError::Symlink(
        "native symlink backend is only supported on Unix platforms".to_owned(),
    ))
}

#[cfg(unix)]
fn atomic_replace_symlink(
    source_dir: &Path,
    destination_path: &Path,
    expected_link_identity: FileIdentity,
    expected_parent_identity: FileIdentity,
) -> Result<(), AppError> {
    let parent = destination_path.parent().ok_or_else(|| {
        AppError::Symlink(format!(
            "destination `{}` has no parent directory",
            destination_path.display()
        ))
    })?;
    let staging_dir = create_private_staging_dir(parent, "link")?;
    let temp_link = staging_dir.join("next");
    if let Err(err) = std::os::unix::fs::symlink(source_dir, &temp_link) {
        let _ = fs::remove_dir(&staging_dir);
        return Err(AppError::io(&temp_link, err));
    }

    if let Err(err) = verify_dir_unchanged(parent, expected_parent_identity) {
        let _ = fs::remove_file(&temp_link);
        let _ = fs::remove_dir(&staging_dir);
        return Err(err);
    }

    match fs::symlink_metadata(destination_path) {
        Ok(meta)
            if meta.file_type().is_symlink()
                && identity_from_metadata(&meta) == expected_link_identity => {}
        Ok(_) => {
            let _ = fs::remove_file(&temp_link);
            let _ = fs::remove_dir(&staging_dir);
            return Err(AppError::Symlink(format!(
                "TOCTOU mismatch at `{}`: existing symlink changed before atomic swap",
                destination_path.display()
            )));
        }
        Err(err) => {
            let _ = fs::remove_file(&temp_link);
            let _ = fs::remove_dir(&staging_dir);
            return Err(AppError::io(destination_path, err));
        }
    }

    if let Err(err) = fs::rename(&temp_link, destination_path) {
        let _ = fs::remove_file(&temp_link);
        let _ = fs::remove_dir(&staging_dir);
        return Err(AppError::io(destination_path, err));
    }
    let _ = fs::remove_dir(&staging_dir);
    Ok(())
}

#[cfg(not(unix))]
fn atomic_replace_symlink(
    _source_dir: &Path,
    _destination_path: &Path,
    _expected_link_identity: FileIdentity,
    _expected_parent_identity: FileIdentity,
) -> Result<(), AppError> {
    Err(AppError::Symlink(
        "native symlink backend is only supported on Unix platforms".to_owned(),
    ))
}

#[cfg(unix)]
fn replace_real_dir_with_symlink(
    source_dir: &Path,
    destination_path: &Path,
    expected_dir_identity: FileIdentity,
    expected_parent_identity: FileIdentity,
) -> Result<(), AppError> {
    let parent = destination_path.parent().ok_or_else(|| {
        AppError::Symlink(format!(
            "destination `{}` has no parent directory",
            destination_path.display()
        ))
    })?;
    let staging_dir = create_private_staging_dir(parent, "replace")?;
    let backup_dir = staging_dir.join("backup");

    if let Err(err) = verify_dir_unchanged(parent, expected_parent_identity) {
        let _ = fs::remove_dir(&staging_dir);
        return Err(err);
    }
    match fs::symlink_metadata(destination_path) {
        Ok(meta)
            if !meta.file_type().is_symlink()
                && meta.is_dir()
                && identity_from_metadata(&meta) == expected_dir_identity => {}
        Ok(_) => {
            let _ = fs::remove_dir(&staging_dir);
            return Err(AppError::Symlink(format!(
                "TOCTOU mismatch at `{}`: directory identity ({}, {}) changed before replacement",
                destination_path.display(),
                expected_dir_identity.dev,
                expected_dir_identity.ino
            )));
        }
        Err(err) => {
            let _ = fs::remove_dir(&staging_dir);
            return Err(AppError::io(destination_path, err));
        }
    }

    if let Err(err) = fs::rename(destination_path, &backup_dir) {
        let _ = fs::remove_dir(&staging_dir);
        return Err(AppError::io(destination_path, err));
    }

    // Verify the moved backup's `(dev, ino)` and type match before publishing or deleting.
    let backup_meta = match fs::symlink_metadata(&backup_dir) {
        Ok(meta) => meta,
        Err(err) => return Err(AppError::io(&backup_dir, err)),
    };
    if backup_meta.file_type().is_symlink()
        || !backup_meta.is_dir()
        || identity_from_metadata(&backup_meta) != expected_dir_identity
    {
        let recovery = restore_staged_if_absent(&backup_dir, destination_path, &staging_dir);
        return Err(AppError::Symlink(format!(
            "TOCTOU mismatch replacing `{}`: staged backup identity did not match expected ({}, {}); {}",
            destination_path.display(),
            expected_dir_identity.dev,
            expected_dir_identity.ino,
            recovery
        )));
    }

    // Publish exclusively via `symlink()` so a newly appeared competing entry is never overwritten.
    if let Err(err) = std::os::unix::fs::symlink(source_dir, destination_path) {
        if err.kind() == ErrorKind::AlreadyExists {
            return Err(AppError::Symlink(format!(
                "competing entry appeared at `{}` during directory replacement; original directory preserved at `{}`",
                destination_path.display(),
                backup_dir.display()
            )));
        }
        let recovery = restore_staged_if_absent(&backup_dir, destination_path, &staging_dir);
        return Err(AppError::Symlink(format!(
            "failed to publish symlink at `{}` ({err}); {recovery}",
            destination_path.display()
        )));
    }

    // Re-verify the staged backup identity immediately before deleting it.
    verify_and_remove_staged_backup(&backup_dir, expected_dir_identity, &staging_dir)
}

#[cfg(unix)]
fn verify_and_remove_staged_backup(
    backup_dir: &Path,
    expected_dir_identity: FileIdentity,
    staging_dir: &Path,
) -> Result<(), AppError> {
    let meta = fs::symlink_metadata(backup_dir).map_err(|err| AppError::io(backup_dir, err))?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || identity_from_metadata(&meta) != expected_dir_identity
    {
        return Err(AppError::Symlink(format!(
            "refusing to delete unverified backup `{}`: identity does not match expected ({}, {})",
            backup_dir.display(),
            expected_dir_identity.dev,
            expected_dir_identity.ino
        )));
    }
    fs::remove_dir_all(backup_dir).map_err(|err| AppError::io(backup_dir, err))?;
    let _ = fs::remove_dir(staging_dir);
    Ok(())
}

#[cfg(unix)]
fn restore_staged_if_absent(staged: &Path, destination_path: &Path, staging_dir: &Path) -> String {
    match fs::symlink_metadata(destination_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if fs::rename(staged, destination_path).is_ok() {
                let _ = fs::remove_dir(staging_dir);
                "restored entry to original destination".to_owned()
            } else {
                format!("entry preserved at `{}`", staged.display())
            }
        }
        _ => format!(
            "competing entry present; original preserved at `{}`",
            staged.display()
        ),
    }
}

#[cfg(not(unix))]
fn replace_real_dir_with_symlink(
    _source_dir: &Path,
    _destination_path: &Path,
    _expected_dir_identity: FileIdentity,
    _expected_parent_identity: FileIdentity,
) -> Result<(), AppError> {
    Err(AppError::Symlink(
        "native symlink backend is only supported on Unix platforms".to_owned(),
    ))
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

    #[cfg(unix)]
    #[test]
    fn prune_and_remove_homebrew_without_expected_identity_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;
        let restored = skills_dir.join("restored-link");
        symlink(&source_dir, &restored)?;
        let absent = skills_dir.join("absent-link");

        let backend = SymlinkBackend;
        for target_path in [&restored, &absent] {
            let prune_none = SyncAction::PruneSymlink {
                phase: ActionPhase::PruneSymlinks,
                formula: "ripwire".to_owned(),
                skill: "ripwire-usage".to_owned(),
                target: HarnessId::Claude,
                path: target_path.clone(),
                expected_identity: None,
            };
            assert!(matches!(
                backend.apply_phase(
                    &paths,
                    ActionPhase::PruneSymlinks,
                    std::slice::from_ref(&prune_none),
                    false
                ),
                Err(AppError::Symlink(_))
            ));
            assert!(matches!(
                backend.apply_phase(&paths, ActionPhase::PruneSymlinks, &[prune_none], true),
                Err(AppError::Symlink(_))
            ));

            let remove_none = SyncAction::RemoveHomebrewSymlink {
                phase: ActionPhase::CleanupHomebrewSymlinks,
                path: target_path.clone(),
                expected_identity: None,
            };
            assert!(matches!(
                backend.apply_phase(
                    &paths,
                    ActionPhase::CleanupHomebrewSymlinks,
                    std::slice::from_ref(&remove_none),
                    false
                ),
                Err(AppError::Symlink(_))
            ));
            assert!(matches!(
                backend.apply_phase(
                    &paths,
                    ActionPhase::CleanupHomebrewSymlinks,
                    &[remove_none],
                    true
                ),
                Err(AppError::Symlink(_))
            ));
        }

        // The existing symlink must remain completely untouched.
        assert_eq!(fs::read_link(&restored)?, source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn relative_paths_and_parent_traversal_fail_closed_for_source_and_dest()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;

        // 1. Relative brew_prefix or relative source fails verify_opt_source.
        assert!(matches!(
            SymlinkBackend::verify_opt_source(
                Path::new("relative/brew"),
                Path::new("relative/brew/opt/ripwire/share/ripwire/skills/ripwire-usage"),
            ),
            Err(AppError::Symlink(_))
        ));
        assert!(matches!(
            SymlinkBackend::verify_opt_source(
                &paths.brew_prefix,
                Path::new("opt/ripwire/share/ripwire/skills/ripwire-usage"),
            ),
            Err(AppError::Symlink(_))
        ));

        // 2. Relative destination path and `..` traversal in destination fail closed.
        let backend = SymlinkBackend;
        for bad_dest in [
            PathBuf::from("relative/skills/ripwire-usage"),
            paths.home.join(".claude/skills/../skills/ripwire-usage"),
        ] {
            let action = SyncAction::CreateOrUpdateSymlink {
                phase: ActionPhase::ApplySymlinks,
                formula: "ripwire".to_owned(),
                skill: "ripwire-usage".to_owned(),
                target: HarnessId::Claude,
                source_dir: source_dir.clone(),
                destination_path: bad_dest,
                overwrite_unmanaged_dir: false,
            };
            assert!(matches!(
                backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[action], false),
                Err(AppError::Symlink(_))
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unmanaged_regular_file_fails_closed_even_with_force()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;
        let regular_file = skills_dir.join("ripwire-usage");
        fs::write(&regular_file, b"precious user file contents")?;

        let backend = SymlinkBackend;
        for force in [false, true] {
            let action = SyncAction::CreateOrUpdateSymlink {
                phase: ActionPhase::ApplySymlinks,
                formula: "ripwire".to_owned(),
                skill: "ripwire-usage".to_owned(),
                target: HarnessId::Claude,
                source_dir: source_dir.clone(),
                destination_path: regular_file.clone(),
                overwrite_unmanaged_dir: force,
            };
            assert!(matches!(
                backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[action], false),
                Err(AppError::Symlink(_))
            ));
        }

        // File must remain intact and never replaced by a symlink.
        assert!(fs::symlink_metadata(&regular_file)?.is_file());
        assert_eq!(fs::read(&regular_file)?, b"precious user file contents");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn opencode_override_verifies_all_ancestors_and_rejects_symlinks_and_traversal()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let mut paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;
        let outside = tmp.path().join("outside-target");
        fs::create_dir_all(&outside)?;
        let backend = SymlinkBackend;

        // 1. Override outside $HOME with symlinked intermediate + missing nested dirs fails closed.
        let linked_base = tmp.path().join("opencode-linked");
        symlink(&outside, &linked_base)?;
        let nested_override = linked_base.join("nested/skills");
        paths.opencode_skills_dir_override = Some(nested_override.clone());
        let action_nested = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Opencode,
            source_dir: source_dir.clone(),
            destination_path: nested_override.join("ripwire-usage"),
            overwrite_unmanaged_dir: false,
        };
        assert!(matches!(
            backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[action_nested], false),
            Err(AppError::Symlink(_))
        ));
        assert!(!outside.join("nested").exists());

        // 2. Override directory itself being a symlink fails closed.
        paths.opencode_skills_dir_override = Some(linked_base.clone());
        let action_direct = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Opencode,
            source_dir: source_dir.clone(),
            destination_path: linked_base.join("ripwire-usage"),
            overwrite_unmanaged_dir: false,
        };
        assert!(matches!(
            backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[action_direct], false),
            Err(AppError::Symlink(_))
        ));
        assert!(!outside.join("ripwire-usage").exists());

        // 3. Valid real override outside $HOME creates missing components safely and succeeds.
        let clean_override = tmp.path().join("custom-opencode/nested/skills");
        paths.opencode_skills_dir_override = Some(clean_override.clone());
        let dest = clean_override.join("ripwire-usage");
        let action_ok = SyncAction::CreateOrUpdateSymlink {
            phase: ActionPhase::ApplySymlinks,
            formula: "ripwire".to_owned(),
            skill: "ripwire-usage".to_owned(),
            target: HarnessId::Opencode,
            source_dir: source_dir.clone(),
            destination_path: dest.clone(),
            overwrite_unmanaged_dir: false,
        };
        let applied =
            backend.apply_phase(&paths, ActionPhase::ApplySymlinks, &[action_ok], false)?;
        assert_eq!(applied[0].status, ActionStatus::Applied);
        assert_eq!(fs::read_link(&dest)?, source_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dir_replacement_and_backup_disposal_refuse_unverified_identities()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let source_dir = setup_opt_skill(&paths, "ripwire", "ripwire-usage")?;
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;
        let parent_id = capture_verified_dir_identity(&skills_dir)?;

        let existing_dir = skills_dir.join("ripwire-usage");
        fs::create_dir_all(&existing_dir)?;
        fs::write(existing_dir.join("keep.txt"), b"important")?;
        let actual_dir_id = capture_file_identity(&existing_dir)?.ok_or("expected dir id")?;
        let wrong_dir_id = FileIdentity {
            dev: actual_dir_id.dev,
            ino: actual_dir_id.ino.wrapping_add(1),
        };

        // 1. Wrong expected dir identity aborts replacement without touching the directory.
        assert!(matches!(
            replace_real_dir_with_symlink(&source_dir, &existing_dir, wrong_dir_id, parent_id),
            Err(AppError::Symlink(_))
        ));
        assert!(existing_dir.is_dir());
        assert_eq!(fs::read(existing_dir.join("keep.txt"))?, b"important");

        // 2. Wrong parent identity aborts replacement without moving or deleting the directory.
        let wrong_parent_id = FileIdentity {
            dev: parent_id.dev,
            ino: parent_id.ino.wrapping_add(1),
        };
        assert!(matches!(
            replace_real_dir_with_symlink(
                &source_dir,
                &existing_dir,
                actual_dir_id,
                wrong_parent_id
            ),
            Err(AppError::Symlink(_))
        ));
        assert!(existing_dir.is_dir());

        // 3. Staged backup disposal refuses to delete a directory whose identity does not match.
        let staging_dir = create_private_staging_dir(&skills_dir, "test")?;
        let staged_backup = staging_dir.join("backup");
        fs::create_dir_all(&staged_backup)?;
        fs::write(staged_backup.join("keep.txt"), b"do-not-delete")?;
        assert!(matches!(
            verify_and_remove_staged_backup(&staged_backup, wrong_dir_id, &staging_dir),
            Err(AppError::Symlink(_))
        ));
        assert!(staged_backup.is_dir());
        assert_eq!(fs::read(staged_backup.join("keep.txt"))?, b"do-not-delete");

        // Matching identity disposes the staged backup cleanly.
        let staged_id = capture_file_identity(&staged_backup)?.ok_or("expected staged id")?;
        verify_and_remove_staged_backup(&staged_backup, staged_id, &staging_dir)?;
        assert!(!staging_dir.exists());
        Ok(())
    }
}
