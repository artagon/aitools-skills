use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, absolute};

use serde::{Deserialize, Serialize};

use crate::discovery::{BundleKind, DiscoveryResult, SkillBundle};
use crate::error::{AppError, Diagnostic, DiagnosticCode, Severity};
use crate::ledger::{BackendKind, Ledger};
use crate::paths::AppPaths;
use crate::targets::{HarnessId, ResolvedTargets, RoutingBackend, RoutingDecision};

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
    /// Unmanaged real directory (replacement requires the symlink backend and `--force`).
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
    paths: &AppPaths,
    dest_path: &Path,
    ledger: Option<&Ledger>,
) -> Result<DestOrigin, AppError> {
    if let Some(path) = std::iter::once(dest_path)
        .chain(paths.opencode_skills_dir_override.as_deref())
        .find(|path| has_parent_component(path))
    {
        return Ok(DestOrigin::SymlinkedAncestor {
            ancestor: path.to_path_buf(),
        });
    }
    let absolute_dest: PathBuf = absolute(dest_path)
        .map_err(|err| AppError::io(dest_path, err))?
        .components()
        .collect();
    let opencode_override = paths
        .opencode_skills_dir_override
        .as_ref()
        .map(|root| absolute(root).map_err(|err| AppError::io(root, err)))
        .transpose()?;
    let in_opencode_override =
        opencode_override.is_some_and(|root| absolute_dest.starts_with(root));
    let trusted_roots = [&paths.home, &paths.project_dir, &paths.xdg_config_home]
        .into_iter()
        .filter(|root| !in_opencode_override && !root.as_os_str().is_empty())
        .map(|root| absolute(root).map_err(|err| AppError::io(root, err)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut ancestors = Vec::new();
    for ancestor in absolute_dest.ancestors().skip(1) {
        if ancestor.parent().is_none() || trusted_roots.iter().any(|root| root == ancestor) {
            break;
        }
        ancestors.push(ancestor);
    }
    // Explicit OpenCode overrides are inspected from the filesystem root.
    for ancestor in ancestors.into_iter().rev() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_symlink() && !is_macos_system_alias(ancestor) => {
                return Ok(DestOrigin::SymlinkedAncestor {
                    ancestor: ancestor.to_path_buf(),
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DestOrigin::Missing),
            Err(err) => return Err(AppError::io(ancestor, err)),
        }
    }
    let meta = match fs::symlink_metadata(&absolute_dest) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DestOrigin::Missing),
        Err(err) => return Err(AppError::io(dest_path, err)),
    };
    let identity = Some(identity_from_metadata(&meta));
    if meta.is_symlink() {
        let link_target =
            fs::read_link(&absolute_dest).map_err(|err| AppError::io(dest_path, err))?;
        let (resolved, broken) = match absolute_dest.canonicalize() {
            Ok(target) => (Some(target), false),
            Err(err) if err.kind() == ErrorKind::NotFound => (
                resolve_with_missing_suffix(&absolute_dest.with_file_name(&link_target)),
                true,
            ),
            Err(_) => (None, true),
        };
        let is_in_brew = resolved
            .as_ref()
            .is_some_and(|target| is_homebrew_target(paths, target, broken));
        let owner = deployment_owner(ledger, dest_path, BackendKind::Symlink, |recorded| {
            // A stale path-only record cannot establish ownership of a foreign replacement.
            recorded.map_or(is_in_brew, |recorded| {
                recorded == link_target
                    && resolved.is_some()
                    && (is_in_brew || !has_parent_component(&link_target))
            })
        });
        if capture_file_identity(&absolute_dest)? != identity {
            return Err(AppError::io(
                dest_path,
                std::io::Error::other("symlink changed during preflight"),
            ));
        }
        if broken {
            return Ok(DestOrigin::BrokenSymlink {
                link_target,
                is_homebrew_owned: is_in_brew || owner.is_some(),
                identity,
            });
        }
        if let Some(formula) = owner {
            return Ok(DestOrigin::LedgerSymlink {
                formula: formula.to_owned(),
                link_target,
                identity,
            });
        }
        return Ok(if is_in_brew {
            DestOrigin::HomebrewSymlink {
                link_target,
                identity,
            }
        } else {
            DestOrigin::ForeignSymlink {
                link_target,
                identity,
            }
        });
    }
    if meta.is_dir() {
        if let Some(formula) = deployment_owner(ledger, dest_path, BackendKind::Apm, |_| true) {
            return Ok(DestOrigin::LedgerApmDir {
                formula: formula.to_owned(),
            });
        }
        return Ok(DestOrigin::UnmanagedDir { identity });
    }
    Ok(DestOrigin::UnmanagedFile { identity })
}

fn has_parent_component(path: &Path) -> bool {
    path.components()
        .any(|component| component == Component::ParentDir)
}

fn is_macos_system_alias(path: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let expected = match path.to_str() {
        Some("/var") => Path::new("/private/var"),
        Some("/tmp") => Path::new("/private/tmp"),
        _ => return false,
    };
    fs::read_link(path).is_ok_and(|target| path.with_file_name(target) == expected)
}

fn is_homebrew_target(paths: &AppPaths, resolved_target: &Path, broken: bool) -> bool {
    [paths.brew_opt_dir(), paths.brew_cellar_dir()]
        .iter()
        .filter_map(|root| {
            if broken {
                resolve_with_missing_suffix(&absolute(root).ok()?)
            } else {
                root.canonicalize().ok()
            }
        })
        .any(|root| resolved_target.starts_with(root))
}

pub(crate) fn resolve_with_missing_suffix(path: &Path) -> Option<PathBuf> {
    if has_parent_component(path) {
        return None;
    }
    let mut current = PathBuf::new();
    let mut components = path.components();
    while let Some(component) = components.next() {
        current.push(component);
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_symlink() => current = current.canonicalize().ok()?,
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut resolved = current.parent()?.canonicalize().ok()?;
                resolved.push(component);
                resolved.push(components.as_path());
                return Some(resolved);
            }
            Err(_) => return None,
        }
    }
    current.canonicalize().ok()
}

fn deployment_owner<'a>(
    ledger: Option<&'a Ledger>,
    path: &Path,
    backend: BackendKind,
    matches_link: impl Fn(Option<&Path>) -> bool,
) -> Option<&'a str> {
    ledger?.entries.values().find_map(|entry| {
        entry
            .skills
            .values()
            .flat_map(|skill| &skill.deployments)
            .any(|deployment| {
                deployment.path == path
                    && deployment.backend == backend
                    && matches_link(deployment.link_target.as_deref())
            })
            .then_some(entry.formula.as_str())
    })
}

/// Run fail-closed skill collision detection, generic skill gating, and destination checks.
pub fn run_preflight(
    paths: &AppPaths,
    discovery: &DiscoveryResult,
    targets: &ResolvedTargets,
    ledger: Option<&Ledger>,
    options: &PreflightOptions,
) -> Result<PreflightReport, AppError> {
    let mut report = PreflightReport::default();
    select_skills(discovery, options, &mut report)?;

    let mut origins = BTreeMap::new();
    let mut reported = BTreeSet::new();
    let mut cleanup = BTreeMap::new();
    for (skill, formula) in &report.selected_skills {
        for decision in targets
            .decisions
            .values()
            .filter(|d| d.backend != RoutingBackend::Skipped)
        {
            let dest_path = decision.destination_dir.join(skill);
            let origin = match origins.entry((dest_path.clone(), skill)) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    entry.insert(classify_destination(paths, &dest_path, ledger)?)
                }
            };
            let mut blocking = false;
            for mut diagnostic in destination_diagnostics(origin, decision, options) {
                blocking |= diagnostic.severity == Severity::Error;
                if reported.insert((dest_path.clone(), diagnostic.code, diagnostic.severity)) {
                    diagnostic.path.get_or_insert_with(|| dest_path.clone());
                    report.diagnostics.push(
                        diagnostic
                            .with_formula(formula)
                            .with_skill(skill)
                            .with_target(decision.harness.as_str()),
                    );
                }
            }
            let mut requires_homebrew_symlink_cleanup = false;
            if decision.backend == RoutingBackend::Apm {
                match origin {
                    DestOrigin::HomebrewSymlink { identity, .. }
                    | DestOrigin::LedgerSymlink { identity, .. }
                    | DestOrigin::BrokenSymlink {
                        is_homebrew_owned: true,
                        identity,
                        ..
                    } => {
                        requires_homebrew_symlink_cleanup = true;
                        cleanup.insert(dest_path.clone(), *identity);
                    }
                    _ => {}
                }
            }
            report.blocked |= blocking;
            report.dest_checks.push(DestCheck {
                formula: formula.clone(),
                skill_name: skill.clone(),
                target: decision.harness,
                destination_path: dest_path,
                origin: origin.clone(),
                requires_homebrew_symlink_cleanup,
                blocking,
            });
        }
    }
    report.homebrew_symlinks_to_remove = cleanup.into_iter().collect();
    report.diagnostics.sort();
    report.diagnostics.dedup();
    Ok(report)
}

fn select_skills(
    discovery: &DiscoveryResult,
    options: &PreflightOptions,
    report: &mut PreflightReport,
) -> Result<(), AppError> {
    let mut skill_providers: BTreeMap<&str, Vec<&SkillBundle>> = BTreeMap::new();
    for formula in discovery.formulae.values() {
        for bundle in &formula.skills {
            match bundle.kind {
                BundleKind::GenericSkill if !options.include_generic => {
                    report.diagnostics.push(
                        Diagnostic::warning(
                            DiagnosticCode::GenericBundleSkipped,
                            "Generic skill skipped",
                        )
                        .with_formula(&bundle.formula)
                        .with_skill(&bundle.name)
                        .with_hint("Use --include-generic to select generic skills"),
                    );
                    continue;
                }
                _ => {}
            }
            if bundle.name.as_bytes().contains(&0)
                || Path::new(&bundle.name).file_name() != Some(std::ffi::OsStr::new(&bundle.name))
            {
                return Err(AppError::Discovery(format!(
                    "invalid skill name: {:?}",
                    bundle.name
                )));
            }
            skill_providers
                .entry(&bundle.name)
                .or_default()
                .push(bundle);
        }
    }
    for (skill, mut bundles) in skill_providers {
        bundles.sort_by(|a, b| a.formula.cmp(&b.formula));
        if let [bundle] = bundles.as_slice() {
            report
                .selected_skills
                .insert(skill.to_owned(), bundle.formula.clone());
            continue;
        }
        let providers: Vec<_> = bundles
            .iter()
            .map(|bundle| bundle.formula.clone())
            .collect();
        let preferred = options
            .prefer_formulae
            .iter()
            .find(|formula| providers.contains(formula));
        let identical = preferred.is_none()
            && options.dedupe_identical
            && bundles
                .first()
                .and_then(|bundle| bundle.tree_sha256.as_ref())
                .is_some_and(|hash| {
                    bundles
                        .iter()
                        .all(|bundle| bundle.tree_sha256.as_ref() == Some(hash))
                });
        let chosen = preferred.or_else(|| providers.first().filter(|_| identical));
        if let Some(formula) = chosen {
            report
                .selected_skills
                .insert(skill.to_owned(), formula.clone());
        } else {
            report.blocked = true;
            report.diagnostics.push(
                Diagnostic::error(
                    DiagnosticCode::SkillCollision,
                    "Multiple formulae provide this skill",
                )
                .with_skill(skill)
                .with_hint(format!(
                    "Use --formula or --prefer to select from {}",
                    providers.join(", ")
                )),
            );
        }
        report.collisions.push(CollisionRecord {
            skill_name: skill.to_owned(),
            chosen_formula: chosen.cloned(),
            resolved: chosen.is_some(),
            deduped_identical: identical,
            providers,
        });
    }
    Ok(())
}

fn destination_diagnostics(
    origin: &DestOrigin,
    decision: &RoutingDecision,
    options: &PreflightOptions,
) -> Vec<Diagnostic> {
    match origin {
        DestOrigin::SymlinkedAncestor { ancestor } => vec![
            Diagnostic::error(
                DiagnosticCode::ForeignSymlinkConflict,
                "Destination has an unsafe ancestor component",
            )
            .with_path(ancestor),
        ],
        DestOrigin::ForeignSymlink { .. } => vec![Diagnostic::error(
            DiagnosticCode::ForeignSymlinkConflict,
            "Destination is a foreign symlink",
        )],
        DestOrigin::BrokenSymlink {
            is_homebrew_owned: true,
            ..
        } => vec![Diagnostic::warning(
            DiagnosticCode::BrokenSymlink,
            "Destination has a broken managed symlink",
        )],
        DestOrigin::BrokenSymlink {
            is_homebrew_owned: false,
            ..
        } => vec![
            Diagnostic::error(
                DiagnosticCode::ForeignSymlinkConflict,
                "Destination is a foreign symlink",
            ),
            Diagnostic::error(
                DiagnosticCode::BrokenSymlink,
                "Foreign symlink target is unavailable",
            ),
        ],
        DestOrigin::LedgerApmDir { .. }
            if decision.backend == RoutingBackend::Apm
                || (decision.backend == RoutingBackend::Symlink
                    && (options.force
                        || options
                            .transitioning_apm_targets
                            .contains(&decision.harness))) =>
        {
            Vec::new()
        }
        DestOrigin::UnmanagedFile { .. } => vec![Diagnostic::error(
            DiagnosticCode::UnmanagedDirConflict,
            "Existing file conflicts with the selected backend",
        )],
        DestOrigin::UnmanagedDir { .. } if decision.backend == RoutingBackend::Apm => {
            vec![Diagnostic::error(
                DiagnosticCode::UnmanagedDirConflict,
                "APM cannot replace an unmanaged destination directory",
            )]
        }
        DestOrigin::LedgerApmDir { .. } | DestOrigin::UnmanagedDir { .. } => {
            if options.force {
                vec![Diagnostic::warning(
                    DiagnosticCode::UnmanagedDirConflict,
                    "--force allows replacement of the existing destination",
                )]
            } else {
                vec![
                    Diagnostic::error(
                        DiagnosticCode::UnmanagedDirConflict,
                        "Existing destination conflicts with the selected backend",
                    )
                    .with_hint("Use --force to allow replacement of existing directories"),
                ]
            }
        }
        DestOrigin::Missing
        | DestOrigin::HomebrewSymlink { .. }
        | DestOrigin::LedgerSymlink { .. } => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;
    use crate::discovery::{DiscoveredFormula, PackageFormat};
    use crate::ledger::{LedgerEntry, LedgerSourceKind, SkillDeployment, SkillLedgerRecord};
    use crate::paths::BrewPrefixSource;
    use crate::targets::Scope;

    fn paths(root: &Path) -> AppPaths {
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

    fn ledger(
        paths: &AppPaths,
        path: &Path,
        backend: BackendKind,
        link_target: Option<PathBuf>,
    ) -> Ledger {
        let mut ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        let entry = LedgerEntry {
            formula: "formula".to_owned(),
            version: "1".to_owned(),
            backend,
            source_kind: LedgerSourceKind::PkgshareSkills,
            source_path: paths.brew_opt_dir().join("formula"),
            source_sha256: String::new(),
            skills: BTreeMap::from([(
                "skill".to_owned(),
                SkillLedgerRecord {
                    sha256: String::new(),
                    deployments: vec![SkillDeployment {
                        target: HarnessId::Claude,
                        backend,
                        path: path.to_path_buf(),
                        link_target,
                    }],
                },
            )]),
        };
        ledger.entries.insert(entry.formula.clone(), entry);
        ledger
    }

    fn formula(name: &str, skills: &[(&str, BundleKind, Option<&str>)]) -> DiscoveredFormula {
        DiscoveredFormula {
            name: name.to_owned(),
            tap: String::new(),
            version: "1".to_owned(),
            opt_prefix: PathBuf::new(),
            pkgshare: PathBuf::new(),
            package_format: PackageFormat::PkgshareSkills,
            apm_package_dir: None,
            skills: skills
                .iter()
                .map(|(skill, kind, hash)| SkillBundle {
                    formula: name.to_owned(),
                    name: (*skill).to_owned(),
                    kind: *kind,
                    source_dir: PathBuf::new(),
                    skill_md_path: PathBuf::new(),
                    description: None,
                    tree_sha256: hash.map(str::to_owned),
                })
                .collect(),
            passive_assets: Vec::new(),
        }
    }

    fn discovery(formulae: impl IntoIterator<Item = DiscoveredFormula>) -> DiscoveryResult {
        DiscoveryResult {
            formulae: formulae
                .into_iter()
                .map(|formula| (formula.name.clone(), formula))
                .collect(),
            ..DiscoveryResult::default()
        }
    }

    fn targets(destination_dir: &Path, routes: &[(HarnessId, RoutingBackend)]) -> ResolvedTargets {
        ResolvedTargets {
            decisions: routes
                .iter()
                .map(|&(harness, backend)| {
                    (
                        harness,
                        RoutingDecision {
                            harness,
                            backend,
                            apm_target: harness.apm_target_name().map(str::to_owned),
                            destination_dir: destination_dir.to_owned(),
                            reason: String::new(),
                        },
                    )
                })
                .collect(),
            ..ResolvedTargets::default()
        }
    }

    #[test]
    fn classifies_missing_and_real_entries_with_exact_apm_ownership()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let dest = paths.home.join("skills/skill");
        assert_eq!(
            classify_destination(&paths, &dest, None)?,
            DestOrigin::Missing
        );

        fs::create_dir_all(&dest)?;
        let ledger = ledger(&paths, &dest, BackendKind::Apm, None);
        assert_eq!(
            classify_destination(&paths, &dest, Some(&ledger))?,
            DestOrigin::LedgerApmDir {
                formula: "formula".to_owned()
            }
        );
        assert!(matches!(
            classify_destination(&paths, &dest, None)?,
            DestOrigin::UnmanagedDir { identity: Some(_) }
        ));
        fs::remove_dir(&dest)?;
        fs::write(&dest, b"user data")?;
        assert!(matches!(
            classify_destination(&paths, &dest, Some(&ledger))?,
            DestOrigin::UnmanagedFile { identity: Some(_) }
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn classifies_brew_links_in_opt_cellar_and_canonical_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let skills = paths.home.join("skills");
        let relative_opt = PathBuf::from("../../brew/opt/./formula/skill");
        let target_opt = paths.brew_opt_dir().join("formula/skill");
        let target_cellar = paths.brew_cellar_dir().join("formula/1/skill");
        fs::create_dir_all(&skills)?;
        fs::create_dir_all(&target_opt)?;
        fs::create_dir_all(&target_cellar)?;
        for (name, target) in [("opt", relative_opt), ("cellar", target_cellar)] {
            let dest = skills.join(name);
            symlink(&target, &dest)?;
            assert_eq!(
                classify_destination(&paths, &dest, None)?,
                DestOrigin::HomebrewSymlink {
                    link_target: target,
                    identity: capture_file_identity(&dest)?,
                }
            );
        }

        let mut aliased_paths = paths;
        aliased_paths.brew_prefix = tmp.path().join("brew-alias");
        symlink(tmp.path().join("brew"), &aliased_paths.brew_prefix)?;
        let dest = skills.join("canonical");
        symlink(target_opt.canonicalize()?, &dest)?;
        assert!(matches!(
            classify_destination(&aliased_paths, &dest, None)?,
            DestOrigin::HomebrewSymlink {
                identity: Some(_),
                ..
            }
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn classifies_ledger_links_and_rejects_stale_foreign_replacements()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let dest = paths.home.join("skill");
        let recorded = tmp.path().join("registered");
        fs::create_dir(&paths.home)?;
        fs::create_dir(&recorded)?;
        let ledger = ledger(&paths, &dest, BackendKind::Symlink, Some(recorded.clone()));
        symlink(&recorded, &dest)?;
        assert_eq!(
            classify_destination(&paths, &dest, Some(&ledger))?,
            DestOrigin::LedgerSymlink {
                formula: "formula".to_owned(),
                link_target: recorded.clone(),
                identity: capture_file_identity(&dest)?,
            }
        );
        fs::remove_dir(&recorded)?;
        assert!(matches!(
            classify_destination(&paths, &dest, Some(&ledger))?,
            DestOrigin::BrokenSymlink {
                is_homebrew_owned: true,
                ..
            }
        ));

        fs::remove_file(&dest)?;
        symlink(tmp.path(), &dest)?;
        assert!(matches!(
            classify_destination(&paths, &dest, Some(&ledger))?,
            DestOrigin::ForeignSymlink {
                identity: Some(_),
                ..
            }
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn classifies_broken_links_only_with_unambiguous_ancestry()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        fs::create_dir(&paths.home)?;
        for (name, target, owned) in [
            ("brew-link", paths.brew_opt_dir().join("removed"), true),
            (
                "parent-link",
                paths.brew_opt_dir().join("removed/../removed"),
                false,
            ),
            ("foreign-link", tmp.path().join("outside"), false),
        ] {
            let dest = paths.home.join(name);
            symlink(&target, &dest)?;
            assert_eq!(
                classify_destination(&paths, &dest, None)?,
                DestOrigin::BrokenSymlink {
                    link_target: target,
                    is_homebrew_owned: owned,
                    identity: capture_file_identity(&dest)?,
                }
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn classifies_links_using_resolved_identity_after_an_intermediate_alias()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let opt = paths.brew_opt_dir();
        let outside = tmp.path().join("outside");
        fs::create_dir(&paths.home)?;
        fs::create_dir_all(outside.join("nested"))?;
        fs::create_dir(outside.join("skill"))?;
        fs::create_dir_all(opt.join("skill"))?;
        symlink(outside.join("nested"), opt.join("alias"))?;

        let dest = paths.home.join("skill");
        let target = opt.join("alias/../skill");
        symlink(&target, &dest)?;
        let ledger = ledger(&paths, &dest, BackendKind::Symlink, Some(target));
        assert!(matches!(
            classify_destination(&paths, &dest, Some(&ledger))?,
            DestOrigin::ForeignSymlink { .. }
        ));

        fs::remove_dir(outside.join("skill"))?;
        assert!(matches!(
            classify_destination(&paths, &dest, Some(&ledger))?,
            DestOrigin::BrokenSymlink {
                is_homebrew_owned: false,
                ..
            }
        ));

        fs::remove_file(&dest)?;
        symlink(opt.join("alias/missing"), &dest)?;
        assert!(matches!(
            classify_destination(&paths, &dest, None)?,
            DestOrigin::BrokenSymlink {
                is_homebrew_owned: false,
                ..
            }
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_walk_trusts_root_aliases_and_stops_at_first_nested_link()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let root = tmp.path().canonicalize()?;
        let actual = root.join("actual");
        let alias = root.join("alias");
        fs::create_dir_all(actual.join("home/real"))?;
        symlink(&actual, &alias)?;
        let paths = paths(&alias);
        assert_eq!(
            classify_destination(&paths, &paths.home.join("skills/skill"), None)?,
            DestOrigin::Missing
        );
        let traversal = paths.home.join("real/../skills/skill");
        assert_eq!(
            classify_destination(&paths, &traversal, None)?,
            DestOrigin::SymlinkedAncestor {
                ancestor: traversal.clone(),
            }
        );
        let ancestor = paths.home.join("skills");
        symlink(actual.join("missing"), &ancestor)?;
        assert_eq!(
            classify_destination(&paths, &ancestor.join("deeper/skill"), None)?,
            DestOrigin::SymlinkedAncestor {
                ancestor: ancestor.clone()
            }
        );
        assert_eq!(
            classify_destination(&paths, &alias.join("elsewhere/skill"), None)?,
            DestOrigin::SymlinkedAncestor { ancestor: alias }
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn opencode_override_checks_ancestors_and_rejects_parent_after_missing_directory()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let root = tmp.path().canonicalize()?;
        let mut paths = paths(&root);
        let outside = root.join("outside");
        fs::create_dir(&outside)?;
        symlink(&outside, &paths.home)?;
        let override_dir = paths.home.join("opencode/skills");
        paths.opencode_skills_dir_override = Some(override_dir.clone());
        assert_eq!(
            classify_destination(&paths, &override_dir.join("skill"), None)?,
            DestOrigin::SymlinkedAncestor {
                ancestor: paths.home.clone()
            }
        );

        fs::create_dir(&paths.xdg_config_home)?;
        let aliased_entry = paths.xdg_config_home.join("opencode");
        symlink(&outside, &aliased_entry)?;
        paths.opencode_skills_dir_override = Some(aliased_entry.clone());
        assert_eq!(
            classify_destination(&paths, &aliased_entry.join("skill"), None)?,
            DestOrigin::SymlinkedAncestor {
                ancestor: aliased_entry
            }
        );

        let traversal = paths.xdg_config_home.join("missing/../skills");
        paths.opencode_skills_dir_override = Some(traversal.clone());
        assert_eq!(
            classify_destination(&paths, &outside.join("skill"), None)?,
            DestOrigin::SymlinkedAncestor {
                ancestor: traversal.clone()
            }
        );
        let discovery = discovery([formula("formula", &[("skill", BundleKind::Skill, None)])]);
        let targets = targets(
            &traversal,
            &[(HarnessId::Opencode, RoutingBackend::Symlink)],
        );
        let report = run_preflight(
            &paths,
            &discovery,
            &targets,
            None,
            &PreflightOptions::default(),
        )?;
        assert!(report.blocked);
        assert_eq!(
            report.diagnostics[0].code,
            DiagnosticCode::ForeignSymlinkConflict
        );
        assert!(!paths.xdg_config_home.join("missing").exists());

        let safe_override = paths.xdg_config_home.join("missing/skills");
        paths.opencode_skills_dir_override = Some(safe_override.clone());
        assert_eq!(
            classify_destination(&paths, &safe_override.join("skill"), None)?,
            DestOrigin::Missing
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ancestor_walk_accepts_macos_system_temp_aliases() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let canonical = tmp.path().canonicalize()?;
        let (alias, root) = if let Ok(relative) = canonical.strip_prefix("/private/var") {
            (PathBuf::from("/var"), relative.to_path_buf())
        } else if let Ok(relative) = canonical.strip_prefix("/private/tmp") {
            (PathBuf::from("/tmp"), relative.to_path_buf())
        } else {
            return Ok(()); // The temp directory is outside the system aliases.
        };
        assert!(fs::symlink_metadata(&alias)?.is_symlink());
        let mut paths = paths(&alias.join(root));
        let override_dir = paths.home.join("skills");
        let dest = override_dir.join("skill");
        paths.opencode_skills_dir_override = Some(override_dir);
        fs::create_dir_all(&dest)?;
        assert!(matches!(
            classify_destination(&paths, &dest, None)?,
            DestOrigin::UnmanagedDir { identity: Some(_) }
        ));
        Ok(())
    }

    #[test]
    fn generic_gating_preserves_requested_contributor_skills()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let discovery = discovery([formula(
            "provider",
            &[
                ("setup", BundleKind::GenericSkill, None),
                ("contribute", BundleKind::ContributorSkill, None),
                ("regular", BundleKind::Skill, None),
            ],
        )]);
        let mut options = PreflightOptions::default();
        let destination = paths.home.join(".kimi/skills");
        let targets = targets(&destination, &[(HarnessId::Kimi, RoutingBackend::Symlink)]);
        let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
        assert_eq!(
            report
                .selected_skills
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["contribute", "regular"]
        );
        assert!(report.dest_checks.iter().any(|check| {
            check.skill_name == "contribute"
                && check.target == HarnessId::Kimi
                && check.destination_path == destination.join("contribute")
                && !check.blocking
        }));
        assert_eq!(report.diagnostics.len(), 1);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, DiagnosticCode::GenericBundleSkipped);
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert_eq!(diagnostic.formula.as_deref(), Some("provider"));
        assert_eq!(diagnostic.skill.as_deref(), Some("setup"));
        assert!(
            diagnostic
                .hint
                .as_deref()
                .is_some_and(|hint| hint.contains("--include-generic"))
        );

        options.include_generic = true;
        let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
        assert_eq!(
            report
                .selected_skills
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["contribute", "regular", "setup"]
        );
        assert!(report.diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn collision_requires_preference_or_complete_matching_hashes() -> Result<(), AppError> {
        let paths = paths(Path::new("/test"));
        let targets = ResolvedTargets::default();
        for (hash, dedupes) in [
            (Some("same"), true),
            (Some("different"), false),
            (None, false),
        ] {
            let discovery = discovery([
                formula("beta", &[("skill", BundleKind::Skill, hash)]),
                formula("alpha", &[("skill", BundleKind::Skill, Some("same"))]),
            ]);
            let mut options = PreflightOptions::default();
            let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
            assert!(report.blocked);
            assert!(report.selected_skills.is_empty());
            assert_eq!(report.diagnostics[0].code, DiagnosticCode::SkillCollision);
            assert_eq!(report.collisions[0].providers, ["alpha", "beta"]);
            assert_eq!(report.collisions[0].chosen_formula, None);

            options.dedupe_identical = true;
            let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
            assert_eq!(report.blocked, !dedupes);
            assert_eq!(report.collisions[0].resolved, dedupes);
            assert_eq!(report.collisions[0].deduped_identical, dedupes);
            assert_eq!(
                report.collisions[0].chosen_formula.as_deref(),
                dedupes.then_some("alpha")
            );

            options.prefer_formulae =
                vec!["missing".to_owned(), "beta".to_owned(), "alpha".to_owned()];
            let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
            assert!(!report.blocked);
            assert!(report.collisions[0].resolved);
            assert!(!report.collisions[0].deduped_identical);
            assert_eq!(
                report.selected_skills.get("skill").map(String::as_str),
                Some("beta")
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_non_component_skill_names_before_joining_destinations() {
        let paths = paths(Path::new("/test"));
        for name in [
            "",
            "..",
            "../escape",
            "/absolute",
            "nested/skill",
            "skill/",
            "bad\0name",
        ] {
            let discovery = discovery([formula("provider", &[(name, BundleKind::Skill, None)])]);
            assert!(matches!(
                run_preflight(
                    &paths,
                    &discovery,
                    &ResolvedTargets::default(),
                    None,
                    &PreflightOptions::default()
                ),
                Err(AppError::Discovery(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn force_cannot_override_foreign_links_or_symlinked_ancestors()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let skills = paths.home.join("skills");
        let dest = skills.join("skill");
        fs::create_dir_all(&skills)?;
        let discovery = discovery([formula("formula", &[("skill", BundleKind::Skill, None)])]);
        let targets = targets(
            &skills,
            &[
                (HarnessId::Claude, RoutingBackend::Apm),
                (HarnessId::Codex, RoutingBackend::Symlink),
            ],
        );
        let options = PreflightOptions {
            force: true,
            ..PreflightOptions::default()
        };
        for (target, broken) in [
            (tmp.path().to_path_buf(), false),
            (tmp.path().join("absent"), true),
        ] {
            symlink(target, &dest)?;
            let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
            assert!(report.blocked);
            assert_eq!(report.dest_checks.len(), 2);
            assert!(report.dest_checks.iter().all(|check| check.blocking));
            assert_eq!(report.diagnostics.len(), if broken { 2 } else { 1 });
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagnosticCode::ForeignSymlinkConflict
                        && d.path.as_deref() == Some(dest.as_path())
                        && d.target.as_deref() == Some("claude"))
            );
            assert!(report.homebrew_symlinks_to_remove.is_empty());
            fs::remove_file(&dest)?;
        }

        fs::remove_dir(&skills)?;
        symlink(tmp.path(), &skills)?;
        let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
        assert!(report.blocked);
        assert!(report.dest_checks.iter().all(|check| check.blocking));
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(
            report.diagnostics[0].code,
            DiagnosticCode::ForeignSymlinkConflict
        );
        assert_eq!(
            report.diagnostics[0].path.as_deref(),
            Some(skills.as_path())
        );
        Ok(())
    }

    #[test]
    fn unmanaged_conflicts_and_apm_transition_are_evaluated_per_route()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let skills = paths.home.join("skills");
        let dest = skills.join("skill");
        fs::create_dir_all(&dest)?;
        let discovery = discovery([formula("formula", &[("skill", BundleKind::Skill, None)])]);
        let targets = targets(
            &skills,
            &[
                (HarnessId::Claude, RoutingBackend::Apm),
                (HarnessId::Codex, RoutingBackend::Symlink),
                (HarnessId::Gemini, RoutingBackend::Skipped),
            ],
        );
        let mut options = PreflightOptions::default();
        let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
        assert!(report.blocked);
        assert_eq!(report.dest_checks.len(), 2);
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(
            report.diagnostics[0].code,
            DiagnosticCode::UnmanagedDirConflict
        );
        assert_eq!(report.diagnostics[0].severity, Severity::Error);
        options.force = true;
        let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
        assert!(report.blocked);
        assert!(report.dest_checks[0].blocking);
        assert!(!report.dest_checks[1].blocking);
        assert_eq!(report.diagnostics.len(), 2);
        for (harness, severity) in [("claude", Severity::Error), ("codex", Severity::Warning)] {
            assert!(report.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == DiagnosticCode::UnmanagedDirConflict
                    && diagnostic.severity == severity
                    && diagnostic.target.as_deref() == Some(harness)
            }));
        }

        let ledger = ledger(&paths, &dest, BackendKind::Apm, None);
        options.force = false;
        let report = run_preflight(&paths, &discovery, &targets, Some(&ledger), &options)?;
        assert!(report.blocked);
        assert!(!report.dest_checks[0].blocking);
        assert!(report.dest_checks[1].blocking);
        assert_eq!(report.diagnostics[0].target.as_deref(), Some("codex"));
        options.transitioning_apm_targets.insert(HarnessId::Codex);
        let report = run_preflight(&paths, &discovery, &targets, Some(&ledger), &options)?;
        assert!(!report.blocked);
        assert!(report.dest_checks.iter().all(|check| !check.blocking));
        assert!(report.diagnostics.is_empty());
        assert!(dest.is_dir());
        Ok(())
    }

    #[test]
    fn force_never_allows_replacing_an_unmanaged_file() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let skills = paths.home.join("skills");
        fs::create_dir_all(&skills)?;
        let dest = skills.join("skill");
        fs::write(&dest, b"user data")?;
        let discovery = discovery([formula("formula", &[("skill", BundleKind::Skill, None)])]);
        let targets = targets(
            &skills,
            &[
                (HarnessId::Claude, RoutingBackend::Apm),
                (HarnessId::Codex, RoutingBackend::Symlink),
            ],
        );
        for force in [false, true] {
            let options = PreflightOptions {
                force,
                ..PreflightOptions::default()
            };
            let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
            assert!(report.blocked);
            assert_eq!(report.dest_checks.len(), 2);
            assert!(report.dest_checks.iter().all(|check| check.blocking));
            assert_eq!(report.diagnostics.len(), 1);
            assert_eq!(
                report.diagnostics[0].code,
                DiagnosticCode::UnmanagedDirConflict
            );
            assert_eq!(report.diagnostics[0].severity, Severity::Error);
            assert_eq!(report.diagnostics[0].path.as_deref(), Some(dest.as_path()));
            assert_eq!(fs::read(&dest)?, b"user data");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn apm_cleanup_keeps_identity_and_is_deduplicated_for_shared_destinations()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = paths(tmp.path());
        let skills = paths.home.join("skills");
        let dest = skills.join("skill");
        let source = paths.brew_opt_dir().join("formula/skill");
        fs::create_dir_all(&source)?;
        fs::create_dir_all(&skills)?;
        symlink(&source, &dest)?;
        let discovery = discovery([formula("formula", &[("skill", BundleKind::Skill, None)])]);
        let targets = targets(
            &skills,
            &[
                (HarnessId::Claude, RoutingBackend::Apm),
                (HarnessId::Codex, RoutingBackend::Apm),
                (HarnessId::Gemini, RoutingBackend::Symlink),
            ],
        );
        let options = PreflightOptions::default();
        let identity = capture_file_identity(&dest)?;
        assert!(identity.is_some());
        for broken in [false, true] {
            if broken {
                fs::remove_dir(&source)?;
            }
            let report = run_preflight(&paths, &discovery, &targets, None, &options)?;
            assert!(!report.blocked);
            assert_eq!(report.dest_checks.len(), 3);
            assert_eq!(
                report
                    .dest_checks
                    .iter()
                    .map(|check| check.requires_homebrew_symlink_cleanup)
                    .collect::<Vec<_>>(),
                [true, true, false]
            );
            assert_eq!(
                report.homebrew_symlinks_to_remove,
                [(dest.clone(), identity)]
            );
            assert_eq!(report.diagnostics.len(), usize::from(broken));
            if broken {
                assert_eq!(report.diagnostics[0].code, DiagnosticCode::BrokenSymlink);
                assert_eq!(report.diagnostics[0].severity, Severity::Warning);
            }
            assert_eq!(capture_file_identity(&dest)?, identity);
        }
        Ok(())
    }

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
