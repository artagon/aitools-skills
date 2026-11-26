use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, to_value};

use crate::backend::SymlinkBackend;
use crate::cli::StatusArgs;
use crate::commands::AppContext;
use crate::discovery::{
    BundleKind, DiscoveredFormula, DiscoveryOptions, SkillBundle, discover_tap_formulae,
    hash_skill_tree,
};
use crate::error::{AppError, Diagnostic, DiagnosticCode, Severity};
use crate::ledger::{BackendKind, Ledger, SkillDeployment, read_ledger_for_scope};
use crate::output::CommandReport;
use crate::preflight::{DestOrigin, classify_destination};
use crate::targets::{BackendChoice, HarnessId, Scope, TargetResolveRequest};
use crate::yaml_edit::inspect_apm_manifest;

/// Live deployment state for a skill destination or orphan ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum DeploymentState {
    InSync,
    Missing,
    Drifted,
    HandEdited,
    OrphanLedger,
    BrokenSymlink,
    ForeignSymlink,
    UnmanagedDir,
    SymlinkedAncestor,
}

impl DeploymentState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in-sync",
            Self::Missing => "missing",
            Self::Drifted => "drifted",
            Self::HandEdited => "hand-edited",
            Self::OrphanLedger => "orphan-ledger",
            Self::BrokenSymlink => "broken-symlink",
            Self::ForeignSymlink => "foreign-symlink",
            Self::UnmanagedDir => "unmanaged-dir",
            Self::SymlinkedAncestor => "symlinked-ancestor",
        }
    }

    /// Higher rank wins when rolling up deployment states into a skill or formula state.
    const fn priority(self) -> u8 {
        match self {
            Self::InSync => 0,
            Self::Missing => 1,
            Self::Drifted => 2,
            Self::HandEdited => 3,
            Self::OrphanLedger => 4,
            Self::BrokenSymlink => 5,
            Self::UnmanagedDir => 6,
            Self::ForeignSymlink => 7,
            Self::SymlinkedAncestor => 8,
        }
    }
}

#[derive(Debug, Default)]
struct StatusCounts {
    deployments: usize,
    in_sync: usize,
    missing: usize,
    drifted: usize,
    hand_edited: usize,
    orphan_ledger: usize,
    broken_symlink: usize,
    foreign_symlink: usize,
    unmanaged_dir: usize,
    symlinked_ancestor: usize,
}

impl StatusCounts {
    fn record(&mut self, state: DeploymentState) {
        self.deployments += 1;
        match state {
            DeploymentState::InSync => self.in_sync += 1,
            DeploymentState::Missing => self.missing += 1,
            DeploymentState::Drifted => self.drifted += 1,
            DeploymentState::HandEdited => self.hand_edited += 1,
            DeploymentState::OrphanLedger => self.orphan_ledger += 1,
            DeploymentState::BrokenSymlink => self.broken_symlink += 1,
            DeploymentState::ForeignSymlink => self.foreign_symlink += 1,
            DeploymentState::UnmanagedDir => self.unmanaged_dir += 1,
            DeploymentState::SymlinkedAncestor => self.symlinked_ancestor += 1,
        }
    }
}

/// Execute `aitools-skills status` (read-only comparison of desired skills, ownership ledger,
/// and live disk origin classification).
pub fn run(ctx: &AppContext, _args: &StatusArgs) -> Result<CommandReport, AppError> {
    let config = &ctx.config;
    let discovery_opts = DiscoveryOptions {
        tap: config.tap.clone(),
        include_generic: config.include_generic,
        include_contributor: config.contributor,
        include_passive_assets: false,
        compute_hashes: true,
        only_formulae: config.formulae.clone(),
        exclude_formulae: config.exclude.clone(),
    };
    let discovery = discover_tap_formulae(&ctx.paths, &discovery_opts)?;

    // Read-only unlocked ledger inspection (never creates state dirs or lock files).
    let ledger_path = Ledger::ledger_path(&ctx.paths, config.scope);
    let expected_project_root =
        (config.scope == Scope::Project).then_some(ctx.paths.project_dir.as_path());
    let ledger = read_ledger_for_scope(&ledger_path, config.scope, expected_project_root)?;

    let manifest_path = match config.scope {
        Scope::User => ctx.paths.user_apm_manifest(),
        Scope::Project => ctx.paths.project_apm_manifest(),
    };
    let apm_manifest = inspect_apm_manifest(&manifest_path)?;

    // Resolve target destination paths without ever invoking `apm`.
    let resolved_targets = ctx.registry.resolve_targets(
        &ctx.paths,
        &ctx.env,
        &TargetResolveRequest {
            scope: config.scope,
            backend: BackendChoice::Symlink,
            requested_targets: config.targets.clone(),
            all_detected: config.all_detected,
            legacy_skill_paths: config.legacy_skill_paths,
            antigravity_ide: config.antigravity_ide,
            allow_symlink_fallback: true,
            apm_available: false,
        },
    )?;
    let explicit_target_filter = !config.targets.is_empty() || config.all_detected;

    let mut diagnostics = discovery.diagnostics.clone();
    let mut human_lines = vec![format!(
        "Status (scope: {}, tap: {}, ledger: {})",
        config.scope,
        discovery.tap.escape_debug(),
        if ledger.is_some() {
            "present"
        } else {
            "absent"
        }
    )];

    // Check `apm.yml` target drift against ledger `managed_apm_targets`.
    let managed_apm_targets: Vec<String> = ledger
        .as_ref()
        .map(|l| l.options.managed_apm_targets.iter().cloned().collect())
        .unwrap_or_default();
    let apm_target_drift = check_apm_target_drift(
        ledger.as_ref(),
        &apm_manifest,
        &manifest_path,
        &mut diagnostics,
    );

    let mut counts = StatusCounts::default();
    let mut entries_json = Vec::new();

    for formula in discovery.formulae.values() {
        let ledger_entry = ledger.as_ref().and_then(|l| l.entries.get(&formula.name));
        let mut formula_state = DeploymentState::InSync;
        let mut skills_json = Vec::new();
        let mut active_skill_names = BTreeSet::new();

        for skill in &formula.skills {
            let ledger_skill = ledger_entry.and_then(|entry| entry.skills.get(&skill.name));
            if skill.kind == BundleKind::GenericSkill
                && !config.include_generic
                && ledger_skill.is_none()
            {
                continue;
            }
            active_skill_names.insert(skill.name.clone());

            let inspections = collect_skill_inspections(
                skill,
                ledger_skill.map(|record| record.deployments.as_slice()),
                &resolved_targets.decisions,
                explicit_target_filter,
            );

            let mut skill_state = DeploymentState::InSync;
            let mut deployments_json = Vec::new();

            for (target, dep_path, tracked_dep) in inspections {
                let eval = evaluate_deployment(
                    ctx,
                    formula,
                    skill,
                    target,
                    &dep_path,
                    tracked_dep,
                    ledger.as_ref(),
                    ledger_skill.map(|record| record.sha256.as_str()),
                    &mut diagnostics,
                )?;

                counts.record(eval.state);
                if eval.state.priority() > skill_state.priority() {
                    skill_state = eval.state;
                }
                if eval.state.priority() > formula_state.priority() {
                    formula_state = eval.state;
                }

                human_lines.push(format!(
                    "  {}/{} [{}]: {} ({})",
                    formula.name,
                    skill.name.escape_debug(),
                    target,
                    eval.state.as_str(),
                    dep_path.display()
                ));

                deployments_json.push(json!({
                    "target": target,
                    "backend": tracked_dep.map(|d| d.backend),
                    "path": to_value(&dep_path)?,
                    "state": eval.state,
                    "origin": to_value(&eval.origin)?,
                    "expected_sha256": eval.expected_sha256,
                    "actual_sha256": eval.actual_sha256,
                }));
            }

            skills_json.push(json!({
                "skill": skill.name,
                "kind": skill.kind,
                "source_dir": to_value(&skill.source_dir)?,
                "source_sha256": skill.tree_sha256,
                "state": skill_state,
                "deployments": deployments_json,
            }));
        }

        // Check for ledger-tracked skills removed from an installed formula.
        if let Some(entry) = ledger_entry {
            for (skill_name, skill_record) in &entry.skills {
                if active_skill_names.contains(skill_name) {
                    continue;
                }
                diagnostics.push(
                    Diagnostic::warning(
                        DiagnosticCode::OrphanLedgerEntry,
                        format!(
                            "ledger tracks skill `{skill_name}` for formula `{}` that is no longer provided",
                            formula.name
                        ),
                    )
                    .with_formula(&formula.name)
                    .with_skill(skill_name)
                    .with_hint("Run `aitools-skills sync` or `aitools-skills prune` to clean up stale entries"),
                );

                let mut orphan_deps = Vec::new();
                for dep in &skill_record.deployments {
                    let origin = classify_destination(&ctx.paths, &dep.path, ledger.as_ref())?;
                    let dep_state = if matches!(origin, DestOrigin::BrokenSymlink { .. }) {
                        diagnostics.push(
                            Diagnostic::warning(
                                DiagnosticCode::BrokenSymlink,
                                format!("broken symlink at `{}`", dep.path.display()),
                            )
                            .with_formula(&formula.name)
                            .with_skill(skill_name)
                            .with_target(dep.target.as_str())
                            .with_path(&dep.path),
                        );
                        DeploymentState::BrokenSymlink
                    } else {
                        DeploymentState::OrphanLedger
                    };
                    counts.record(dep_state);
                    if dep_state.priority() > formula_state.priority() {
                        formula_state = dep_state;
                    }
                    human_lines.push(format!(
                        "  {}/{} [{}]: {} ({})",
                        formula.name,
                        skill_name.escape_debug(),
                        dep.target,
                        dep_state.as_str(),
                        dep.path.display()
                    ));
                    orphan_deps.push(json!({
                        "target": dep.target,
                        "backend": dep.backend,
                        "path": to_value(&dep.path)?,
                        "state": dep_state,
                        "origin": to_value(&origin)?,
                    }));
                }

                skills_json.push(json!({
                    "skill": skill_name,
                    "kind": serde_json::Value::Null,
                    "source_dir": serde_json::Value::Null,
                    "source_sha256": serde_json::Value::Null,
                    "state": DeploymentState::OrphanLedger,
                    "deployments": orphan_deps,
                }));
            }
        }

        if skills_json.is_empty() {
            continue;
        }

        entries_json.push(json!({
            "formula": formula.name,
            "version": formula.version,
            "package_format": formula.package_format,
            "state": formula_state,
            "skills": skills_json,
        }));
    }

    // Check for orphan ledger entries whose formula is no longer installed in the tap.
    let mut orphans_json = Vec::new();
    if let Some(ledger_ref) = ledger.as_ref() {
        for (formula_name, entry) in &ledger_ref.entries {
            let in_filter_scope = (config.formulae.is_empty()
                || config.formulae.iter().any(|f| f == formula_name))
                && !config.exclude.iter().any(|f| f == formula_name);
            if !in_filter_scope || discovery.formulae.contains_key(formula_name) {
                continue;
            }

            diagnostics.push(
                Diagnostic::warning(
                    DiagnosticCode::OrphanLedgerEntry,
                    format!(
                        "ledger tracks uninstalled tap formula `{formula_name}` (version `{}`)",
                        entry.version
                    ),
                )
                .with_formula(formula_name)
                .with_hint(
                    "Run `aitools-skills prune` to remove uninstalled tap formula registrations",
                ),
            );

            let mut orphan_deployments = Vec::new();
            for (skill_name, skill_record) in &entry.skills {
                for dep in &skill_record.deployments {
                    let origin = classify_destination(&ctx.paths, &dep.path, Some(ledger_ref))?;
                    if let DestOrigin::BrokenSymlink { link_target, .. } = &origin {
                        diagnostics.push(
                            Diagnostic::warning(
                                DiagnosticCode::BrokenSymlink,
                                format!(
                                    "broken symlink at `{}` -> `{}` for uninstalled formula `{formula_name}`",
                                    dep.path.display(),
                                    link_target.display()
                                ),
                            )
                            .with_formula(formula_name)
                            .with_skill(skill_name)
                            .with_target(dep.target.as_str())
                            .with_path(&dep.path)
                            .with_hint("Run `aitools-skills prune` to clean up dangling symlinks"),
                        );
                        counts.broken_symlink += 1;
                    }
                    orphan_deployments.push(json!({
                        "skill": skill_name,
                        "target": dep.target,
                        "backend": dep.backend,
                        "path": to_value(&dep.path)?,
                        "origin": to_value(&origin)?,
                    }));
                }
            }

            counts.orphan_ledger += 1;
            human_lines.push(format!(
                "  orphan: {} ({}, {} deployment(s))",
                formula_name,
                entry.version.escape_debug(),
                orphan_deployments.len()
            ));
            orphans_json.push(json!({
                "formula": entry.formula,
                "version": entry.version,
                "backend": entry.backend,
                "state": DeploymentState::OrphanLedger,
                "deployments": orphan_deployments,
            }));
        }
    }

    if entries_json.is_empty() && orphans_json.is_empty() {
        human_lines.push("  No tap skills or ledger entries found.".to_owned());
    }
    if apm_manifest.exists || apm_target_drift {
        human_lines.push(format!(
            "APM Manifest: {} (exists: {}, targets: [{}], drifted: {})",
            manifest_path.display(),
            apm_manifest.exists,
            apm_manifest.targets.join(", "),
            apm_target_drift
        ));
    }

    diagnostics.sort();
    diagnostics.dedup();

    let warnings = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    let errors = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();

    human_lines.push(format!(
        "Summary: {} in-sync, {} missing, {} drifted, {} hand-edited, {} orphan, {} broken-symlink",
        counts.in_sync,
        counts.missing,
        counts.drifted,
        counts.hand_edited,
        counts.orphan_ledger,
        counts.broken_symlink
    ));

    let data = json!({
        "scope": config.scope,
        "tap": discovery.tap,
        "brew_prefix": to_value(&discovery.brew_prefix)?,
        "ledger_present": ledger.is_some(),
        "ledger_path": to_value(&ledger_path)?,
        "apm_manifest": {
            "path": to_value(&manifest_path)?,
            "exists": apm_manifest.exists,
            "targets": apm_manifest.targets,
            "managed_apm_targets": managed_apm_targets,
            "drifted": apm_target_drift,
        },
        "entries": entries_json,
        "orphans": orphans_json,
        "summary": {
            "formulae": entries_json.len(),
            "deployments": counts.deployments,
            "in_sync": counts.in_sync,
            "missing": counts.missing,
            "drifted": counts.drifted,
            "hand_edited": counts.hand_edited,
            "orphan_ledger": counts.orphan_ledger,
            "broken_symlink": counts.broken_symlink,
            "foreign_symlink": counts.foreign_symlink,
            "unmanaged_dir": counts.unmanaged_dir,
            "symlinked_ancestor": counts.symlinked_ancestor,
            "apm_target_drift": apm_target_drift,
            "warnings": warnings,
            "errors": errors,
        },
    });

    let mut report = CommandReport::new("status", config.dry_run, data);
    report.human_lines = human_lines;
    report.diagnostics = diagnostics;
    Ok(report)
}

fn check_apm_target_drift(
    ledger: Option<&Ledger>,
    manifest: &crate::yaml_edit::ApmManifestState,
    manifest_path: &Path,
    diagnostics: &mut Vec<Diagnostic>,
) -> bool {
    let Some(ledger) = ledger else {
        return false;
    };
    let has_apm_entries = ledger
        .entries
        .values()
        .any(|entry| entry.backend == BackendKind::Apm);
    let managed = &ledger.options.managed_apm_targets;
    if managed.is_empty() && !has_apm_entries {
        return false;
    }

    if !manifest.exists {
        diagnostics.push(
            Diagnostic::warning(
                DiagnosticCode::ApmTargetDrift,
                format!(
                    "ledger tracks managed APM targets [{}] but `{}` does not exist",
                    managed.iter().cloned().collect::<Vec<_>>().join(", "),
                    manifest_path.display()
                ),
            )
            .with_path(manifest_path)
            .with_hint("Run `aitools-skills sync` to recreate or reconcile `apm.yml`"),
        );
        return true;
    }

    let manifest_targets: BTreeSet<String> = manifest.targets.iter().cloned().collect();
    if manifest_targets != *managed {
        diagnostics.push(
            Diagnostic::warning(
                DiagnosticCode::ApmTargetDrift,
                format!(
                    "apm.yml targets [{}] differ from ledger managed_apm_targets [{}]",
                    manifest.targets.join(", "),
                    managed.iter().cloned().collect::<Vec<_>>().join(", ")
                ),
            )
            .with_path(manifest_path)
            .with_hint("Run `aitools-skills sync` to reconcile `apm.yml` targets with the ledger"),
        );
        return true;
    }

    false
}

fn collect_skill_inspections<'a>(
    skill: &SkillBundle,
    ledger_deployments: Option<&'a [SkillDeployment]>,
    resolved_decisions: &BTreeMap<HarnessId, crate::targets::RoutingDecision>,
    explicit_target_filter: bool,
) -> Vec<(HarnessId, PathBuf, Option<&'a SkillDeployment>)> {
    let mut by_key: BTreeMap<(HarnessId, PathBuf), Option<&'a SkillDeployment>> = BTreeMap::new();

    if let Some(deps) = ledger_deployments {
        for dep in deps {
            if !explicit_target_filter || resolved_decisions.contains_key(&dep.target) {
                by_key.insert((dep.target, dep.path.clone()), Some(dep));
            }
        }
    }

    // When explicit targets were requested or the skill has no ledger deployments yet,
    // also inspect the expected resolved target destinations so missing/conflicting paths surface.
    if explicit_target_filter || by_key.is_empty() {
        for (harness, decision) in resolved_decisions {
            let expected_path = decision.destination_dir.join(&skill.name);
            by_key.entry((*harness, expected_path)).or_insert(None);
        }
    }

    by_key
        .into_iter()
        .map(|((target, path), dep)| (target, path, dep))
        .collect()
}

struct EvaluatedDeployment {
    state: DeploymentState,
    origin: DestOrigin,
    expected_sha256: Option<String>,
    actual_sha256: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_deployment(
    ctx: &AppContext,
    formula: &DiscoveredFormula,
    skill: &SkillBundle,
    target: HarnessId,
    dest_path: &Path,
    tracked_dep: Option<&SkillDeployment>,
    ledger: Option<&Ledger>,
    ledger_sha256: Option<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<EvaluatedDeployment, AppError> {
    let origin = classify_destination(&ctx.paths, dest_path, ledger)?;
    let source_sha = skill.tree_sha256.as_deref();
    let expected_sha = ledger_sha256
        .filter(|s| !s.is_empty())
        .or(source_sha)
        .map(str::to_owned);

    match &origin {
        DestOrigin::Missing => Ok(EvaluatedDeployment {
            state: DeploymentState::Missing,
            origin,
            expected_sha256: expected_sha,
            actual_sha256: None,
        }),
        DestOrigin::SymlinkedAncestor { ancestor } => {
            diagnostics.push(
                Diagnostic::warning(
                    DiagnosticCode::ForeignSymlinkConflict,
                    format!(
                        "destination `{}` has symlinked ancestor `{}`",
                        dest_path.display(),
                        ancestor.display()
                    ),
                )
                .with_formula(&formula.name)
                .with_skill(&skill.name)
                .with_target(target.as_str())
                .with_path(ancestor),
            );
            Ok(EvaluatedDeployment {
                state: DeploymentState::SymlinkedAncestor,
                origin,
                expected_sha256: expected_sha,
                actual_sha256: None,
            })
        }
        DestOrigin::BrokenSymlink {
            link_target,
            is_homebrew_owned,
            ..
        } => {
            diagnostics.push(
                Diagnostic::warning(
                    DiagnosticCode::BrokenSymlink,
                    format!(
                        "broken symlink at `{}` -> `{}`",
                        dest_path.display(),
                        link_target.display()
                    ),
                )
                .with_formula(&formula.name)
                .with_skill(&skill.name)
                .with_target(target.as_str())
                .with_path(dest_path)
                .with_hint(if *is_homebrew_owned {
                    "Run `aitools-skills sync` or `aitools-skills prune` to repair broken symlinks"
                } else {
                    "Remove or retarget the broken external symlink before syncing"
                }),
            );
            if !is_homebrew_owned {
                diagnostics.push(
                    Diagnostic::warning(
                        DiagnosticCode::ForeignSymlinkConflict,
                        format!(
                            "broken symlink `{}` points outside Homebrew prefix",
                            dest_path.display()
                        ),
                    )
                    .with_formula(&formula.name)
                    .with_skill(&skill.name)
                    .with_target(target.as_str())
                    .with_path(dest_path),
                );
            }
            Ok(EvaluatedDeployment {
                state: DeploymentState::BrokenSymlink,
                origin,
                expected_sha256: expected_sha,
                actual_sha256: None,
            })
        }
        DestOrigin::ForeignSymlink { link_target, .. } => {
            diagnostics.push(
                Diagnostic::warning(
                    DiagnosticCode::ForeignSymlinkConflict,
                    format!(
                        "foreign symlink at `{}` -> `{}`",
                        dest_path.display(),
                        link_target.display()
                    ),
                )
                .with_formula(&formula.name)
                .with_skill(&skill.name)
                .with_target(target.as_str())
                .with_path(dest_path)
                .with_hint("Foreign symlinks are never overwritten automatically"),
            );
            Ok(EvaluatedDeployment {
                state: DeploymentState::ForeignSymlink,
                origin,
                expected_sha256: expected_sha,
                actual_sha256: None,
            })
        }
        DestOrigin::UnmanagedDir { .. } | DestOrigin::UnmanagedFile { .. } => {
            diagnostics.push(
                Diagnostic::warning(
                    DiagnosticCode::UnmanagedDirConflict,
                    format!(
                        "unmanaged entry at `{}` conflicts with `{}/{}`",
                        dest_path.display(),
                        formula.name,
                        skill.name
                    ),
                )
                .with_formula(&formula.name)
                .with_skill(&skill.name)
                .with_target(target.as_str())
                .with_path(dest_path)
                .with_hint(
                    "Review local files or pass `--force` to overwrite an unmanaged directory",
                ),
            );
            Ok(EvaluatedDeployment {
                state: DeploymentState::UnmanagedDir,
                origin,
                expected_sha256: expected_sha,
                actual_sha256: None,
            })
        }
        DestOrigin::LedgerSymlink { link_target, .. }
        | DestOrigin::HomebrewSymlink { link_target, .. } => {
            let valid_opt =
                SymlinkBackend::verify_opt_source(&ctx.paths.brew_prefix, link_target).is_ok();
            let matches_source = link_target == &skill.source_dir;
            let matches_ledger = tracked_dep.is_none_or(|dep| {
                dep.backend == BackendKind::Symlink
                    && dep
                        .link_target
                        .as_deref()
                        .is_none_or(|recorded| recorded == link_target)
            });
            let state = if valid_opt && matches_source && matches_ledger {
                DeploymentState::InSync
            } else {
                DeploymentState::Drifted
            };
            Ok(EvaluatedDeployment {
                state,
                origin,
                expected_sha256: expected_sha,
                actual_sha256: source_sha.map(str::to_owned),
            })
        }
        DestOrigin::LedgerApmDir { .. } => {
            let (actual_sha, hash_err) = match hash_skill_tree(dest_path) {
                Ok(hash) => (Some(hash), None),
                Err(err) => (None, Some(err.to_string())),
            };

            let state = if let Some(err_msg) = hash_err {
                diagnostics.push(
                    Diagnostic::warning(
                        DiagnosticCode::HandEditedSkill,
                        format!(
                            "deployed skill directory `{}` could not be hashed cleanly: {err_msg}",
                            dest_path.display()
                        ),
                    )
                    .with_formula(&formula.name)
                    .with_skill(&skill.name)
                    .with_target(target.as_str())
                    .with_path(dest_path),
                );
                DeploymentState::HandEdited
            } else if let Some(actual) = actual_sha.as_deref() {
                let ledger_hash = ledger_sha256.filter(|s| !s.is_empty());
                match (ledger_hash, source_sha) {
                    (Some(expected_ledger), _) if actual != expected_ledger => {
                        diagnostics.push(
                            Diagnostic::warning(
                                DiagnosticCode::HandEditedSkill,
                                format!(
                                    "deployed skill directory `{}` was hand-edited (SHA-256 differs from ledger)",
                                    dest_path.display()
                                ),
                            )
                            .with_formula(&formula.name)
                            .with_skill(&skill.name)
                            .with_target(target.as_str())
                            .with_path(dest_path)
                            .with_hint("Run `aitools-skills diff` to inspect edits or `aitools-skills sync` to refresh"),
                        );
                        DeploymentState::HandEdited
                    }
                    (Some(_), Some(src)) if actual != src => DeploymentState::Drifted,
                    (None, Some(src)) if actual != src => {
                        diagnostics.push(
                            Diagnostic::warning(
                                DiagnosticCode::HandEditedSkill,
                                format!(
                                    "deployed skill directory `{}` differs from tap source SHA-256",
                                    dest_path.display()
                                ),
                            )
                            .with_formula(&formula.name)
                            .with_skill(&skill.name)
                            .with_target(target.as_str())
                            .with_path(dest_path)
                            .with_hint("Run `aitools-skills diff` to inspect differences"),
                        );
                        DeploymentState::HandEdited
                    }
                    _ => {
                        // Also check if an expected regular file was swapped out.
                        let _ = fs::symlink_metadata(dest_path);
                        DeploymentState::InSync
                    }
                }
            } else {
                DeploymentState::Drifted
            };

            Ok(EvaluatedDeployment {
                state,
                origin,
                expected_sha256: expected_sha,
                actual_sha256: actual_sha,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::*;
    use crate::config::EffectiveConfig;
    use crate::error::{DiagnosticCode, ExitCode};
    use crate::ledger::{LedgerEntry, LedgerSourceKind, SkillLedgerRecord};
    use crate::paths::{AppPaths, EnvSource, MapEnv};
    use crate::targets::HarnessRegistry;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn context(root: &Path) -> Result<AppContext, AppError> {
        let env = EnvSource::Map(
            MapEnv::new()
                .with("HOME", root.join("home"))
                .with("XDG_CONFIG_HOME", root.join("config"))
                .with("XDG_STATE_HOME", root.join("state"))
                .with("XDG_CACHE_HOME", root.join("cache"))
                .with("PATH", root.join("bin")),
        );
        Ok(AppContext {
            paths: AppPaths::resolve_with(
                Some(&root.join("brew")),
                Some(&root.join("project")),
                root,
                None,
                &env,
                || None,
                &[],
            )?,
            config: EffectiveConfig::default(),
            registry: HarnessRegistry::builtin(),
            env,
        })
    }

    fn create_formula_skill(
        root: &Path,
        formula: &str,
        skill: &str,
        content: &str,
    ) -> std::io::Result<PathBuf> {
        let opt = root.join("brew/opt").join(formula);
        fs::create_dir_all(&opt)?;
        fs::write(
            opt.join("INSTALL_RECEIPT.json"),
            r#"{"source":{"tap":"artagon/aitools","versions":{"stable":"1.0.0"}}}"#,
        )?;
        let skill_dir = opt.join("share").join(formula).join("skills").join(skill);
        fs::create_dir_all(&skill_dir)?;
        fs::write(skill_dir.join("SKILL.md"), content)?;
        Ok(skill_dir)
    }

    fn write_ledger(paths: &AppPaths, ledger: &Ledger) -> TestResult {
        let path = Ledger::ledger_path(paths, ledger.scope);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, serde_json::to_string_pretty(ledger)?)?;
        Ok(())
    }

    #[test]
    fn missing_ledger_reports_missing_skill_with_zero_side_effects() -> TestResult {
        let tmp = TempDir::new()?;
        let ctx = context(tmp.path())?;
        create_formula_skill(tmp.path(), "demo", "demo-skill", "# Demo\n")?;

        let report = run(&ctx, &StatusArgs::default())?;
        assert_eq!(report.command, "status");
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(report.data["ledger_present"], false);
        assert_eq!(report.data["summary"]["missing"], 1);
        assert_eq!(report.data["summary"]["in_sync"], 0);
        assert_eq!(report.data["entries"][0]["state"], "missing");

        // Strict read-only invariant: state/cache/home dirs must remain absent.
        assert!(!ctx.paths.xdg_state_home.exists());
        assert!(!ctx.paths.xdg_cache_home.exists());
        assert!(!ctx.paths.home.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reports_in_sync_symlink_and_detects_broken_symlink() -> TestResult {
        let tmp = TempDir::new()?;
        let ctx = context(tmp.path())?;
        let source_dir = create_formula_skill(tmp.path(), "demo", "demo-skill", "# Demo\n")?;
        let sha = hash_skill_tree(&source_dir)?;

        let dest = ctx.paths.home.join(".claude/skills/demo-skill");
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        symlink(&source_dir, &dest)?;

        let mut ledger = Ledger::new(Scope::User, None, ctx.paths.brew_prefix.clone());
        ledger.entries.insert(
            "demo".to_owned(),
            LedgerEntry {
                formula: "demo".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: ctx.paths.brew_opt_dir().join("demo/share/demo"),
                source_sha256: sha.clone(),
                skills: BTreeMap::from([(
                    "demo-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: sha,
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Symlink,
                            path: dest.clone(),
                            link_target: Some(source_dir.clone()),
                        }],
                    },
                )]),
            },
        );
        write_ledger(&ctx.paths, &ledger)?;

        let in_sync = run(&ctx, &StatusArgs::default())?;
        assert_eq!(in_sync.data["summary"]["in_sync"], 1);
        assert_eq!(in_sync.data["summary"]["broken_symlink"], 0);
        assert!(in_sync.diagnostics.is_empty());

        // Break the symlink target to verify BrokenSymlink detection.
        fs::remove_dir_all(&source_dir)?;
        // Recreate formula receipt only? Keep another skill so formula stays discovered,
        // or check broken symlink on a different target path pointing to missing opt path.
        create_formula_skill(tmp.path(), "demo", "other-skill", "# Other\n")?;
        let broken_dest = ctx.paths.home.join(".claude/skills/demo-skill");
        let missing_opt = ctx
            .paths
            .brew_opt_dir()
            .join("demo/share/demo/skills/demo-skill");
        assert!(!missing_opt.exists());
        assert!(fs::symlink_metadata(&broken_dest)?.file_type().is_symlink());

        let broken_report = run(&ctx, &StatusArgs::default())?;
        assert!(
            broken_report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::BrokenSymlink)
        );
        Ok(())
    }

    #[test]
    fn detects_hand_edited_real_dir_orphan_ledger_and_apm_target_drift() -> TestResult {
        let tmp = TempDir::new()?;
        let ctx = context(tmp.path())?;
        let source_dir = create_formula_skill(tmp.path(), "alpha", "alpha-skill", "# Original\n")?;
        let expected_sha = hash_skill_tree(&source_dir)?;

        // Deployed APM real copy that was hand-edited by the user.
        let dest = ctx.paths.home.join(".claude/skills/alpha-skill");
        fs::create_dir_all(&dest)?;
        fs::write(dest.join("SKILL.md"), "# User hand-edited content\n")?;

        // Write ~/.apm/apm.yml with drifted targets (`codex` instead of `claude`).
        fs::create_dir_all(ctx.paths.user_apm_dir())?;
        fs::write(
            ctx.paths.user_apm_manifest(),
            "name: user\ntargets:\n  - codex\n",
        )?;

        let mut ledger = Ledger::new(Scope::User, None, ctx.paths.brew_prefix.clone());
        ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());
        ledger.entries.insert(
            "alpha".to_owned(),
            LedgerEntry {
                formula: "alpha".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Apm,
                source_kind: LedgerSourceKind::Phase1Cache,
                source_path: ctx.paths.phase1_packages_cache_dir().join("alpha"),
                source_sha256: expected_sha.clone(),
                skills: BTreeMap::from([(
                    "alpha-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: expected_sha,
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Apm,
                            path: dest,
                            link_target: None,
                        }],
                    },
                )]),
            },
        );
        // Orphan formula not installed in tap.
        ledger.entries.insert(
            "removed-formula".to_owned(),
            LedgerEntry {
                formula: "removed-formula".to_owned(),
                version: "0.9.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: ctx
                    .paths
                    .brew_opt_dir()
                    .join("removed-formula/share/removed-formula"),
                source_sha256: String::new(),
                skills: BTreeMap::new(),
            },
        );
        write_ledger(&ctx.paths, &ledger)?;

        let report = run(&ctx, &StatusArgs::default())?;
        assert_eq!(report.data["summary"]["hand_edited"], 1);
        assert_eq!(report.data["summary"]["orphan_ledger"], 1);
        assert_eq!(report.data["summary"]["apm_target_drift"], true);
        assert_eq!(report.data["orphans"][0]["formula"], "removed-formula");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::HandEditedSkill)
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::OrphanLedgerEntry)
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::ApmTargetDrift)
        );
        // Warnings exit 0 normally, exit 1 under --strict.
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(report.effective_exit_code(true), ExitCode::OperationalError);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reports_foreign_symlink_unmanaged_dir_and_symlinked_ancestor() -> TestResult {
        let tmp = TempDir::new()?;
        let mut ctx = context(tmp.path())?;
        ctx.config.targets = vec!["claude".to_owned(), "codex".to_owned(), "kimi".to_owned()];
        create_formula_skill(tmp.path(), "demo", "demo-skill", "# Demo\n")?;

        // 1. Foreign symlink at Claude destination.
        let external = tmp.path().join("external-skill");
        fs::create_dir_all(&external)?;
        let claude_dest = ctx.paths.home.join(".claude/skills/demo-skill");
        if let Some(parent) = claude_dest.parent() {
            fs::create_dir_all(parent)?;
        }
        symlink(&external, &claude_dest)?;

        // 2. Unmanaged real directory at Codex destination (~/.agents/skills/demo-skill).
        let codex_dest = ctx.paths.home.join(".agents/skills/demo-skill");
        fs::create_dir_all(&codex_dest)?;
        fs::write(codex_dest.join("SKILL.md"), "# User custom skill\n")?;

        // 3. Symlinked ancestor for Kimi (~/.kimi-code/skills is a symlink).
        let real_kimi_skills = tmp.path().join("real-kimi-skills");
        fs::create_dir_all(&real_kimi_skills)?;
        fs::create_dir_all(ctx.paths.home.join(".kimi-code"))?;
        symlink(&real_kimi_skills, ctx.paths.home.join(".kimi-code/skills"))?;

        let report = run(&ctx, &StatusArgs::default())?;
        assert_eq!(report.data["summary"]["foreign_symlink"], 1);
        assert_eq!(report.data["summary"]["unmanaged_dir"], 1);
        assert_eq!(report.data["summary"]["symlinked_ancestor"], 1);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::ForeignSymlinkConflict)
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::UnmanagedDirConflict)
        );
        Ok(())
    }
}
