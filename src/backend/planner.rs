use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::backend::{ActionPhase, ExecutionPlan, PlanSummary, SyncAction};
use crate::config::EffectiveConfig;
use crate::discovery::{
    DiscoveredFormula, DiscoveryResult, PackageFormat, ReceiptTap, SkillBundle,
    read_install_receipt, receipt_tap,
};
use crate::error::{AppError, Diagnostic, DiagnosticCode, Severity};
use crate::ledger::{
    BackendKind, LEDGER_SCHEMA_VERSION, Ledger, LedgerEntry, LedgerOptions, LedgerSourceKind,
    SkillDeployment, SkillLedgerRecord,
};
use crate::paths::AppPaths;
use crate::preflight::{
    DestOrigin, FileIdentity, PreflightReport, capture_file_identity, classify_destination,
    resolve_with_missing_suffix,
};
use crate::targets::{HarnessId, ResolvedTargets, RoutingBackend, RoutingDecision, Scope};
use crate::yaml_edit::{ApmManifestState, TargetUpdateMode};

/// Read-only inputs required to compute a deterministic hybrid `ExecutionPlan`.
#[derive(Debug)]
pub struct PlanInput<'a> {
    pub paths: &'a AppPaths,
    pub config: &'a EffectiveConfig,
    pub discovery: &'a DiscoveryResult,
    pub targets: &'a ResolvedTargets,
    pub preflight: &'a PreflightReport,
    pub ledger: Option<&'a Ledger>,
    pub apm_manifest: Option<&'a ApmManifestState>,
    pub target_update_override: Option<TargetUpdateMode>,
}

#[derive(Debug, Clone)]
struct DesiredSymlink {
    formula: String,
    skill: String,
    target: HarnessId,
    source_dir: PathBuf,
    destination_path: PathBuf,
}

/// Pure, write-free planner powering `--dry-run`, `diff`, `sync`, `prune`, and `uninstall`.
///
/// Guarantees:
/// - Zero filesystem mutations and zero `apm` subprocess invocations.
/// - Schedules `PruneApm` and `ReconcileApmTargets` strictly before `ApplySymlinks` on
///   `apm -> symlink` transitions (including `--legacy-skill-paths` and custom-XDG `opencode`).
/// - Handles zero-formula and zero-APM-target workloads by pruning stale APM entries and
///   skipping `apm install`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HybridPlanner;

impl HybridPlanner {
    /// Plan a full `sync` reconciliation across APM and native symlink backends.
    pub fn plan_sync(input: &PlanInput<'_>) -> Result<ExecutionPlan, AppError> {
        let mut diagnostics = Vec::new();
        diagnostics.extend(input.discovery.diagnostics.iter().cloned());
        diagnostics.extend(input.targets.diagnostics.iter().cloned());
        diagnostics.extend(input.preflight.diagnostics.iter().cloned());
        diagnostics.sort();
        diagnostics.dedup();

        let error_count = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();

        if input.preflight.blocked || error_count > 0 {
            return Err(AppError::PreflightBlocked {
                count: error_count.max(1),
                diagnostics,
            });
        }

        if let Some(ledger) = input.ledger {
            for formula_name in ledger.entries.keys() {
                if formula_in_scope(input.config, formula_name)
                    && !input.discovery.formulae.contains_key(formula_name)
                {
                    confirm_formula_uninstalled_from_tap(
                        input.paths,
                        formula_name,
                        active_tap(input.config, input.discovery),
                        "sync",
                    )?;
                }
            }
        }

        // 1. Collect winning selected skills grouped by formula name.
        let mut selected_by_formula: BTreeMap<String, Vec<&SkillBundle>> = BTreeMap::new();
        for (skill_name, formula_name) in &input.preflight.selected_skills {
            let formula = input.discovery.formulae.get(formula_name).ok_or_else(|| {
                AppError::Discovery(format!(
                    "preflight selected unknown formula `{formula_name}` for skill `{skill_name}`"
                ))
            })?;
            let bundle = formula
                .skills
                .iter()
                .find(|bundle| bundle.name == *skill_name)
                .ok_or_else(|| {
                    AppError::Discovery(format!(
                        "preflight selected unknown skill `{skill_name}` in formula `{formula_name}`"
                    ))
                })?;
            selected_by_formula
                .entry(formula_name.clone())
                .or_default()
                .push(bundle);
        }
        for bundles in selected_by_formula.values_mut() {
            bundles.sort_by(|a, b| a.name.cmp(&b.name));
        }

        let apm_decisions: Vec<&RoutingDecision> = input
            .targets
            .decisions
            .values()
            .filter(|d| d.backend == RoutingBackend::Apm)
            .collect();
        let symlink_decisions: Vec<&RoutingDecision> = input
            .targets
            .decisions
            .values()
            .filter(|d| d.backend == RoutingBackend::Symlink)
            .collect();

        // Any harness routed to `Symlink` MUST be excluded from `apm.yml` `targets:`.
        // Also unconditionally strip legacy `antigravity` from pre-0.1.1 manifests (now managed
        // via native symlinks at `~/.gemini/antigravity-cli/skills`, avoiding `unknown OpenAPM
        // target` failures and OpenAPM 0.39+ `~/.gemini/config/skills/` collisions).
        let mut symlink_routed_apm_names: BTreeSet<&'static str> = symlink_decisions
            .iter()
            .filter_map(|d| d.harness.apm_target_name())
            .collect();
        symlink_routed_apm_names.insert("antigravity");

        let manifest_path =
            resolve_manifest_path(input.paths, input.config.scope, input.apm_manifest);
        let manifest_exists = input.apm_manifest.is_some_and(|m| m.exists);
        let previous_targets: Vec<String> = input
            .apm_manifest
            .map(|m| m.targets.clone())
            .unwrap_or_default();

        // Compute effective `desired_apm_targets` BEFORE constructing APM workloads or ledger records.
        let desired_apm_targets = compute_desired_apm_targets(
            &previous_targets,
            &input.targets.apm_targets,
            input.target_update_override.as_ref(),
            &symlink_routed_apm_names,
        );
        let desired_apm_target_set: BTreeSet<&str> =
            desired_apm_targets.iter().map(String::as_str).collect();
        let effective_apm_decisions: Vec<&RoutingDecision> = apm_decisions
            .iter()
            .copied()
            .filter(|decision| {
                decision
                    .apm_target
                    .as_deref()
                    .or_else(|| decision.harness.apm_target_name())
                    .is_some_and(|name| desired_apm_target_set.contains(name))
            })
            .collect();

        let mut candidate_apm_formulae: BTreeMap<String, (LedgerSourceKind, PathBuf)> =
            BTreeMap::new();
        if !effective_apm_decisions.is_empty()
            && !input.targets.apm_targets.is_empty()
            && !desired_apm_targets.is_empty()
        {
            for (formula_name, selected_bundles) in &selected_by_formula {
                if let Some(formula) = input.discovery.formulae.get(formula_name) {
                    candidate_apm_formulae.insert(
                        formula_name.clone(),
                        apm_package_source(input.paths, formula, selected_bundles),
                    );
                }
            }
        }

        let zero_apm_workload = candidate_apm_formulae.is_empty()
            || effective_apm_decisions.is_empty()
            || input.targets.apm_targets.is_empty()
            || desired_apm_targets.is_empty();
        let desired_apm_formulae = if zero_apm_workload {
            BTreeMap::new()
        } else {
            candidate_apm_formulae
        };

        let narrowed = previous_targets
            .iter()
            .any(|target| !desired_apm_targets.contains(target));
        let reconcile_apm_manifest = manifest_exists && desired_apm_targets != previous_targets;
        if input.config.offline
            && (reconcile_apm_manifest || !zero_apm_workload)
            && let Some(manifest) = input.apm_manifest
            && !manifest.remote_apm_deps.is_empty()
        {
            let count = manifest.remote_apm_deps.len();
            let mut message =
                format!("--offline blocks APM actions with remote dependencies ({count})");
            let sections: Vec<_> = [
                "dependencies.apm",
                "devDependencies.apm",
                "dev_dependencies.apm",
            ]
            .into_iter()
            .filter(|section| {
                manifest
                    .remote_apm_deps
                    .iter()
                    .any(|dep| dep.starts_with(*section))
            })
            .collect();
            if !sections.is_empty() {
                message.push_str(" in ");
                message.push_str(&sections.join(", "));
            }
            return Err(AppError::Operational {
                command: "sync".to_owned(),
                message: message.clone(),
                diagnostics: vec![
                    Diagnostic::error(DiagnosticCode::OfflineRemoteDeps, message)
                        .with_path(&manifest.path),
                ],
            });
        }

        let mut actions = Vec::new();
        let mut summary = PlanSummary::default();

        // Phase 1: Cleanup verified Homebrew symlinks prior to `apm`.
        let mut cleanup_map = BTreeMap::new();
        for (path, identity) in &input.preflight.homebrew_symlinks_to_remove {
            cleanup_map.insert(path.clone(), *identity);
        }
        let cleanup_paths: BTreeSet<PathBuf> = cleanup_map.keys().cloned().collect();
        for (path, expected_identity) in cleanup_map {
            let expected_identity = expected_identity.ok_or_else(|| {
                AppError::Symlink(format!(
                    "refusing to plan Homebrew symlink cleanup at `{}` without verified identity",
                    path.display()
                ))
            })?;
            actions.push(SyncAction::RemoveHomebrewSymlink {
                phase: ActionPhase::CleanupHomebrewSymlinks,
                path,
                expected_identity: Some(expected_identity),
            });
            summary.planned_homebrew_symlink_cleanups += 1;
        }

        // Phase 2: Prune stale, uninstalled, migrated, or transitioned APM entries in scope.
        if let Some(prev_ledger) = input.ledger {
            for (formula_name, prev_entry) in &prev_ledger.entries {
                if prev_entry.backend != BackendKind::Apm
                    || !formula_in_scope(input.config, formula_name)
                {
                    continue;
                }
                let prune_reason = if zero_apm_workload {
                    Some("transitioned off APM backend or zero APM workload".to_owned())
                } else {
                    match desired_apm_formulae.get(formula_name) {
                        None => Some(format!(
                            "formula `{formula_name}` is no longer selected for APM"
                        )),
                        Some((_, desired_source_path))
                            if prev_entry.source_path != *desired_source_path =>
                        {
                            Some(format!(
                                "APM package source path migrated from `{}` to `{}`",
                                prev_entry.source_path.display(),
                                desired_source_path.display()
                            ))
                        }
                        Some(_) => None,
                    }
                };

                if let Some(reason) = prune_reason {
                    actions.push(SyncAction::PruneApmPackage {
                        phase: ActionPhase::PruneApm,
                        formula: prev_entry.formula.clone(),
                        source_path: prev_entry.source_path.clone(),
                        scope: input.config.scope,
                        reason,
                    });
                    summary.planned_apm_prunes += 1;
                }
            }
        }

        // Phase 3: Reconcile `apm.yml` `targets:` (and narrow APM dirs BEFORE creating symlinks).
        if reconcile_apm_manifest {
            let trigger_target_narrowing_install = narrowed && !zero_apm_workload;
            actions.push(SyncAction::ReconcileApmManifest {
                phase: ActionPhase::ReconcileApmTargets,
                manifest_path,
                previous_targets,
                desired_targets: desired_apm_targets.clone(),
                scope: input.config.scope,
                trigger_target_narrowing_install,
            });
        }

        // Phase 4: Install desired APM packages in a single call (skipped when zero_apm_workload).
        if !zero_apm_workload {
            let mut formulae = Vec::with_capacity(desired_apm_formulae.len());
            let mut package_paths = Vec::with_capacity(desired_apm_formulae.len());
            for (formula_name, (_, package_path)) in &desired_apm_formulae {
                formulae.push(formula_name.clone());
                package_paths.push(package_path.clone());
            }
            summary.planned_apm_installs = formulae.len();
            actions.push(SyncAction::InstallApmPackages {
                phase: ActionPhase::InstallApm,
                formulae,
                package_paths,
                targets: desired_apm_targets.clone(),
                scope: input.config.scope,
                initial_manifest_creation: !manifest_exists,
            });
        }

        // Compute desired symlink deployments deduplicated by destination path.
        let mut desired_symlinks: BTreeMap<PathBuf, DesiredSymlink> = BTreeMap::new();
        for (formula_name, bundles) in &selected_by_formula {
            for bundle in bundles {
                for decision in &symlink_decisions {
                    let destination_path = decision.destination_dir.join(&bundle.name);
                    desired_symlinks
                        .entry(destination_path.clone())
                        .or_insert_with(|| DesiredSymlink {
                            formula: formula_name.clone(),
                            skill: bundle.name.clone(),
                            target: decision.harness,
                            source_dir: bundle.source_dir.clone(),
                            destination_path,
                        });
                }
            }
        }

        // Phase 5: Prune stale ledger-tracked symlinks no longer desired (excluding Phase 1 cleanups).
        let mut pruned_symlink_paths = BTreeSet::new();
        if let Some(prev_ledger) = input.ledger {
            for (formula_name, prev_entry) in &prev_ledger.entries {
                if !formula_in_scope(input.config, formula_name) {
                    continue;
                }
                for (skill_name, skill_record) in &prev_entry.skills {
                    for dep in &skill_record.deployments {
                        if dep.backend != BackendKind::Symlink {
                            continue;
                        }
                        if desired_symlinks.contains_key(&dep.path)
                            || cleanup_paths.contains(&dep.path)
                        {
                            continue;
                        }
                        if pruned_symlink_paths.insert(dep.path.clone())
                            && let Some(expected_identity) = verified_prune_symlink_identity(
                                input.paths,
                                dep,
                                prev_ledger,
                                &prev_entry.formula,
                                skill_name,
                            )?
                        {
                            actions.push(SyncAction::PruneSymlink {
                                phase: ActionPhase::PruneSymlinks,
                                formula: prev_entry.formula.clone(),
                                skill: skill_name.clone(),
                                target: dep.target,
                                path: dep.path.clone(),
                                expected_identity: Some(expected_identity),
                            });
                            summary.planned_symlink_prunes += 1;
                        }
                    }
                }
            }
        }

        // Phase 6: Apply desired `opt_pkgshare` symlinks AFTER APM teardown.
        for desired in desired_symlinks.values() {
            if !cleanup_paths.contains(&desired.destination_path)
                && is_already_synced_symlink(&desired.destination_path, &desired.source_dir)
            {
                summary.unchanged += 1;
                continue;
            }
            actions.push(SyncAction::CreateOrUpdateSymlink {
                phase: ActionPhase::ApplySymlinks,
                formula: desired.formula.clone(),
                skill: desired.skill.clone(),
                target: desired.target,
                source_dir: desired.source_dir.clone(),
                destination_path: desired.destination_path.clone(),
                overwrite_unmanaged_dir: input.config.force,
            });
            summary.planned_symlink_updates += 1;
        }

        sort_actions_deterministically(&mut actions);

        // Compute post-apply `Ledger`.
        let next_ledger = build_next_sync_ledger(
            input,
            &selected_by_formula,
            &desired_apm_formulae,
            &desired_apm_targets,
            &effective_apm_decisions,
            &symlink_decisions,
            zero_apm_workload,
        );

        summary.warnings = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count();
        summary.errors = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();

        Ok(ExecutionPlan {
            scope: input.config.scope,
            backend: input.config.backend,
            brew_prefix: input.paths.brew_prefix.clone(),
            actions,
            next_ledger: Some(next_ledger),
            summary,
            diagnostics,
            zero_apm_workload,
        })
    }

    /// Plan pruning of uninstalled tap formulae and dangling tap-managed symlinks.
    pub fn plan_prune(
        paths: &AppPaths,
        config: &EffectiveConfig,
        discovery: &DiscoveryResult,
        ledger: Option<&Ledger>,
    ) -> Result<ExecutionPlan, AppError> {
        let mut diagnostics = discovery.diagnostics.clone();
        diagnostics.sort();
        diagnostics.dedup();

        let error_count = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();
        if error_count > 0 {
            return Err(AppError::PreflightBlocked {
                count: error_count,
                diagnostics,
            });
        }

        let mut actions = Vec::new();
        let mut summary = PlanSummary::default();

        let next_ledger = if let Some(prev_ledger) = ledger {
            let mut updated = prev_ledger.clone();
            updated.entries.clear();

            let mut pruned_symlink_paths = BTreeSet::new();
            for (formula_name, entry) in &prev_ledger.entries {
                if !formula_in_scope(config, formula_name) {
                    updated.entries.insert(formula_name.clone(), entry.clone());
                    summary.unchanged += 1;
                    continue;
                }

                if !discovery.formulae.contains_key(formula_name) {
                    confirm_formula_uninstalled_from_tap(
                        paths,
                        formula_name,
                        active_tap(config, discovery),
                        "prune",
                    )?;
                    diagnostics.push(
                        Diagnostic::info(
                            DiagnosticCode::OrphanLedgerEntry,
                            format!("pruning uninstalled formula `{formula_name}`"),
                        )
                        .with_formula(formula_name),
                    );
                    if entry.backend == BackendKind::Apm {
                        actions.push(SyncAction::PruneApmPackage {
                            phase: ActionPhase::PruneApm,
                            formula: entry.formula.clone(),
                            source_path: entry.source_path.clone(),
                            scope: config.scope,
                            reason: format!("formula `{formula_name}` is no longer installed"),
                        });
                        summary.planned_apm_prunes += 1;
                    }
                    for (skill_name, skill_record) in &entry.skills {
                        for dep in &skill_record.deployments {
                            if dep.backend == BackendKind::Symlink
                                && pruned_symlink_paths.insert(dep.path.clone())
                                && let Some(expected_identity) = verified_prune_symlink_identity(
                                    paths,
                                    dep,
                                    prev_ledger,
                                    &entry.formula,
                                    skill_name,
                                )?
                            {
                                actions.push(SyncAction::PruneSymlink {
                                    phase: ActionPhase::PruneSymlinks,
                                    formula: entry.formula.clone(),
                                    skill: skill_name.clone(),
                                    target: dep.target,
                                    path: dep.path.clone(),
                                    expected_identity: Some(expected_identity),
                                });
                                summary.planned_symlink_prunes += 1;
                            }
                        }
                    }
                    continue;
                }

                // Formula is still installed; prune broken/dangling symlink deployments and omit
                // already-absent symlinks from the ledger without emitting `PruneSymlink`.
                let mut retained_skills = BTreeMap::new();
                for (skill_name, skill_record) in &entry.skills {
                    let mut retained_deps = Vec::new();
                    for dep in &skill_record.deployments {
                        if dep.backend == BackendKind::Symlink && is_broken_symlink(&dep.path) {
                            if pruned_symlink_paths.insert(dep.path.clone())
                                && let Some(expected_identity) = verified_prune_symlink_identity(
                                    paths,
                                    dep,
                                    prev_ledger,
                                    &entry.formula,
                                    skill_name,
                                )?
                            {
                                actions.push(SyncAction::PruneSymlink {
                                    phase: ActionPhase::PruneSymlinks,
                                    formula: entry.formula.clone(),
                                    skill: skill_name.clone(),
                                    target: dep.target,
                                    path: dep.path.clone(),
                                    expected_identity: Some(expected_identity),
                                });
                                summary.planned_symlink_prunes += 1;
                            }
                        } else if dep.backend == BackendKind::Symlink
                            && capture_file_identity(&dep.path)?.is_none()
                        {
                            // Already absent on disk: omit from `next_ledger` without emitting a
                            // `PruneSymlink` action carrying `expected_identity: None`.
                        } else {
                            retained_deps.push(dep.clone());
                            summary.unchanged += 1;
                        }
                    }
                    if !retained_deps.is_empty() {
                        retained_skills.insert(
                            skill_name.clone(),
                            SkillLedgerRecord {
                                sha256: skill_record.sha256.clone(),
                                deployments: retained_deps,
                            },
                        );
                    }
                }

                if !retained_skills.is_empty() || entry.backend == BackendKind::Apm {
                    let mut retained_entry = entry.clone();
                    retained_entry.skills = retained_skills;
                    updated.entries.insert(formula_name.clone(), retained_entry);
                }
            }

            if updated
                .entries
                .values()
                .all(|entry| entry.backend != BackendKind::Apm)
            {
                updated.options.managed_apm_targets.clear();
            }

            Some(updated)
        } else {
            None
        };

        sort_actions_deterministically(&mut actions);
        diagnostics.sort();
        diagnostics.dedup();
        summary.warnings = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count();
        summary.errors = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();

        Ok(ExecutionPlan {
            scope: config.scope,
            backend: config.backend,
            brew_prefix: paths.brew_prefix.clone(),
            actions,
            next_ledger,
            summary,
            diagnostics,
            zero_apm_workload: true,
        })
    }

    /// Plan deregistration of named tap formulae (or `--all`) while preserving user skills.
    pub fn plan_uninstall(
        paths: &AppPaths,
        config: &EffectiveConfig,
        ledger: Option<&Ledger>,
        formulae: &[String],
        all: bool,
    ) -> Result<ExecutionPlan, AppError> {
        if !all && formulae.is_empty() {
            return Err(AppError::Usage(
                "uninstall requires at least one formula name or `--all`".to_owned(),
            ));
        }

        let requested: BTreeSet<&str> = formulae.iter().map(String::as_str).collect();
        let mut actions = Vec::new();
        let mut summary = PlanSummary::default();

        let next_ledger = if let Some(prev_ledger) = ledger {
            let mut updated = prev_ledger.clone();
            updated.entries.clear();

            let mut pruned_symlink_paths = BTreeSet::new();
            for (formula_name, entry) in &prev_ledger.entries {
                let selected = all || requested.contains(formula_name.as_str());
                if !selected {
                    updated.entries.insert(formula_name.clone(), entry.clone());
                    summary.unchanged += 1;
                    continue;
                }

                if entry.backend == BackendKind::Apm {
                    let reason = if all {
                        "uninstall --all requested".to_owned()
                    } else {
                        format!("uninstall requested for formula `{formula_name}`")
                    };
                    actions.push(SyncAction::PruneApmPackage {
                        phase: ActionPhase::PruneApm,
                        formula: entry.formula.clone(),
                        source_path: entry.source_path.clone(),
                        scope: config.scope,
                        reason,
                    });
                    summary.planned_apm_prunes += 1;
                }

                for (skill_name, skill_record) in &entry.skills {
                    for dep in &skill_record.deployments {
                        if dep.backend == BackendKind::Symlink
                            && pruned_symlink_paths.insert(dep.path.clone())
                            && let Some(expected_identity) = verified_prune_symlink_identity(
                                paths,
                                dep,
                                prev_ledger,
                                &entry.formula,
                                skill_name,
                            )?
                        {
                            actions.push(SyncAction::PruneSymlink {
                                phase: ActionPhase::PruneSymlinks,
                                formula: entry.formula.clone(),
                                skill: skill_name.clone(),
                                target: dep.target,
                                path: dep.path.clone(),
                                expected_identity: Some(expected_identity),
                            });
                            summary.planned_symlink_prunes += 1;
                        }
                    }
                }
            }

            if updated
                .entries
                .values()
                .all(|entry| entry.backend != BackendKind::Apm)
            {
                updated.options.managed_apm_targets.clear();
            }

            Some(updated)
        } else {
            None
        };

        sort_actions_deterministically(&mut actions);

        Ok(ExecutionPlan {
            scope: config.scope,
            backend: config.backend,
            brew_prefix: paths.brew_prefix.clone(),
            actions,
            next_ledger,
            summary,
            diagnostics: Vec::new(),
            zero_apm_workload: true,
        })
    }
}

fn resolve_manifest_path(
    paths: &AppPaths,
    scope: Scope,
    manifest: Option<&ApmManifestState>,
) -> PathBuf {
    if let Some(state) = manifest
        && !state.path.as_os_str().is_empty()
    {
        return state.path.clone();
    }
    match scope {
        Scope::User => paths.user_apm_manifest(),
        Scope::Project => paths.project_apm_manifest(),
    }
}

fn apm_package_source(
    paths: &AppPaths,
    formula: &DiscoveredFormula,
    selected_bundles: &[&SkillBundle],
) -> (LedgerSourceKind, PathBuf) {
    match formula.package_format {
        PackageFormat::NativeApm => {
            let pkg_dir = formula
                .apm_package_dir
                .clone()
                .unwrap_or_else(|| formula.pkgshare.join("apm").join(&formula.name));
            let selected_names: BTreeSet<&str> =
                selected_bundles.iter().map(|b| b.name.as_str()).collect();
            let has_unselected_discovered = formula
                .skills
                .iter()
                .any(|bundle| !selected_names.contains(bundle.name.as_str()));
            let has_unselected_on_disk =
                native_package_has_unselected_skills_on_disk(&pkg_dir, &selected_names);
            if has_unselected_discovered || has_unselected_on_disk {
                (
                    LedgerSourceKind::Phase1Cache,
                    paths.phase1_packages_cache_dir().join(&formula.name),
                )
            } else {
                (LedgerSourceKind::NativeApm, pkg_dir)
            }
        }
        PackageFormat::PkgshareSkills | PackageFormat::LegacyApmDir => (
            LedgerSourceKind::Phase1Cache,
            paths.phase1_packages_cache_dir().join(&formula.name),
        ),
    }
}

fn native_package_has_unselected_skills_on_disk(
    pkg_dir: &Path,
    selected_names: &BTreeSet<&str>,
) -> bool {
    let skills_dir = pkg_dir.join("skills");
    let Ok(entries) = fs::read_dir(&skills_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.join("SKILL.md").is_file() {
            continue;
        }
        match entry.file_name().to_str() {
            Some(name) if selected_names.contains(name) => {}
            _ => return true,
        }
    }
    false
}

fn formula_in_scope(config: &EffectiveConfig, formula: &str) -> bool {
    (config.formulae.is_empty() || config.formulae.iter().any(|name| name == formula))
        && !config.exclude.iter().any(|name| name == formula)
}

fn active_tap<'a>(config: &'a EffectiveConfig, discovery: &'a DiscoveryResult) -> &'a str {
    if discovery.tap.is_empty() {
        &config.tap
    } else {
        &discovery.tap
    }
}

/// Confirm positive evidence that `formula_name` is no longer installed from `active_tap`:
/// either `<brew_prefix>/opt/<formula>` does not exist on disk, OR its `INSTALL_RECEIPT.json`
/// genuinely belongs to a different tap or a non-tap local/URL formula (`source.tap: null`).
fn confirm_formula_uninstalled_from_tap(
    paths: &AppPaths,
    formula_name: &str,
    active_tap: &str,
    command: &str,
) -> Result<(), AppError> {
    let mut comps = Path::new(formula_name).components();
    let valid_name = matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none();
    if !valid_name {
        return Err(AppError::Operational {
            command: command.to_owned(),
            message: format!("refusing to prune invalid ledger formula name `{formula_name}`"),
            diagnostics: Vec::new(),
        });
    }

    let opt_prefix = paths.brew_opt_dir().join(formula_name);
    match fs::symlink_metadata(&opt_prefix) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(AppError::io(&opt_prefix, err)),
        Ok(_) => {}
    }

    let receipt_path = opt_prefix.join("INSTALL_RECEIPT.json");
    let reason = match read_install_receipt(&receipt_path) {
        Ok(Some(receipt)) => match receipt_tap(&receipt) {
            ReceiptTap::Tap(tap) if !tap.eq_ignore_ascii_case(active_tap) => return Ok(()),
            ReceiptTap::NoTap => return Ok(()),
            ReceiptTap::Tap(_) => "Homebrew installation receipt still identifies the active tap",
            ReceiptTap::Invalid(message) => message,
        },
        Ok(None) => "Homebrew installation receipt is missing",
        Err(message) => message,
    };
    Err(AppError::Operational {
        command: command.to_owned(),
        message: format!(
            "refusing to prune `{formula_name}`: {reason} at `{}`",
            receipt_path.display()
        ),
        diagnostics: Vec::new(),
    })
}

fn compute_desired_apm_targets(
    previous_targets: &[String],
    resolved_apm_targets: &[String],
    override_mode: Option<&TargetUpdateMode>,
    symlink_routed_apm_names: &BTreeSet<&'static str>,
) -> Vec<String> {
    let is_allowed = |target: &str| {
        let trimmed = target.trim();
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("all")
            && !symlink_routed_apm_names.contains(trimmed)
    };

    let mut result = Vec::new();
    let mut seen = BTreeSet::new();

    match override_mode {
        Some(TargetUpdateMode::Replace(explicit)) => {
            for target in explicit {
                let trimmed = target.trim();
                if is_allowed(trimmed) && seen.insert(trimmed.to_owned()) {
                    result.push(trimmed.to_owned());
                }
            }
        }
        Some(TargetUpdateMode::Union(extra)) => {
            for target in previous_targets {
                let trimmed = target.trim();
                if is_allowed(trimmed) && seen.insert(trimmed.to_owned()) {
                    result.push(trimmed.to_owned());
                }
            }
            let mut additions = BTreeSet::new();
            for target in extra.iter().chain(resolved_apm_targets.iter()) {
                let trimmed = target.trim();
                if is_allowed(trimmed) {
                    additions.insert(trimmed.to_owned());
                }
            }
            for target in additions {
                if seen.insert(target.clone()) {
                    result.push(target);
                }
            }
        }
        None => {
            for target in previous_targets {
                let trimmed = target.trim();
                if is_allowed(trimmed) && seen.insert(trimmed.to_owned()) {
                    result.push(trimmed.to_owned());
                }
            }
            let mut additions = BTreeSet::new();
            for target in resolved_apm_targets {
                let trimmed = target.trim();
                if is_allowed(trimmed) {
                    additions.insert(trimmed.to_owned());
                }
            }
            for target in additions {
                if seen.insert(target.clone()) {
                    result.push(target);
                }
            }
        }
    }

    result
}

fn build_next_sync_ledger(
    input: &PlanInput<'_>,
    selected_by_formula: &BTreeMap<String, Vec<&SkillBundle>>,
    desired_apm_formulae: &BTreeMap<String, (LedgerSourceKind, PathBuf)>,
    desired_apm_targets: &[String],
    apm_decisions: &[&RoutingDecision],
    symlink_decisions: &[&RoutingDecision],
    zero_apm_workload: bool,
) -> Ledger {
    let mut managed_apm_targets = BTreeSet::new();
    if !zero_apm_workload {
        if let Some(prev) = input.ledger {
            for target in &prev.options.managed_apm_targets {
                if desired_apm_targets.contains(target) {
                    managed_apm_targets.insert(target.clone());
                }
            }
        }
        for target in &input.targets.apm_targets {
            if desired_apm_targets.contains(target) {
                managed_apm_targets.insert(target.clone());
            }
        }
    }

    let mut entries = BTreeMap::new();
    for (formula_name, bundles) in selected_by_formula {
        let Some(formula) = input.discovery.formulae.get(formula_name) else {
            continue;
        };
        let apm_info = desired_apm_formulae.get(formula_name);
        let has_apm = apm_info.is_some();
        let has_symlink = !symlink_decisions.is_empty();
        if !has_apm && !has_symlink {
            continue;
        }

        let mut skills = BTreeMap::new();
        for bundle in bundles {
            let mut deployments = Vec::new();
            if has_apm {
                for decision in apm_decisions {
                    let target_name = decision
                        .apm_target
                        .as_deref()
                        .or_else(|| decision.harness.apm_target_name());
                    if target_name.is_some_and(|name| {
                        desired_apm_targets.iter().any(|desired| desired == name)
                    }) {
                        deployments.push(SkillDeployment {
                            target: decision.harness,
                            backend: BackendKind::Apm,
                            path: decision.destination_dir.join(&bundle.name),
                            link_target: None,
                        });
                    }
                }
            }
            for decision in symlink_decisions {
                deployments.push(SkillDeployment {
                    target: decision.harness,
                    backend: BackendKind::Symlink,
                    path: decision.destination_dir.join(&bundle.name),
                    link_target: Some(bundle.source_dir.clone()),
                });
            }
            deployments.sort();
            deployments.dedup();
            skills.insert(
                bundle.name.clone(),
                SkillLedgerRecord {
                    sha256: bundle.tree_sha256.clone().unwrap_or_default(),
                    deployments,
                },
            );
        }

        let (backend, source_kind, source_path) = if let Some((kind, path)) = apm_info {
            (BackendKind::Apm, *kind, path.clone())
        } else {
            let kind = match formula.package_format {
                PackageFormat::NativeApm => LedgerSourceKind::NativeApm,
                PackageFormat::PkgshareSkills | PackageFormat::LegacyApmDir => {
                    LedgerSourceKind::PkgshareSkills
                }
            };
            (BackendKind::Symlink, kind, formula.pkgshare.clone())
        };

        let source_sha256 = combined_skills_sha256(&skills);
        entries.insert(
            formula_name.clone(),
            LedgerEntry {
                formula: formula.name.clone(),
                version: formula.version.clone(),
                backend,
                source_kind,
                source_path,
                source_sha256,
                skills,
            },
        );
    }

    if let Some(prev) = input.ledger {
        entries.extend(
            prev.entries
                .iter()
                .filter(|(name, _)| !formula_in_scope(input.config, name))
                .map(|(name, entry)| (name.clone(), entry.clone())),
        );
    }

    Ledger {
        schema_version: LEDGER_SCHEMA_VERSION,
        scope: input.config.scope,
        project_root: (input.config.scope == Scope::Project)
            .then(|| input.paths.project_dir.clone()),
        brew_prefix: input.paths.brew_prefix.clone(),
        options: LedgerOptions {
            legacy_skill_paths: input.config.legacy_skill_paths,
            antigravity_ide: input.config.antigravity_ide,
            managed_apm_targets,
        },
        entries,
    }
}

fn combined_skills_sha256(skills: &BTreeMap<String, SkillLedgerRecord>) -> String {
    if skills.values().all(|record| record.sha256.is_empty()) {
        return String::new();
    }
    let mut hasher = Sha256::new();
    for (name, record) in skills {
        hasher.update(name.as_bytes());
        hasher.update(b":");
        hasher.update(record.sha256.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn is_already_synced_symlink(dest_path: &Path, expected_source_dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dest_path) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(link_target) = fs::read_link(dest_path) else {
        return false;
    };
    if link_target != expected_source_dir {
        return false;
    }
    fs::metadata(dest_path).is_ok_and(|target_meta| target_meta.is_dir())
}

fn is_broken_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => fs::metadata(path).is_err(),
        _ => false,
    }
}

/// Verify a ledger-tracked symlink path is still Homebrew/ledger-owned (or already absent)
/// before scheduling `PruneSymlink`, failing closed on foreign symlinks or symlinked ancestors.
fn verified_prune_symlink_identity(
    paths: &AppPaths,
    deployment: &SkillDeployment,
    ledger: &Ledger,
    formula: &str,
    skill: &str,
) -> Result<Option<FileIdentity>, AppError> {
    let dest_path = &deployment.path;
    let target = deployment.target;
    match classify_destination(paths, dest_path, Some(ledger))? {
        DestOrigin::Missing => Ok(None),
        DestOrigin::HomebrewSymlink {
            link_target,
            identity,
        }
        | DestOrigin::LedgerSymlink {
            link_target,
            identity,
            ..
        }
        | DestOrigin::BrokenSymlink {
            is_homebrew_owned: true,
            link_target,
            identity,
        } if deployment.link_target.as_ref().map_or_else(
            || legacy_link_matches_formula(paths, formula, dest_path, &link_target),
            |recorded| *recorded == link_target,
        ) =>
        {
            let verified = identity.ok_or_else(|| {
                AppError::Symlink(format!(
                    "missing verified file identity for existing symlink `{}`",
                    dest_path.display()
                ))
            })?;
            Ok(Some(verified))
        }
        DestOrigin::ForeignSymlink { .. }
        | DestOrigin::HomebrewSymlink { .. }
        | DestOrigin::LedgerSymlink { .. }
        | DestOrigin::BrokenSymlink { .. } => Err(AppError::PreflightBlocked {
            count: 1,
            diagnostics: vec![
                Diagnostic::error(
                    DiagnosticCode::ForeignSymlinkConflict,
                    "refusing to prune symlink whose target does not match the managed deployment",
                )
                .with_formula(formula)
                .with_skill(skill)
                .with_target(target.as_str())
                .with_path(dest_path),
            ],
        }),
        DestOrigin::SymlinkedAncestor { ancestor } => Err(AppError::PreflightBlocked {
            count: 1,
            diagnostics: vec![
                Diagnostic::error(
                    DiagnosticCode::ForeignSymlinkConflict,
                    "refusing to prune symlink under a symlinked ancestor directory",
                )
                .with_formula(formula)
                .with_skill(skill)
                .with_target(target.as_str())
                .with_path(ancestor),
            ],
        }),
        DestOrigin::LedgerApmDir { .. }
        | DestOrigin::UnmanagedDir { .. }
        | DestOrigin::UnmanagedFile { .. } => Err(AppError::PreflightBlocked {
            count: 1,
            diagnostics: vec![
                Diagnostic::error(
                    DiagnosticCode::UnmanagedDirConflict,
                    "refusing to prune non-symlink entry that replaced a managed symlink",
                )
                .with_formula(formula)
                .with_skill(skill)
                .with_target(target.as_str())
                .with_path(dest_path),
            ],
        }),
    }
}

fn legacy_link_matches_formula(
    paths: &AppPaths,
    formula: &str,
    dest_path: &Path,
    link_target: &Path,
) -> bool {
    let mut components = Path::new(formula).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return false;
    }
    let opt_prefix = paths.brew_opt_dir().join(formula);
    let resolved_target = std::path::absolute(dest_path.with_file_name(link_target))
        .ok()
        .and_then(|path| resolve_with_missing_suffix(&path));
    let resolved_prefix = std::path::absolute(opt_prefix)
        .ok()
        .and_then(|path| resolve_with_missing_suffix(&path));
    resolved_target
        .zip(resolved_prefix)
        .is_some_and(|(target, prefix)| target.starts_with(prefix))
}

fn sort_actions_deterministically(actions: &mut [SyncAction]) {
    actions.sort_by(|a, b| {
        a.phase()
            .cmp(&b.phase())
            .then_with(|| action_sort_key(a).cmp(&action_sort_key(b)))
    });
}

fn action_sort_key(action: &SyncAction) -> (u8, String, String, String) {
    match action {
        SyncAction::RemoveHomebrewSymlink { path, .. } => (
            0,
            path.to_string_lossy().into_owned(),
            String::new(),
            String::new(),
        ),
        SyncAction::PruneApmPackage {
            formula,
            source_path,
            ..
        } => (
            1,
            formula.clone(),
            source_path.to_string_lossy().into_owned(),
            String::new(),
        ),
        SyncAction::ReconcileApmManifest { manifest_path, .. } => (
            2,
            manifest_path.to_string_lossy().into_owned(),
            String::new(),
            String::new(),
        ),
        SyncAction::InstallApmPackages { formulae, .. } => {
            (3, formulae.join(","), String::new(), String::new())
        }
        SyncAction::PruneSymlink {
            path,
            formula,
            skill,
            ..
        } => (
            4,
            path.to_string_lossy().into_owned(),
            formula.clone(),
            skill.clone(),
        ),
        SyncAction::CreateOrUpdateSymlink {
            destination_path,
            formula,
            skill,
            ..
        } => (
            5,
            destination_path.to_string_lossy().into_owned(),
            formula.clone(),
            skill.clone(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;
    use crate::discovery::BundleKind;
    use crate::paths::BrewPrefixSource;
    use crate::preflight::{PreflightOptions, capture_file_identity, run_preflight};
    use crate::targets::BackendChoice;
    use crate::yaml_edit::TargetsStyle;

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

    fn make_formula(
        paths: &AppPaths,
        name: &str,
        format: PackageFormat,
        skills: &[&str],
    ) -> DiscoveredFormula {
        let opt_prefix = paths.brew_opt_dir().join(name);
        let pkgshare = opt_prefix.join("share").join(name);
        let apm_package_dir =
            (format == PackageFormat::NativeApm).then(|| pkgshare.join("apm").join(name));
        let skills_root = match &apm_package_dir {
            Some(dir) => dir.join("skills"),
            None => pkgshare.join("skills"),
        };
        let bundles = skills
            .iter()
            .map(|skill| {
                let source_dir = skills_root.join(skill);
                SkillBundle {
                    formula: name.to_owned(),
                    name: (*skill).to_owned(),
                    kind: BundleKind::Skill,
                    skill_md_path: source_dir.join("SKILL.md"),
                    source_dir,
                    description: None,
                    tree_sha256: Some(format!("hash-{name}-{skill}")),
                }
            })
            .collect();
        DiscoveredFormula {
            name: name.to_owned(),
            tap: "artagon/aitools".to_owned(),
            version: "1.0.0".to_owned(),
            opt_prefix,
            pkgshare,
            package_format: format,
            apm_package_dir,
            skills: bundles,
            passive_assets: Vec::new(),
        }
    }

    fn make_discovery(
        paths: &AppPaths,
        formulae: impl IntoIterator<Item = DiscoveredFormula>,
    ) -> DiscoveryResult {
        DiscoveryResult {
            brew_prefix: paths.brew_prefix.clone(),
            tap: "artagon/aitools".to_owned(),
            formulae: formulae.into_iter().map(|f| (f.name.clone(), f)).collect(),
            diagnostics: Vec::new(),
        }
    }

    fn make_targets(routes: &[(HarnessId, RoutingBackend, PathBuf)]) -> ResolvedTargets {
        let mut decisions = BTreeMap::new();
        let mut selected = BTreeSet::new();
        let mut apm_targets = BTreeSet::new();
        let mut symlink_targets = Vec::new();

        for (harness, backend, dest_dir) in routes {
            selected.insert(*harness);
            let apm_target = match backend {
                RoutingBackend::Apm => harness.apm_target_name().map(str::to_owned),
                RoutingBackend::Symlink | RoutingBackend::Skipped => None,
            };
            if let Some(target_name) = &apm_target {
                apm_targets.insert(target_name.clone());
            }
            if *backend == RoutingBackend::Symlink {
                symlink_targets.push(*harness);
            }
            decisions.insert(
                *harness,
                RoutingDecision {
                    harness: *harness,
                    backend: *backend,
                    apm_target,
                    destination_dir: dest_dir.clone(),
                    reason: String::new(),
                },
            );
        }

        ResolvedTargets {
            detected: selected.clone(),
            selected,
            decisions,
            apm_targets: apm_targets.into_iter().collect(),
            symlink_targets,
            diagnostics: Vec::new(),
        }
    }

    fn make_preflight(selected: &[(&str, &str)]) -> PreflightReport {
        PreflightReport {
            selected_skills: selected
                .iter()
                .map(|(skill, formula)| ((*skill).to_owned(), (*formula).to_owned()))
                .collect(),
            ..PreflightReport::default()
        }
    }

    fn apm_ledger_entry(
        formula: &str,
        source_kind: LedgerSourceKind,
        source_path: PathBuf,
        skill: &str,
        deployments: Vec<SkillDeployment>,
    ) -> LedgerEntry {
        let mut skills = BTreeMap::new();
        skills.insert(
            skill.to_owned(),
            SkillLedgerRecord {
                sha256: format!("hash-{formula}-{skill}"),
                deployments,
            },
        );
        LedgerEntry {
            formula: formula.to_owned(),
            version: "1.0.0".to_owned(),
            backend: BackendKind::Apm,
            source_kind,
            source_path,
            source_sha256: "src-hash".to_owned(),
            skills,
        }
    }

    #[test]
    fn apm_to_symlink_and_legacy_transition_orders_teardown_before_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "ripwire", PackageFormat::NativeApm, &["ripwire"]);
        let pkg_path = formula
            .apm_package_dir
            .clone()
            .ok_or("expected native apm dir")?;
        let discovery = make_discovery(&paths, [formula]);

        // Previous state: both `claude` and `codex` managed by APM.
        let mut prev_ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        prev_ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());
        prev_ledger
            .options
            .managed_apm_targets
            .insert("codex".to_owned());
        prev_ledger.entries.insert(
            "ripwire".to_owned(),
            apm_ledger_entry(
                "ripwire",
                LedgerSourceKind::NativeApm,
                pkg_path.clone(),
                "ripwire",
                vec![
                    SkillDeployment {
                        target: HarnessId::Claude,
                        backend: BackendKind::Apm,
                        path: paths.home.join(".claude/skills/ripwire"),
                        link_target: None,
                    },
                    SkillDeployment {
                        target: HarnessId::Codex,
                        backend: BackendKind::Apm,
                        path: paths.home.join(".agents/skills/ripwire"),
                        link_target: None,
                    },
                ],
            ),
        );

        let manifest = ApmManifestState {
            path: paths.user_apm_manifest(),
            exists: true,
            targets_style: Some(TargetsStyle::Block),
            targets: vec!["claude".to_owned(), "codex".to_owned()],
            local_apm_deps: vec![pkg_path.to_string_lossy().into_owned()],
            remote_apm_deps: Vec::new(),
        };

        // Scenario A: `--legacy-skill-paths` moves `codex` to Symlink while `claude` stays APM.
        let targets_legacy = make_targets(&[
            (
                HarnessId::Claude,
                RoutingBackend::Apm,
                paths.home.join(".claude/skills"),
            ),
            (
                HarnessId::Codex,
                RoutingBackend::Symlink,
                paths.home.join(".codex/skills"),
            ),
        ]);
        let preflight = make_preflight(&[("ripwire", "ripwire")]);
        let config_legacy = EffectiveConfig {
            legacy_skill_paths: true,
            ..EffectiveConfig::default()
        };

        let plan_legacy = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config_legacy,
            discovery: &discovery,
            targets: &targets_legacy,
            preflight: &preflight,
            ledger: Some(&prev_ledger),
            apm_manifest: Some(&manifest),
            target_update_override: None,
        })?;

        assert!(!plan_legacy.zero_apm_workload);
        let reconcile_idx = plan_legacy
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::ReconcileApmManifest { .. }))
            .ok_or("expected ReconcileApmManifest")?;
        let symlink_idx = plan_legacy
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::CreateOrUpdateSymlink { .. }))
            .ok_or("expected CreateOrUpdateSymlink")?;
        assert!(reconcile_idx < symlink_idx);

        match &plan_legacy.actions[reconcile_idx] {
            SyncAction::ReconcileApmManifest {
                desired_targets,
                trigger_target_narrowing_install,
                ..
            } => {
                assert_eq!(desired_targets, &vec!["claude".to_owned()]);
                assert!(*trigger_target_narrowing_install);
            }
            _ => return Err("unexpected action".into()),
        }

        // Scenario B: Full `--backend symlink` transition prunes APM AND reconciles targets BEFORE symlinks.
        let targets_symlink = make_targets(&[
            (
                HarnessId::Claude,
                RoutingBackend::Symlink,
                paths.home.join(".claude/skills"),
            ),
            (
                HarnessId::Codex,
                RoutingBackend::Symlink,
                paths.home.join(".agents/skills"),
            ),
        ]);
        let config_symlink = EffectiveConfig {
            backend: BackendChoice::Symlink,
            ..EffectiveConfig::default()
        };
        let plan_full = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config_symlink,
            discovery: &discovery,
            targets: &targets_symlink,
            preflight: &preflight,
            ledger: Some(&prev_ledger),
            apm_manifest: Some(&manifest),
            target_update_override: None,
        })?;

        assert!(plan_full.zero_apm_workload);
        let prune_apm_idx = plan_full
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::PruneApmPackage { .. }))
            .ok_or("expected PruneApmPackage")?;
        let reconcile_idx = plan_full
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::ReconcileApmManifest { .. }))
            .ok_or("expected ReconcileApmManifest")?;
        let first_symlink_idx = plan_full
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::CreateOrUpdateSymlink { .. }))
            .ok_or("expected CreateOrUpdateSymlink")?;
        assert!(prune_apm_idx < reconcile_idx);
        assert!(reconcile_idx < first_symlink_idx);
        assert!(
            !plan_full
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::InstallApmPackages { .. }))
        );
        Ok(())
    }

    #[test]
    fn zero_formula_and_zero_apm_target_workload_prunes_stale_apm_and_skips_install()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let stale_pkg = paths.phase1_packages_cache_dir().join("old-tool");

        let mut prev_ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        prev_ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());
        prev_ledger.entries.insert(
            "old-tool".to_owned(),
            apm_ledger_entry(
                "old-tool",
                LedgerSourceKind::Phase1Cache,
                stale_pkg.clone(),
                "old-skill",
                vec![SkillDeployment {
                    target: HarnessId::Claude,
                    backend: BackendKind::Apm,
                    path: paths.home.join(".claude/skills/old-skill"),
                    link_target: None,
                }],
            ),
        );

        let empty_discovery = make_discovery(&paths, []);
        let targets = make_targets(&[(
            HarnessId::Claude,
            RoutingBackend::Apm,
            paths.home.join(".claude/skills"),
        )]);
        let preflight = PreflightReport::default();
        let config = EffectiveConfig::default();

        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &empty_discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: Some(&prev_ledger),
            apm_manifest: None,
            target_update_override: None,
        })?;

        assert!(plan.zero_apm_workload);
        assert_eq!(plan.summary.planned_apm_prunes, 1);
        assert_eq!(plan.summary.planned_apm_installs, 0);
        assert!(
            plan.actions
                .iter()
                .any(|a| matches!(a, SyncAction::PruneApmPackage { formula, source_path, .. } if formula == "old-tool" && *source_path == stale_pkg))
        );
        assert!(
            !plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::InstallApmPackages { .. }))
        );
        let next = plan.next_ledger.ok_or("expected next_ledger")?;
        assert!(next.entries.is_empty());
        assert!(next.options.managed_apm_targets.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sync_filters_preserve_out_of_scope_apm_and_symlink_deployments()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let skills = paths.home.join(".kimi/skills");
        let dest = skills.join("beta-skill");
        let source = paths
            .brew_opt_dir()
            .join("beta/share/beta/skills/beta-skill");
        fs::create_dir_all(&source)?;
        fs::create_dir_all(&skills)?;
        symlink(&source, &dest)?;

        let beta = apm_ledger_entry(
            "beta",
            LedgerSourceKind::Phase1Cache,
            paths.phase1_packages_cache_dir().join("beta"),
            "beta-skill",
            vec![SkillDeployment {
                target: HarnessId::Kimi,
                backend: BackendKind::Symlink,
                path: dest.clone(),
                link_target: Some(source.clone()),
            }],
        );
        let mut ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        ledger.entries.insert("beta".to_owned(), beta.clone());
        let alpha = make_formula(
            &paths,
            "alpha",
            PackageFormat::PkgshareSkills,
            &["alpha-skill"],
        );
        let discovery = make_discovery(&paths, [alpha]);
        let targets = make_targets(&[(HarnessId::Kimi, RoutingBackend::Symlink, skills)]);
        let preflight = make_preflight(&[("alpha-skill", "alpha")]);

        for (formulae, exclude) in [
            (vec!["alpha".to_owned()], vec![]),
            (vec![], vec!["beta".to_owned()]),
            (
                vec!["alpha".to_owned(), "beta".to_owned()],
                vec!["beta".to_owned()],
            ),
        ] {
            let config = EffectiveConfig {
                formulae,
                exclude,
                ..EffectiveConfig::default()
            };
            let plan = HybridPlanner::plan_sync(&PlanInput {
                paths: &paths,
                config: &config,
                discovery: &discovery,
                targets: &targets,
                preflight: &preflight,
                ledger: Some(&ledger),
                apm_manifest: None,
                target_update_override: None,
            })?;
            assert!(
                matches!(plan.actions.as_slice(), [SyncAction::CreateOrUpdateSymlink { formula, .. }] if formula == "alpha")
            );
            let next = plan.next_ledger.ok_or("expected next ledger")?;
            assert_eq!(next.entries.get("beta"), Some(&beta));
            assert!(next.entries.contains_key("alpha"));
            assert_eq!(fs::read_link(&dest)?, source);
        }
        Ok(())
    }

    #[test]
    fn sync_requires_removal_evidence_for_tracked_formulae_missing_from_discovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let name = "old-tool";
        let opt = paths.brew_opt_dir().join(name);
        let receipt = opt.join("INSTALL_RECEIPT.json");
        let mut ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        ledger.entries.insert(
            name.to_owned(),
            apm_ledger_entry(
                name,
                LedgerSourceKind::Phase1Cache,
                paths.phase1_packages_cache_dir().join(name),
                name,
                Vec::new(),
            ),
        );
        let discovery = make_discovery(&paths, []);
        let input = PlanInput {
            paths: &paths,
            config: &EffectiveConfig::default(),
            discovery: &discovery,
            targets: &ResolvedTargets::default(),
            preflight: &PreflightReport::default(),
            ledger: Some(&ledger),
            apm_manifest: None,
            target_update_override: None,
        };

        fs::create_dir_all(&opt)?;
        for contents in [
            None,
            Some("[]"),
            Some("{}"),
            Some(r#"{"source":{}}"#),
            Some(r#"{"source":{"tap":""}}"#),
            Some(r#"{"source":{"tap":123}}"#),
            Some(r#"{"source":{"tap":"ARTAGON/AITOOLS"}}"#),
        ] {
            if let Some(contents) = contents {
                fs::write(&receipt, contents)?;
            }
            assert!(
                matches!(HybridPlanner::plan_sync(&input), Err(AppError::Operational { command, .. }) if command == "sync")
            );
        }

        for non_active_receipt in [
            r#"{"source":{"tap":"homebrew/core"}}"#,
            r#"{"source":{"tap":null,"path":"/Users/example/local/old-tool.rb","spec":"stable"}}"#,
        ] {
            fs::write(&receipt, non_active_receipt)?;
            let plan = HybridPlanner::plan_sync(&input)?;
            assert!(
                matches!(plan.actions.as_slice(), [SyncAction::PruneApmPackage { formula, .. }] if formula == name)
            );
            assert!(
                plan.next_ledger
                    .ok_or("expected next ledger")?
                    .entries
                    .is_empty()
            );
        }
        Ok(())
    }

    #[test]
    fn phase1_to_phase2_migration_prunes_old_cache_path_before_native_install()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let old_cache_path = paths.phase1_packages_cache_dir().join("diagram-design");

        let mut prev_ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        prev_ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());
        prev_ledger.entries.insert(
            "diagram-design".to_owned(),
            apm_ledger_entry(
                "diagram-design",
                LedgerSourceKind::Phase1Cache,
                old_cache_path.clone(),
                "diagram-design",
                vec![SkillDeployment {
                    target: HarnessId::Claude,
                    backend: BackendKind::Apm,
                    path: paths.home.join(".claude/skills/diagram-design"),
                    link_target: None,
                }],
            ),
        );

        let migrated_formula = make_formula(
            &paths,
            "diagram-design",
            PackageFormat::NativeApm,
            &["diagram-design"],
        );
        let native_pkg = migrated_formula
            .apm_package_dir
            .clone()
            .ok_or("expected native package dir")?;
        let discovery = make_discovery(&paths, [migrated_formula]);
        let targets = make_targets(&[(
            HarnessId::Claude,
            RoutingBackend::Apm,
            paths.home.join(".claude/skills"),
        )]);
        let preflight = make_preflight(&[("diagram-design", "diagram-design")]);
        let config = EffectiveConfig::default();

        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: Some(&prev_ledger),
            apm_manifest: None,
            target_update_override: None,
        })?;

        let prune_idx = plan
            .actions
            .iter()
            .position(|a| {
                matches!(
                    a,
                    SyncAction::PruneApmPackage { formula, source_path, .. }
                    if formula == "diagram-design" && *source_path == old_cache_path
                )
            })
            .ok_or("expected PruneApmPackage for old Phase 1 cache path")?;
        let install_idx = plan
            .actions
            .iter()
            .position(|a| matches!(
                a,
                SyncAction::InstallApmPackages { formulae, package_paths, .. }
                if formulae == &vec!["diagram-design".to_owned()] && package_paths == &vec![native_pkg.clone()]
            ))
            .ok_or("expected InstallApmPackages for native opt/ path")?;
        assert!(prune_idx < install_idx);

        let next = plan.next_ledger.ok_or("expected next_ledger")?;
        let entry = next
            .entries
            .get("diagram-design")
            .ok_or("expected diagram-design ledger entry")?;
        assert_eq!(entry.source_kind, LedgerSourceKind::NativeApm);
        assert_eq!(entry.source_path, native_pkg);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn plan_prune_and_uninstall_only_remove_managed_ledger_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;

        // Create an unmanaged user skill that must never be touched.
        let user_skill = skills_dir.join("my-custom-skill");
        fs::create_dir_all(&user_skill)?;

        // Create two managed symlinks (one uninstalled, one installed & intact, plus one broken).
        let keep_src = paths
            .brew_opt_dir()
            .join("keep/share/keep/skills/keep-skill");
        fs::create_dir_all(&keep_src)?;
        let keep_link = skills_dir.join("keep-skill");
        symlink(&keep_src, &keep_link)?;

        let broken_link = skills_dir.join("broken-skill");
        symlink(
            paths
                .brew_opt_dir()
                .join("keep/share/keep/skills/removed-skill"),
            &broken_link,
        )?;

        let gone_link = skills_dir.join("gone-skill");
        symlink(
            paths
                .brew_opt_dir()
                .join("gone/share/gone/skills/gone-skill"),
            &gone_link,
        )?;

        let mut ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        ledger.entries.insert(
            "keep".to_owned(),
            LedgerEntry {
                formula: "keep".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: paths.brew_opt_dir().join("keep/share/keep"),
                source_sha256: String::new(),
                skills: BTreeMap::from([
                    (
                        "keep-skill".to_owned(),
                        SkillLedgerRecord {
                            sha256: String::new(),
                            deployments: vec![SkillDeployment {
                                target: HarnessId::Claude,
                                backend: BackendKind::Symlink,
                                path: keep_link.clone(),
                                link_target: Some(keep_src.clone()),
                            }],
                        },
                    ),
                    (
                        "broken-skill".to_owned(),
                        SkillLedgerRecord {
                            sha256: String::new(),
                            deployments: vec![SkillDeployment {
                                target: HarnessId::Claude,
                                backend: BackendKind::Symlink,
                                path: broken_link.clone(),
                                link_target: Some(
                                    paths
                                        .brew_opt_dir()
                                        .join("keep/share/keep/skills/removed-skill"),
                                ),
                            }],
                        },
                    ),
                ]),
            },
        );
        ledger.entries.insert(
            "gone".to_owned(),
            LedgerEntry {
                formula: "gone".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Apm,
                source_kind: LedgerSourceKind::Phase1Cache,
                source_path: paths.phase1_packages_cache_dir().join("gone"),
                source_sha256: String::new(),
                skills: BTreeMap::from([(
                    "gone-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: String::new(),
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Kimi,
                            backend: BackendKind::Symlink,
                            path: gone_link.clone(),
                            link_target: Some(
                                paths
                                    .brew_opt_dir()
                                    .join("gone/share/gone/skills/gone-skill"),
                            ),
                        }],
                    },
                )]),
            },
        );

        let keep_formula = make_formula(
            &paths,
            "keep",
            PackageFormat::PkgshareSkills,
            &["keep-skill"],
        );
        let discovery = make_discovery(&paths, [keep_formula]);
        let config = EffectiveConfig::default();

        // 1. `plan_prune` removes `gone` (APM + symlink) and `broken-skill`, keeping `keep-skill` & user skill.
        let prune_plan = HybridPlanner::plan_prune(&paths, &config, &discovery, Some(&ledger))?;
        assert_eq!(prune_plan.summary.planned_apm_prunes, 1);
        assert_eq!(prune_plan.summary.planned_symlink_prunes, 2);
        assert!(prune_plan.actions.iter().all(|a| match a {
            SyncAction::PruneSymlink { path, .. } => *path != user_skill && *path != keep_link,
            _ => true,
        }));
        let pruned_ledger = prune_plan.next_ledger.ok_or("expected next_ledger")?;
        assert!(!pruned_ledger.entries.contains_key("gone"));
        let kept = pruned_ledger
            .entries
            .get("keep")
            .ok_or("expected keep entry")?;
        assert!(kept.skills.contains_key("keep-skill"));
        assert!(!kept.skills.contains_key("broken-skill"));

        // 2. `plan_uninstall` for named formula removes ONLY that entry.
        let uninstall_one = HybridPlanner::plan_uninstall(
            &paths,
            &config,
            Some(&ledger),
            &["gone".to_owned()],
            false,
        )?;
        assert_eq!(uninstall_one.summary.planned_apm_prunes, 1);
        assert_eq!(uninstall_one.summary.planned_symlink_prunes, 1);
        let after_one = uninstall_one.next_ledger.ok_or("expected next_ledger")?;
        assert!(after_one.entries.contains_key("keep"));
        assert!(!after_one.entries.contains_key("gone"));

        // 3. `plan_uninstall --all` removes all managed entries and never touches unmanaged user skill.
        let uninstall_all =
            HybridPlanner::plan_uninstall(&paths, &config, Some(&ledger), &[], true)?;
        assert_eq!(uninstall_all.summary.planned_apm_prunes, 1);
        assert_eq!(uninstall_all.summary.planned_symlink_prunes, 3);
        assert!(uninstall_all.actions.iter().all(|a| match a {
            SyncAction::PruneSymlink { path, .. } => *path != user_skill,
            _ => true,
        }));
        let after_all = uninstall_all.next_ledger.ok_or("expected next_ledger")?;
        assert!(after_all.entries.is_empty());
        assert!(user_skill.is_dir());
        Ok(())
    }

    #[test]
    fn planner_creates_zero_files_or_directories_on_disk() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "ripwire", PackageFormat::NativeApm, &["ripwire"]);
        let discovery = make_discovery(&paths, [formula]);
        let targets = make_targets(&[
            (
                HarnessId::Claude,
                RoutingBackend::Apm,
                paths.home.join(".claude/skills"),
            ),
            (
                HarnessId::Kimi,
                RoutingBackend::Symlink,
                paths.home.join(".kimi-code/skills"),
            ),
        ]);
        let preflight = make_preflight(&[("ripwire", "ripwire")]);
        let config = EffectiveConfig::default();

        let sync_plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: None,
            target_update_override: None,
        })?;
        assert!(!sync_plan.actions.is_empty());

        let _ =
            HybridPlanner::plan_prune(&paths, &config, &discovery, sync_plan.next_ledger.as_ref())?;
        let _ = HybridPlanner::plan_uninstall(
            &paths,
            &config,
            sync_plan.next_ledger.as_ref(),
            &[],
            true,
        )?;

        // The temp root must still contain zero entries created by the planner.
        assert_eq!(fs::read_dir(tmp.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn plan_sync_blocks_when_preflight_is_blocked() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let discovery = make_discovery(&paths, []);
        let targets = ResolvedTargets::default();
        let preflight = PreflightReport {
            blocked: true,
            diagnostics: vec![Diagnostic::error(
                DiagnosticCode::ForeignSymlinkConflict,
                "foreign symlink",
            )],
            ..PreflightReport::default()
        };
        let config = EffectiveConfig::default();

        let err = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: None,
            target_update_override: None,
        });
        assert!(matches!(
            err,
            Err(AppError::PreflightBlocked { count: 1, .. })
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn offline_sync_blocks_install_and_reconciliation_before_cleanup()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "alpha", PackageFormat::NativeApm, &["alpha-skill"]);
        let source = formula.skills[0].source_dir.clone();
        let discovery = make_discovery(&paths, [formula]);
        let skills = paths.home.join(".claude/skills");
        let dest = skills.join("alpha-skill");
        fs::create_dir_all(&skills)?;
        fs::create_dir_all(&source)?;
        symlink(&source, &dest)?;
        let targets = make_targets(&[(HarnessId::Claude, RoutingBackend::Apm, skills.clone())]);
        let preflight = run_preflight(
            &paths,
            &discovery,
            &targets,
            None,
            &PreflightOptions::default(),
        )?;
        assert_eq!(preflight.homebrew_symlinks_to_remove.len(), 1);

        let manifest = ApmManifestState {
            path: paths.home.join(".apm/apm.yml"),
            exists: true,
            targets: vec!["claude".to_owned()],
            remote_apm_deps: vec!["devDependencies.apm[0] (inert-marker)".to_owned()],
            ..ApmManifestState::default()
        };
        let offline = EffectiveConfig {
            offline: true,
            ..EffectiveConfig::default()
        };
        let install = PlanInput {
            paths: &paths,
            config: &offline,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: Some(&manifest),
            target_update_override: None,
        };
        let native_targets = make_targets(&[(HarnessId::Claude, RoutingBackend::Symlink, skills)]);
        let empty_discovery = make_discovery(&paths, []);
        let empty_preflight = PreflightReport::default();
        let reconcile = PlanInput {
            discovery: &empty_discovery,
            preflight: &empty_preflight,
            targets: &native_targets,
            target_update_override: Some(TargetUpdateMode::Replace(Vec::new())),
            ..install
        };

        for input in [&install, &reconcile] {
            let Err(AppError::Operational {
                command,
                message,
                diagnostics,
            }) = HybridPlanner::plan_sync(input)
            else {
                return Err("expected offline planning rejection".into());
            };
            assert_eq!(command, "sync");
            assert!(!message.contains("inert-marker"));
            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].code, DiagnosticCode::OfflineRemoteDeps);
            assert_eq!(diagnostics[0].severity, Severity::Error);
            assert!(diagnostics[0].message.contains("devDependencies.apm"));
            assert!(!diagnostics[0].message.contains("inert-marker"));
        }
        let no_apm_actions = PlanInput {
            targets: &ResolvedTargets::default(),
            target_update_override: None,
            ..reconcile
        };
        assert!(
            HybridPlanner::plan_sync(&no_apm_actions)?
                .actions
                .is_empty()
        );
        assert_eq!(fs::read_link(&dest)?, source);
        assert!(!paths.xdg_state_home.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_apm_transition_does_not_double_prune_cleaned_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "ripwire", PackageFormat::NativeApm, &["ripwire"]);
        let opt_skill = formula.skills[0].source_dir.clone();
        fs::create_dir_all(&opt_skill)?;
        let skills_dir = paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_dir)?;
        let dest = skills_dir.join("ripwire");
        symlink(&opt_skill, &dest)?;
        let id = capture_file_identity(&dest)?;

        let mut prev_ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        prev_ledger.entries.insert(
            "ripwire".to_owned(),
            LedgerEntry {
                formula: "ripwire".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::NativeApm,
                source_path: formula.pkgshare.clone(),
                source_sha256: String::new(),
                skills: BTreeMap::from([(
                    "ripwire".to_owned(),
                    SkillLedgerRecord {
                        sha256: String::new(),
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Symlink,
                            path: dest.clone(),
                            link_target: Some(opt_skill),
                        }],
                    },
                )]),
            },
        );

        let discovery = make_discovery(&paths, [formula]);
        let targets = make_targets(&[(HarnessId::Claude, RoutingBackend::Apm, skills_dir)]);
        let mut preflight = make_preflight(&[("ripwire", "ripwire")]);
        preflight.homebrew_symlinks_to_remove.push((dest, id));
        let config = EffectiveConfig::default();

        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: Some(&prev_ledger),
            apm_manifest: None,
            target_update_override: None,
        })?;

        let cleanup_idx = plan
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::RemoveHomebrewSymlink { .. }))
            .ok_or("expected RemoveHomebrewSymlink")?;
        let install_idx = plan
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::InstallApmPackages { .. }))
            .ok_or("expected InstallApmPackages")?;
        assert!(cleanup_idx < install_idx);
        assert!(
            !plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::PruneSymlink { .. }))
        );
        Ok(())
    }

    #[test]
    fn custom_xdg_opencode_excluded_from_apm_targets_and_never_emits_all()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "ripwire", PackageFormat::NativeApm, &["ripwire"]);
        let pkg_path = formula
            .apm_package_dir
            .clone()
            .ok_or("expected native apm dir")?;
        let discovery = make_discovery(&paths, [formula]);
        let targets = make_targets(&[
            (
                HarnessId::Claude,
                RoutingBackend::Apm,
                paths.home.join(".claude/skills"),
            ),
            (
                HarnessId::Opencode,
                RoutingBackend::Symlink,
                paths.xdg_config_home.join("opencode/skills"),
            ),
        ]);
        let preflight = make_preflight(&[("ripwire", "ripwire")]);
        let manifest = ApmManifestState {
            path: paths.user_apm_manifest(),
            exists: true,
            targets_style: Some(TargetsStyle::Flow),
            targets: vec!["all".to_owned(), "opencode".to_owned()],
            local_apm_deps: vec![pkg_path.to_string_lossy().into_owned()],
            remote_apm_deps: Vec::new(),
        };
        let config = EffectiveConfig::default();

        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: Some(&manifest),
            target_update_override: Some(TargetUpdateMode::Replace(vec![
                "all".to_owned(),
                "claude".to_owned(),
                "opencode".to_owned(),
            ])),
        })?;

        let reconcile = plan
            .actions
            .iter()
            .find(|a| matches!(a, SyncAction::ReconcileApmManifest { .. }))
            .ok_or("expected ReconcileApmManifest")?;
        match reconcile {
            SyncAction::ReconcileApmManifest {
                desired_targets,
                trigger_target_narrowing_install,
                ..
            } => {
                assert_eq!(desired_targets, &vec!["claude".to_owned()]);
                assert!(*trigger_target_narrowing_install);
            }
            _ => return Err("unexpected action".into()),
        }
        Ok(())
    }

    #[test]
    fn antigravity_symlink_routing_strips_legacy_antigravity_from_apm_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "ripwire", PackageFormat::NativeApm, &["ripwire"]);
        let pkg_path = formula
            .apm_package_dir
            .clone()
            .ok_or("expected native apm dir")?;
        let discovery = make_discovery(&paths, [formula]);
        let targets = make_targets(&[
            (
                HarnessId::Claude,
                RoutingBackend::Apm,
                paths.home.join(".claude/skills"),
            ),
            (
                HarnessId::Antigravity,
                RoutingBackend::Symlink,
                paths.home.join(".gemini/antigravity-cli/skills"),
            ),
        ]);
        let preflight = make_preflight(&[("ripwire", "ripwire")]);
        let manifest = ApmManifestState {
            path: paths.user_apm_manifest(),
            exists: true,
            targets_style: Some(TargetsStyle::Block),
            targets: vec!["claude".to_owned(), "antigravity".to_owned()],
            local_apm_deps: vec![pkg_path.to_string_lossy().into_owned()],
            remote_apm_deps: Vec::new(),
        };
        let config = EffectiveConfig::default();

        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: Some(&manifest),
            target_update_override: None,
        })?;

        let reconcile_idx = plan
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::ReconcileApmManifest { .. }))
            .ok_or("expected ReconcileApmManifest")?;
        let symlink_idx = plan
            .actions
            .iter()
            .position(|a| matches!(a, SyncAction::CreateOrUpdateSymlink { .. }))
            .ok_or("expected CreateOrUpdateSymlink")?;
        assert!(reconcile_idx < symlink_idx);
        match &plan.actions[reconcile_idx] {
            SyncAction::ReconcileApmManifest {
                desired_targets,
                trigger_target_narrowing_install,
                ..
            } => {
                assert_eq!(desired_targets, &vec!["claude".to_owned()]);
                assert!(*trigger_target_narrowing_install);
            }
            _ => return Err("unexpected action".into()),
        }

        // Even when `Antigravity` is NOT selected (or with a Replace override carrying
        // `antigravity` from `--remove-target`), legacy `antigravity` is stripped cleanly.
        let claude_only = make_targets(&[(
            HarnessId::Claude,
            RoutingBackend::Apm,
            paths.home.join(".claude/skills"),
        )]);
        for override_mode in [
            None,
            Some(TargetUpdateMode::Replace(vec![
                "claude".to_owned(),
                "antigravity".to_owned(),
            ])),
        ] {
            let plan = HybridPlanner::plan_sync(&PlanInput {
                paths: &paths,
                config: &config,
                discovery: &discovery,
                targets: &claude_only,
                preflight: &preflight,
                ledger: None,
                apm_manifest: Some(&manifest),
                target_update_override: override_mode,
            })?;
            let reconcile = plan
                .actions
                .iter()
                .find(|a| matches!(a, SyncAction::ReconcileApmManifest { .. }))
                .ok_or("expected ReconcileApmManifest when Antigravity unselected")?;
            match reconcile {
                SyncAction::ReconcileApmManifest {
                    desired_targets,
                    trigger_target_narrowing_install,
                    ..
                } => {
                    assert_eq!(desired_targets, &vec!["claude".to_owned()]);
                    assert!(*trigger_target_narrowing_install);
                }
                _ => return Err("unexpected action".into()),
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn teardown_rejects_replacement_links_even_when_homebrew_owned()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let skills_dir = paths.home.join(".claude/skills");
        let foreign_target = tmp.path().join("outside-user-skill");
        let other_formula = paths.brew_opt_dir().join("other/skills");
        let other_target = other_formula.join("other-skill");
        fs::create_dir_all(&skills_dir)?;
        fs::create_dir_all(&foreign_target)?;
        fs::create_dir_all(&other_target)?;

        let dest = skills_dir.join("gone-skill");
        let recorded = paths
            .brew_opt_dir()
            .join("gone/share/gone/skills/gone-skill");

        let mut ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        ledger.entries.insert(
            "gone".to_owned(),
            LedgerEntry {
                formula: "gone".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: paths.brew_opt_dir().join("gone/share/gone"),
                source_sha256: String::new(),
                skills: BTreeMap::from([(
                    "gone-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: String::new(),
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Symlink,
                            path: dest.clone(),
                            link_target: Some(recorded.clone()),
                        }],
                    },
                )]),
            },
        );

        let empty_discovery = make_discovery(&paths, []);
        let config = EffectiveConfig::default();

        for link_target in [Some(recorded.clone()), None] {
            ledger
                .entries
                .get_mut("gone")
                .ok_or("entry missing")?
                .skills
                .get_mut("gone-skill")
                .ok_or("skill missing")?
                .deployments[0]
                .link_target = link_target;
            for replacement in [
                &foreign_target,
                &other_target,
                &other_formula.join("missing-skill"),
            ] {
                symlink(replacement, &dest)?;
                for plan in [
                    HybridPlanner::plan_sync(&PlanInput {
                        paths: &paths,
                        config: &config,
                        discovery: &empty_discovery,
                        targets: &ResolvedTargets::default(),
                        preflight: &PreflightReport::default(),
                        ledger: Some(&ledger),
                        apm_manifest: None,
                        target_update_override: None,
                    }),
                    HybridPlanner::plan_prune(&paths, &config, &empty_discovery, Some(&ledger)),
                    HybridPlanner::plan_uninstall(&paths, &config, Some(&ledger), &[], true),
                ] {
                    let Err(AppError::PreflightBlocked {
                        count: 1,
                        diagnostics,
                    }) = plan
                    else {
                        return Err("expected a blocking ownership conflict".into());
                    };
                    assert_eq!(diagnostics[0].code, DiagnosticCode::ForeignSymlinkConflict);
                    assert_eq!(diagnostics[0].path.as_deref(), Some(dest.as_path()));
                    assert_eq!(fs::read_link(&dest)?, *replacement);
                }
                fs::remove_file(&dest)?;
            }

            symlink(&recorded, &dest)?;
            let plan = HybridPlanner::plan_uninstall(&paths, &config, Some(&ledger), &[], true)?;
            assert_eq!(plan.summary.planned_symlink_prunes, 1);
            fs::remove_file(&dest)?;
        }
        Ok(())
    }

    #[test]
    fn plan_sync_rejects_error_diagnostics_from_discovery_and_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "ripwire", PackageFormat::NativeApm, &["ripwire"]);
        let mut discovery = make_discovery(&paths, [formula]);
        discovery.diagnostics.push(
            Diagnostic::error(
                DiagnosticCode::InvalidPackageManifest,
                "package contains prohibited hooks directory",
            )
            .with_formula("ripwire"),
        );
        let targets = make_targets(&[(
            HarnessId::Claude,
            RoutingBackend::Apm,
            paths.home.join(".claude/skills"),
        )]);
        let preflight = make_preflight(&[("ripwire", "ripwire")]);
        let config = EffectiveConfig::default();

        // PLAN-01: discovery error blocks plan_sync even when preflight.blocked == false.
        let err = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: None,
            target_update_override: None,
        });
        assert!(matches!(
            err,
            Err(AppError::PreflightBlocked { count: 1, .. })
        ));

        // PLAN-01: targets error also blocks plan_sync.
        discovery.diagnostics.clear();
        let mut bad_targets = targets;
        bad_targets.diagnostics.push(Diagnostic::error(
            DiagnosticCode::ApmUnavailable,
            "apm unavailable",
        ));
        let err = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &bad_targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: None,
            target_update_override: None,
        });
        assert!(matches!(
            err,
            Err(AppError::PreflightBlocked { count: 1, .. })
        ));

        // PLAN-01: preflight error diagnostic blocks plan_sync even if preflight.blocked == false.
        let mut unflagged_preflight = preflight;
        unflagged_preflight.diagnostics.push(Diagnostic::error(
            DiagnosticCode::UnmanagedDirConflict,
            "unmanaged directory conflict",
        ));
        let clean_targets = make_targets(&[(
            HarnessId::Claude,
            RoutingBackend::Apm,
            paths.home.join(".claude/skills"),
        )]);
        let err = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &clean_targets,
            preflight: &unflagged_preflight,
            ledger: None,
            apm_manifest: None,
            target_update_override: None,
        });
        assert!(matches!(
            err,
            Err(AppError::PreflightBlocked { count: 1, .. })
        ));
        Ok(())
    }

    #[test]
    fn native_apm_with_unselected_skills_routes_to_phase1_cache()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());

        // Formula A has a selected skill + an excluded generic skill.
        let mut formula_a = make_formula(
            &paths,
            "tool-a",
            PackageFormat::NativeApm,
            &["tool-a-core", "setup"],
        );
        formula_a.skills[1].kind = BundleKind::GenericSkill;

        // Formula B wins collision `shared`, and ALL of its skills are selected -> stays NativeApm.
        let formula_b = make_formula(
            &paths,
            "tool-b",
            PackageFormat::NativeApm,
            &["tool-b-core", "shared"],
        );
        let native_b_dir = formula_b
            .apm_package_dir
            .clone()
            .ok_or("expected tool-b native dir")?;

        // Formula C loses collision `shared`, keeping only `tool-c-core` -> must route to Phase1Cache.
        let formula_c = make_formula(
            &paths,
            "tool-c",
            PackageFormat::NativeApm,
            &["tool-c-core", "shared"],
        );

        // Formula D has only `tool-d-core` in discovery, plus an excluded contributor skill on disk.
        let formula_d = make_formula(&paths, "tool-d", PackageFormat::NativeApm, &["tool-d-core"]);
        let d_pkg = formula_d
            .apm_package_dir
            .clone()
            .ok_or("expected tool-d native dir")?;
        fs::create_dir_all(d_pkg.join("skills/tool-d-core"))?;
        fs::write(d_pkg.join("skills/tool-d-core/SKILL.md"), b"# Core\n")?;
        fs::create_dir_all(d_pkg.join("skills/tool-d-contrib"))?;
        fs::write(
            d_pkg.join("skills/tool-d-contrib/SKILL.md"),
            b"---\naudience: contributor\n---\n",
        )?;

        let discovery = make_discovery(&paths, [formula_a, formula_b, formula_c, formula_d]);
        let targets = make_targets(&[(
            HarnessId::Claude,
            RoutingBackend::Apm,
            paths.home.join(".claude/skills"),
        )]);
        let preflight = make_preflight(&[
            ("tool-a-core", "tool-a"),
            ("tool-b-core", "tool-b"),
            ("shared", "tool-b"),
            ("tool-c-core", "tool-c"),
            ("tool-d-core", "tool-d"),
        ]);
        let config = EffectiveConfig::default();

        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: None,
            target_update_override: None,
        })?;

        let install = plan
            .actions
            .iter()
            .find(|a| matches!(a, SyncAction::InstallApmPackages { .. }))
            .ok_or("expected InstallApmPackages")?;
        let SyncAction::InstallApmPackages {
            formulae,
            package_paths,
            ..
        } = install
        else {
            return Err("unexpected action".into());
        };
        assert_eq!(
            formulae,
            &vec![
                "tool-a".to_owned(),
                "tool-b".to_owned(),
                "tool-c".to_owned(),
                "tool-d".to_owned(),
            ]
        );
        assert_eq!(
            package_paths,
            &vec![
                paths.phase1_packages_cache_dir().join("tool-a"),
                native_b_dir.clone(),
                paths.phase1_packages_cache_dir().join("tool-c"),
                paths.phase1_packages_cache_dir().join("tool-d"),
            ]
        );

        let next = plan.next_ledger.ok_or("expected next_ledger")?;
        assert_eq!(
            next.entries.get("tool-a").map(|e| e.source_kind),
            Some(LedgerSourceKind::Phase1Cache)
        );
        assert_eq!(
            next.entries.get("tool-b").map(|e| e.source_kind),
            Some(LedgerSourceKind::NativeApm)
        );
        assert_eq!(
            next.entries.get("tool-c").map(|e| e.source_kind),
            Some(LedgerSourceKind::Phase1Cache)
        );
        assert_eq!(
            next.entries.get("tool-d").map(|e| e.source_kind),
            Some(LedgerSourceKind::Phase1Cache)
        );
        Ok(())
    }

    #[test]
    fn replace_target_override_excludes_omitted_apm_harness_from_next_ledger()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let formula = make_formula(&paths, "ripwire", PackageFormat::NativeApm, &["ripwire"]);
        let discovery = make_discovery(&paths, [formula]);
        let targets = make_targets(&[
            (
                HarnessId::Claude,
                RoutingBackend::Apm,
                paths.home.join(".claude/skills"),
            ),
            (
                HarnessId::Codex,
                RoutingBackend::Apm,
                paths.home.join(".agents/skills"),
            ),
        ]);
        let preflight = make_preflight(&[("ripwire", "ripwire")]);
        let config = EffectiveConfig::default();

        // PLAN-03: Replace mode excludes `codex`; next_ledger must only record `claude`.
        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: None,
            apm_manifest: None,
            target_update_override: Some(TargetUpdateMode::Replace(vec!["claude".to_owned()])),
        })?;

        let next = plan.next_ledger.ok_or("expected next_ledger")?;
        assert_eq!(
            next.options.managed_apm_targets,
            BTreeSet::from(["claude".to_owned()])
        );
        let entry = next
            .entries
            .get("ripwire")
            .ok_or("expected ripwire entry")?;
        let skill = entry
            .skills
            .get("ripwire")
            .ok_or("expected ripwire skill")?;
        assert_eq!(skill.deployments.len(), 1);
        assert_eq!(skill.deployments[0].target, HarnessId::Claude);
        Ok(())
    }

    #[test]
    fn zero_apm_workload_never_triggers_narrowing_install_even_with_user_deps()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let stale_pkg = paths.phase1_packages_cache_dir().join("old-tool");

        let mut prev_ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        prev_ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());
        prev_ledger
            .options
            .managed_apm_targets
            .insert("codex".to_owned());
        prev_ledger.entries.insert(
            "old-tool".to_owned(),
            apm_ledger_entry(
                "old-tool",
                LedgerSourceKind::Phase1Cache,
                stale_pkg.clone(),
                "old-skill",
                vec![SkillDeployment {
                    target: HarnessId::Claude,
                    backend: BackendKind::Apm,
                    path: paths.home.join(".claude/skills/old-skill"),
                    link_target: None,
                }],
            ),
        );

        let manifest = ApmManifestState {
            path: paths.user_apm_manifest(),
            exists: true,
            targets_style: Some(TargetsStyle::Block),
            targets: vec!["claude".to_owned(), "codex".to_owned()],
            local_apm_deps: vec![
                stale_pkg.to_string_lossy().into_owned(),
                "/Users/example/user-local-pkg".to_owned(),
            ],
            remote_apm_deps: vec!["owner/user-remote-skill".to_owned()],
        };

        let empty_discovery = make_discovery(&paths, []);
        let targets = make_targets(&[(
            HarnessId::Codex,
            RoutingBackend::Apm,
            paths.home.join(".agents/skills"),
        )]);
        let preflight = PreflightReport::default();
        let config = EffectiveConfig::default();

        // APM-03: zero tap APM formulae + user deps + narrowed targets => trigger must stay false,
        // while verified ledger PruneApmPackage remains scheduled.
        let plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &empty_discovery,
            targets: &targets,
            preflight: &preflight,
            ledger: Some(&prev_ledger),
            apm_manifest: Some(&manifest),
            target_update_override: Some(TargetUpdateMode::Replace(vec!["codex".to_owned()])),
        })?;

        assert!(plan.zero_apm_workload);
        assert_eq!(plan.summary.planned_apm_prunes, 1);
        assert!(plan.actions.iter().any(|a| matches!(
            a,
            SyncAction::PruneApmPackage { formula, source_path, .. }
            if formula == "old-tool" && *source_path == stale_pkg
        )));
        assert!(
            !plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::InstallApmPackages { .. }))
        );
        let reconcile = plan
            .actions
            .iter()
            .find(|a| matches!(a, SyncAction::ReconcileApmManifest { .. }))
            .ok_or("expected ReconcileApmManifest")?;
        match reconcile {
            SyncAction::ReconcileApmManifest {
                desired_targets,
                trigger_target_narrowing_install,
                ..
            } => {
                assert_eq!(desired_targets, &vec!["codex".to_owned()]);
                assert!(!*trigger_target_narrowing_install);
            }
            _ => return Err("unexpected action".into()),
        }
        Ok(())
    }

    #[test]
    fn plan_prune_fails_closed_on_discovery_errors_and_ambiguous_opt_and_respects_filters()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());

        let mut ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        for name in ["gone", "other"] {
            ledger.entries.insert(
                name.to_owned(),
                apm_ledger_entry(
                    name,
                    LedgerSourceKind::Phase1Cache,
                    paths.phase1_packages_cache_dir().join(name),
                    name,
                    Vec::new(),
                ),
            );
        }

        // 1. Error diagnostic in discovery fails closed without pruning.
        let mut err_discovery = make_discovery(&paths, []);
        err_discovery.diagnostics.push(Diagnostic::error(
            DiagnosticCode::InvalidPackageManifest,
            "corrupt INSTALL_RECEIPT.json",
        ));
        assert!(matches!(
            HybridPlanner::plan_prune(
                &paths,
                &EffectiveConfig::default(),
                &err_discovery,
                Some(&ledger)
            ),
            Err(AppError::PreflightBlocked { count: 1, .. })
        ));

        // 2. Filtered discovery (`config.formulae`) preserves out-of-scope entries untouched.
        let empty_discovery = make_discovery(&paths, []);
        let only_gone = EffectiveConfig {
            formulae: vec!["gone".to_owned()],
            ..EffectiveConfig::default()
        };
        let filtered_plan =
            HybridPlanner::plan_prune(&paths, &only_gone, &empty_discovery, Some(&ledger))?;
        assert_eq!(filtered_plan.summary.planned_apm_prunes, 1);
        let filtered_next = filtered_plan.next_ledger.ok_or("expected next_ledger")?;
        assert!(!filtered_next.entries.contains_key("gone"));
        assert!(filtered_next.entries.contains_key("other"));

        // 3. Excluded formula (`config.exclude`) is also preserved untouched.
        let exclude_other = EffectiveConfig {
            exclude: vec!["other".to_owned()],
            ..EffectiveConfig::default()
        };
        let excluded_plan =
            HybridPlanner::plan_prune(&paths, &exclude_other, &empty_discovery, Some(&ledger))?;
        assert_eq!(excluded_plan.summary.planned_apm_prunes, 1);
        let excluded_next = excluded_plan.next_ledger.ok_or("expected next_ledger")?;
        assert!(!excluded_next.entries.contains_key("gone"));
        assert!(excluded_next.entries.contains_key("other"));

        // 4. Existing `<brew_prefix>/opt/<formula>` with corrupt receipt fails closed.
        let gone_opt = paths.brew_opt_dir().join("gone");
        fs::create_dir_all(&gone_opt)?;
        for corrupt in [
            "{not valid json",
            "{}",
            r#"{"source":{}}"#,
            r#"{"source":{"tap":""}}"#,
            r#"{"source":{"tap":123}}"#,
        ] {
            fs::write(gone_opt.join("INSTALL_RECEIPT.json"), corrupt)?;
            assert!(matches!(
                HybridPlanner::plan_prune(&paths, &only_gone, &empty_discovery, Some(&ledger)),
                Err(AppError::Operational { .. })
            ));
        }

        // 5. Existing `<brew_prefix>/opt/<formula>` with receipt from active tap fails closed.
        fs::write(
            gone_opt.join("INSTALL_RECEIPT.json"),
            br#"{"source":{"tap":"artagon/aitools"}}"#,
        )?;
        assert!(matches!(
            HybridPlanner::plan_prune(&paths, &only_gone, &empty_discovery, Some(&ledger)),
            Err(AppError::Operational { .. })
        ));

        // 6. Existing `<brew_prefix>/opt/<formula>` with receipt from a DIFFERENT tap or a
        // valid local/URL non-tap formula (`source.tap: null`) is pruned.
        for non_active_receipt in [
            r#"{"source":{"tap":"homebrew/core"}}"#,
            r#"{"source":{"tap":null,"path":"/Users/example/local/gone.rb","spec":"stable"}}"#,
        ] {
            fs::write(gone_opt.join("INSTALL_RECEIPT.json"), non_active_receipt)?;
            let other_tap_plan =
                HybridPlanner::plan_prune(&paths, &only_gone, &empty_discovery, Some(&ledger))?;
            assert_eq!(other_tap_plan.summary.planned_apm_prunes, 1);
            let other_tap_next = other_tap_plan.next_ledger.ok_or("expected next_ledger")?;
            assert!(!other_tap_next.entries.contains_key("gone"));
            assert!(other_tap_next.entries.contains_key("other"));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn planner_omits_already_absent_symlinks_without_emitting_prune_action()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let paths = test_paths(tmp.path());
        let absent_path = paths.home.join(".claude/skills/gone-skill");
        let absent_target = paths
            .brew_opt_dir()
            .join("gone/share/gone/skills/gone-skill");

        let mut ledger = Ledger::new(Scope::User, None, paths.brew_prefix.clone());
        ledger.entries.insert(
            "gone".to_owned(),
            LedgerEntry {
                formula: "gone".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: paths.brew_opt_dir().join("gone/share/gone"),
                source_sha256: String::new(),
                skills: BTreeMap::from([(
                    "gone-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: String::new(),
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Symlink,
                            path: absent_path.clone(),
                            link_target: Some(absent_target),
                        }],
                    },
                )]),
            },
        );

        let empty_discovery = make_discovery(&paths, []);
        let config = EffectiveConfig::default();

        // 1. plan_sync omits absent symlink without emitting PruneSymlink.
        let sync_plan = HybridPlanner::plan_sync(&PlanInput {
            paths: &paths,
            config: &config,
            discovery: &empty_discovery,
            targets: &ResolvedTargets::default(),
            preflight: &PreflightReport::default(),
            ledger: Some(&ledger),
            apm_manifest: None,
            target_update_override: None,
        })?;
        assert_eq!(sync_plan.summary.planned_symlink_prunes, 0);
        assert!(
            !sync_plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::PruneSymlink { .. }))
        );
        assert!(
            sync_plan
                .next_ledger
                .ok_or("expected next_ledger")?
                .entries
                .is_empty()
        );

        // 2. plan_prune (uninstalled formula) omits absent symlink without emitting PruneSymlink.
        let prune_uninstalled =
            HybridPlanner::plan_prune(&paths, &config, &empty_discovery, Some(&ledger))?;
        assert_eq!(prune_uninstalled.summary.planned_symlink_prunes, 0);
        assert!(
            !prune_uninstalled
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::PruneSymlink { .. }))
        );
        assert!(
            prune_uninstalled
                .next_ledger
                .ok_or("expected next_ledger")?
                .entries
                .is_empty()
        );

        // 3. plan_prune (still-installed formula) also omits absent symlink cleanly.
        let installed_formula = make_formula(
            &paths,
            "gone",
            PackageFormat::PkgshareSkills,
            &["gone-skill"],
        );
        let installed_discovery = make_discovery(&paths, [installed_formula]);
        let prune_installed =
            HybridPlanner::plan_prune(&paths, &config, &installed_discovery, Some(&ledger))?;
        assert_eq!(prune_installed.summary.planned_symlink_prunes, 0);
        assert!(
            !prune_installed
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::PruneSymlink { .. }))
        );
        assert!(
            prune_installed
                .next_ledger
                .ok_or("expected next_ledger")?
                .entries
                .is_empty()
        );

        // 4. plan_uninstall omits absent symlink without emitting PruneSymlink.
        let uninstall_plan =
            HybridPlanner::plan_uninstall(&paths, &config, Some(&ledger), &[], true)?;
        assert_eq!(uninstall_plan.summary.planned_symlink_prunes, 0);
        assert!(
            !uninstall_plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::PruneSymlink { .. }))
        );
        assert!(
            uninstall_plan
                .next_ledger
                .ok_or("expected next_ledger")?
                .entries
                .is_empty()
        );

        // 5. plan_sync rejects RemoveHomebrewSymlink with missing expected_identity.
        let mut bad_preflight = PreflightReport::default();
        bad_preflight
            .homebrew_symlinks_to_remove
            .push((absent_path, None));
        assert!(matches!(
            HybridPlanner::plan_sync(&PlanInput {
                paths: &paths,
                config: &config,
                discovery: &empty_discovery,
                targets: &ResolvedTargets::default(),
                preflight: &bad_preflight,
                ledger: None,
                apm_manifest: None,
                target_update_override: None,
            }),
            Err(AppError::Symlink(_))
        ));
        Ok(())
    }
}
