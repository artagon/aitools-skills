use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json, to_value};
use yaml_serde::Value as YamlValue;

use crate::backend::ApmBackend;
use crate::cli::DoctorArgs;
use crate::commands::AppContext;
use crate::discovery::{DiscoveryOptions, discover_tap_formulae};
use crate::error::{AppError, Diagnostic, DiagnosticCode, Severity};
use crate::ledger::{BackendKind, Ledger, read_ledger_for_scope};
use crate::output::CommandReport;
use crate::preflight::{DestOrigin, classify_destination};
use crate::targets::{BackendChoice, HarnessId, Scope};
use crate::yaml_edit::{ApmManifestState, inspect_apm_manifest};

/// Execute `aitools-skills doctor` (read-only diagnostics for `apm`, shadowing,
/// Homebrew discovery, `apm.yml` health, partial-rollback leftovers, dual-scope duplicates,
/// broken symlinks, and orphan ledger entries).
pub fn run(ctx: &AppContext, _args: &DoctorArgs) -> Result<CommandReport, AppError> {
    let config = &ctx.config;
    let mut diagnostics = Vec::new();
    let mut checks: Vec<Value> = Vec::new();
    let mut human_lines = vec![format!(
        "Doctor (scope: {}, tap: {})",
        config.scope,
        config.tap.escape_debug()
    )];

    // 1. OpenAPM probe & PATH shadowing check (`--dry-run` scans PATH only; never spawns `apm`).
    let apm_probe = if config.dry_run {
        ApmBackend::probe_path_only(&ctx.env)
    } else {
        ApmBackend::probe(&ctx.env)?
    };
    let apm_shadowed = !apm_probe.shadowed_paths.is_empty();
    if !apm_probe.available {
        if config.backend == BackendChoice::Apm {
            diagnostics.push(
                Diagnostic::error(
                    DiagnosticCode::ApmUnavailable,
                    "OpenAPM (`apm`) executable was not found on PATH (required by `--backend apm`)",
                )
                .with_hint(
                    "Install OpenAPM via `brew install apm`, or switch to `--backend auto` or `--backend symlink`",
                ),
            );
            push_check(
                &mut checks,
                &mut human_lines,
                "apm-probe",
                "error",
                "OpenAPM (`apm`) not found on PATH while `--backend apm` is active",
            );
        } else {
            diagnostics.push(
                Diagnostic::info(
                    DiagnosticCode::ApmUnavailable,
                    "OpenAPM (`apm`) was not found on PATH; native symlink backend will be used",
                )
                .with_hint(
                    "Install OpenAPM via `brew install apm` for lockfiles and `apm audit --ci`",
                ),
            );
            push_check(
                &mut checks,
                &mut human_lines,
                "apm-probe",
                "info",
                "OpenAPM (`apm`) not found on PATH (native symlink backend available)",
            );
        }
    } else if apm_shadowed {
        let active = apm_probe
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "apm".to_owned());
        let shadowed_list: Vec<String> = apm_probe
            .shadowed_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let mut diag = Diagnostic::warning(
            DiagnosticCode::ApmUnavailable,
            format!(
                "multiple `apm` binaries found on PATH: `{active}` shadows {}",
                shadowed_list.join(", ")
            ),
        )
        .with_hint(
            "Verify PATH precedence so the intended OpenAPM binary (`microsoft/apm/apm` vs `homebrew/core/apm`) is active",
        );
        if let Some(active_path) = &apm_probe.path {
            diag = diag.with_path(active_path);
        }
        diagnostics.push(diag);
        push_check(
            &mut checks,
            &mut human_lines,
            "apm-probe",
            "warn",
            format!(
                "apm {} at `{active}` shadows {} other executable(s)",
                apm_probe.version.as_deref().unwrap_or("unknown"),
                apm_probe.shadowed_paths.len()
            ),
        );
    } else {
        push_check(
            &mut checks,
            &mut human_lines,
            "apm-probe",
            "ok",
            format!(
                "apm {} at `{}`",
                apm_probe.version.as_deref().unwrap_or("unknown"),
                apm_probe
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "apm".to_owned())
            ),
        );
    }

    // 2. Homebrew prefix & tap discovery.
    let discovery_opts = DiscoveryOptions {
        tap: config.tap.clone(),
        include_generic: true,
        include_contributor: false,
        include_passive_assets: false,
        compute_hashes: false,
        only_formulae: config.formulae.clone(),
        exclude_formulae: config.exclude.clone(),
    };
    let discovery = discover_tap_formulae(&ctx.paths, &discovery_opts)?;
    let opt_dir_exists = ctx.paths.brew_opt_dir().is_dir();
    let total_skills: usize = discovery.formulae.values().map(|f| f.skills.len()).sum();
    let discovery_errors = discovery
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    diagnostics.extend(discovery.diagnostics.iter().cloned());

    let brew_status = if discovery_errors > 0 {
        "error"
    } else if !opt_dir_exists || !discovery.diagnostics.is_empty() {
        "warn"
    } else {
        "ok"
    };
    push_check(
        &mut checks,
        &mut human_lines,
        "brew-discovery",
        brew_status,
        format!(
            "prefix `{}` ({:?}), {} tap formula(e), {} skill(s)",
            ctx.paths.brew_prefix.display(),
            ctx.paths.brew_prefix_source,
            discovery.formulae.len(),
            total_skills
        ),
    );

    // 3. Detected agent CLIs.
    let detected = ctx.registry.detect_installed(&ctx.paths, &ctx.env)?;
    let mut detected_targets = Vec::new();
    for &id in &detected {
        if let Some(spec) = ctx.registry.get(id) {
            let dest = ctx.registry.destination_dir(
                id,
                &ctx.paths,
                &ctx.env,
                config.scope,
                config.legacy_skill_paths,
            );
            detected_targets.push(json!({
                "id": spec.id,
                "display_name": spec.display_name,
                "apm_target": spec.apm_target,
                "destination_dir": to_value(dest)?,
            }));
        }
    }
    push_check(
        &mut checks,
        &mut human_lines,
        "detected-targets",
        if detected.is_empty() { "info" } else { "ok" },
        if detected.is_empty() {
            "no agent CLIs detected on PATH or config roots (fallback: agent-skills)".to_owned()
        } else {
            let names: Vec<&str> = detected.iter().map(|id| id.as_str()).collect();
            format!("detected {} harness(es): {}", names.len(), names.join(", "))
        },
    );

    // Load both scope ledgers read-only unlocked (never create state dirs or lock files).
    let user_ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
    let user_ledger = match read_ledger_for_scope(&user_ledger_path, Scope::User, None) {
        Ok(ledger) => ledger,
        Err(err) => {
            diagnostics.push(
                Diagnostic::error(
                    DiagnosticCode::InvalidPackageManifest,
                    format!(
                        "failed to read user ledger `{}`: {err}",
                        user_ledger_path.display()
                    ),
                )
                .with_path(&user_ledger_path),
            );
            None
        }
    };
    let project_ledger_path = Ledger::ledger_path(&ctx.paths, Scope::Project);
    let project_ledger = match read_ledger_for_scope(
        &project_ledger_path,
        Scope::Project,
        Some(&ctx.paths.project_dir),
    ) {
        Ok(ledger) => ledger,
        Err(err) => {
            diagnostics.push(
                Diagnostic::error(
                    DiagnosticCode::InvalidPackageManifest,
                    format!(
                        "failed to read project ledger `{}`: {err}",
                        project_ledger_path.display()
                    ),
                )
                .with_path(&project_ledger_path),
            );
            None
        }
    };

    // 4. `apm.yml` health, offline check, target drift, and partial-rollback leftovers (user & project).
    let user_apm_health = inspect_scope_apm_health(
        Scope::User,
        &ctx.paths.user_apm_dir(),
        &ctx.paths.user_apm_manifest(),
        user_ledger.as_ref(),
        config.offline,
        &mut diagnostics,
        &mut checks,
        &mut human_lines,
    )?;
    let project_apm_health = inspect_scope_apm_health(
        Scope::Project,
        &ctx.paths.project_dir,
        &ctx.paths.project_apm_manifest(),
        project_ledger.as_ref(),
        config.offline,
        &mut diagnostics,
        &mut checks,
        &mut human_lines,
    )?;

    // 5. Dual-scope duplicate detection (same skill deployed in BOTH user and project scope).
    let dual_scope_duplicates = detect_dual_scope_duplicates(
        ctx,
        user_ledger.as_ref(),
        project_ledger.as_ref(),
        &mut diagnostics,
    )?;
    if dual_scope_duplicates.is_empty() {
        push_check(
            &mut checks,
            &mut human_lines,
            "dual-scope-duplicates",
            "ok",
            "no skills duplicated across both user and project scopes",
        );
    } else {
        push_check(
            &mut checks,
            &mut human_lines,
            "dual-scope-duplicates",
            "warn",
            format!(
                "{} skill(s) deployed in both user and project scopes",
                dual_scope_duplicates.len()
            ),
        );
    }

    // 6. Broken symlinks, foreign symlinks, and orphan ledger entries.
    let mut broken_count = 0usize;
    let mut foreign_count = 0usize;
    let mut orphan_count = 0usize;
    let mut inspected_paths = BTreeSet::new();

    for (scope, ledger_opt) in [
        (Scope::User, user_ledger.as_ref()),
        (Scope::Project, project_ledger.as_ref()),
    ] {
        let Some(ledger) = ledger_opt else {
            continue;
        };
        for (formula_name, entry) in &ledger.entries {
            let in_filter = (config.formulae.is_empty()
                || config.formulae.iter().any(|f| f == formula_name))
                && !config.exclude.iter().any(|f| f == formula_name);
            if !in_filter {
                continue;
            }
            if !discovery.formulae.contains_key(formula_name) {
                orphan_count += 1;
                diagnostics.push(
                    Diagnostic::warning(
                        DiagnosticCode::OrphanLedgerEntry,
                        format!(
                            "{scope}-scope ledger tracks uninstalled tap formula `{formula_name}`"
                        ),
                    )
                    .with_formula(formula_name)
                    .with_hint("Run `aitools-skills prune` to clean up uninstalled tap formulae"),
                );
            }

            for (skill_name, record) in &entry.skills {
                for dep in &record.deployments {
                    inspected_paths.insert(dep.path.clone());
                    match classify_destination(&ctx.paths, &dep.path, Some(ledger))? {
                        DestOrigin::BrokenSymlink {
                            link_target,
                            is_homebrew_owned,
                            ..
                        } => {
                            broken_count += 1;
                            diagnostics.push(
                                Diagnostic::warning(
                                    DiagnosticCode::BrokenSymlink,
                                    format!(
                                        "{scope}-scope broken symlink `{}` -> `{}`",
                                        dep.path.display(),
                                        link_target.display()
                                    ),
                                )
                                .with_formula(formula_name)
                                .with_skill(skill_name)
                                .with_target(dep.target.as_str())
                                .with_path(&dep.path)
                                .with_hint(if is_homebrew_owned {
                                    "Run `aitools-skills prune` or `aitools-skills sync` to repair"
                                } else {
                                    "Remove or retarget the broken external symlink"
                                }),
                            );
                        }
                        DestOrigin::ForeignSymlink { link_target, .. } => {
                            foreign_count += 1;
                            diagnostics.push(
                                Diagnostic::warning(
                                    DiagnosticCode::ForeignSymlinkConflict,
                                    format!(
                                        "{scope}-scope foreign symlink `{}` -> `{}` shadows ledger deployment",
                                        dep.path.display(),
                                        link_target.display()
                                    ),
                                )
                                .with_formula(formula_name)
                                .with_skill(skill_name)
                                .with_target(dep.target.as_str())
                                .with_path(&dep.path),
                            );
                        }
                        DestOrigin::SymlinkedAncestor { ancestor } => {
                            foreign_count += 1;
                            diagnostics.push(
                                Diagnostic::warning(
                                    DiagnosticCode::ForeignSymlinkConflict,
                                    format!(
                                        "{scope}-scope deployment `{}` has symlinked ancestor `{}`",
                                        dep.path.display(),
                                        ancestor.display()
                                    ),
                                )
                                .with_formula(formula_name)
                                .with_skill(skill_name)
                                .with_target(dep.target.as_str())
                                .with_path(ancestor),
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Also scan existing live skill directories for untracked broken Homebrew symlinks.
    broken_count += scan_untracked_broken_homebrew_symlinks(
        ctx,
        &inspected_paths,
        user_ledger.as_ref(),
        project_ledger.as_ref(),
        &mut diagnostics,
    )?;

    let link_ledger_status = if broken_count > 0 || foreign_count > 0 || orphan_count > 0 {
        "warn"
    } else {
        "ok"
    };
    push_check(
        &mut checks,
        &mut human_lines,
        "links-and-ledger",
        link_ledger_status,
        format!(
            "{broken_count} broken symlink(s), {foreign_count} foreign symlink(s), {orphan_count} orphan ledger entr(y/ies)"
        ),
    );

    diagnostics.sort();
    diagnostics.dedup();

    let ok_checks = count_check_status(&checks, "ok");
    let info_checks = count_check_status(&checks, "info");
    let warn_checks = count_check_status(&checks, "warn");
    let error_checks = count_check_status(&checks, "error");
    let warnings = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    let errors = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();

    let data = json!({
        "scope": config.scope,
        "apm": {
            "available": apm_probe.available,
            "path": to_value(&apm_probe.path)?,
            "version": apm_probe.version,
            "shadowed_paths": to_value(&apm_probe.shadowed_paths)?,
            "shadowed": apm_shadowed,
        },
        "brew": {
            "prefix": to_value(&ctx.paths.brew_prefix)?,
            "prefix_source": ctx.paths.brew_prefix_source,
            "opt_dir_exists": opt_dir_exists,
            "tap": discovery.tap,
            "formulae": discovery.formulae.len(),
            "skills": total_skills,
        },
        "detected_targets": detected_targets,
        "apm_manifests": {
            "user": user_apm_health,
            "project": project_apm_health,
        },
        "dual_scope_duplicates": dual_scope_duplicates,
        "checks": checks,
        "summary": {
            "total_checks": checks.len(),
            "ok": ok_checks,
            "info": info_checks,
            "warn": warn_checks,
            "error": error_checks,
            "broken_symlinks": broken_count,
            "foreign_symlinks": foreign_count,
            "orphan_ledger_entries": orphan_count,
            "dual_scope_duplicates": dual_scope_duplicates.len(),
            "warnings": warnings,
            "errors": errors,
        },
    });

    let mut report = CommandReport::new("doctor", config.dry_run, data);
    report.human_lines = human_lines;
    report.diagnostics = diagnostics;
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn inspect_scope_apm_health(
    scope: Scope,
    apm_dir: &Path,
    manifest_path: &Path,
    ledger: Option<&Ledger>,
    offline: bool,
    diagnostics: &mut Vec<Diagnostic>,
    checks: &mut Vec<Value>,
    human_lines: &mut Vec<String>,
) -> Result<Value, AppError> {
    let check_name = format!("apm-health-{scope}");
    let mut issues = 0usize;
    let mut parse_error: Option<String> = None;

    let manifest_state = match inspect_apm_manifest(manifest_path) {
        Ok(state) => Some(state),
        Err(err) => {
            issues += 1;
            parse_error = Some(err.to_string());
            diagnostics.push(
                Diagnostic::error(
                    DiagnosticCode::InvalidPackageManifest,
                    format!(
                        "{scope}-scope `{}` failed to parse: {err}",
                        manifest_path.display()
                    ),
                )
                .with_path(manifest_path),
            );
            None
        }
    };

    let manifest_exists = manifest_state.as_ref().is_some_and(|s| s.exists);
    let mut remote_deps_count = 0usize;
    let mut target_drift = false;

    if let Some(state) = manifest_state.as_ref()
        && state.exists
    {
        remote_deps_count = state.remote_apm_deps.len();
        if !state.remote_apm_deps.is_empty() {
            let detail = format!(
                "{scope}-scope `{}` references {} remote APM dependenc{}: {}",
                manifest_path.display(),
                remote_deps_count,
                if remote_deps_count == 1 { "y" } else { "ies" },
                state.remote_apm_deps.join(", ")
            );
            if offline {
                issues += 1;
                diagnostics.push(
                    Diagnostic::warning(DiagnosticCode::OfflineRemoteDeps, detail)
                        .with_path(manifest_path)
                        .with_hint(
                            "Use `--backend symlink` or disable `--offline` to allow remote APM dependencies",
                        ),
                );
            } else {
                diagnostics.push(
                    Diagnostic::info(DiagnosticCode::OfflineRemoteDeps, detail)
                        .with_path(manifest_path),
                );
            }
        }
    }

    if let Some(ledger_ref) = ledger {
        let managed = &ledger_ref.options.managed_apm_targets;
        let has_apm_entries = ledger_ref
            .entries
            .values()
            .any(|entry| entry.backend == BackendKind::Apm);
        if !managed.is_empty() || has_apm_entries {
            match manifest_state.as_ref() {
                Some(state) if state.exists => {
                    let manifest_set: BTreeSet<String> = state.targets.iter().cloned().collect();
                    if manifest_set != *managed {
                        target_drift = true;
                        issues += 1;
                        diagnostics.push(
                            Diagnostic::warning(
                                DiagnosticCode::ApmTargetDrift,
                                format!(
                                    "{scope}-scope `{}` targets [{}] differ from ledger managed_apm_targets [{}]",
                                    manifest_path.display(),
                                    state.targets.join(", "),
                                    managed.iter().cloned().collect::<Vec<_>>().join(", ")
                                ),
                            )
                            .with_path(manifest_path)
                            .with_hint("Run `aitools-skills sync` to reconcile `apm.yml` targets"),
                        );
                    }
                }
                Some(_) => {
                    target_drift = true;
                    issues += 1;
                    diagnostics.push(
                        Diagnostic::warning(
                            DiagnosticCode::ApmTargetDrift,
                            format!(
                                "{scope}-scope ledger tracks managed APM targets but `{}` does not exist",
                                manifest_path.display()
                            ),
                        )
                        .with_path(manifest_path)
                        .with_hint("Run `aitools-skills sync` to recreate or reconcile `apm.yml`"),
                    );
                }
                None => {}
            }
        }
    }

    let leftovers = detect_partial_rollback_leftovers(
        scope,
        apm_dir,
        manifest_path,
        manifest_state.as_ref(),
        diagnostics,
    )?;
    issues += leftovers.len();

    let status = if parse_error.is_some() {
        "error"
    } else if issues > 0 {
        "warn"
    } else {
        "ok"
    };
    if manifest_exists || issues > 0 || ledger.is_some() {
        push_check(
            checks,
            human_lines,
            &check_name,
            status,
            format!(
                "{} (exists: {}, remote_deps: {}, target_drift: {}, leftovers: {})",
                manifest_path.display(),
                manifest_exists,
                remote_deps_count,
                target_drift,
                leftovers.len()
            ),
        );
    } else {
        push_check(
            checks,
            human_lines,
            &check_name,
            "ok",
            format!("no {scope}-scope apm.yml or leftovers present"),
        );
    }

    Ok(json!({
        "path": to_value(manifest_path)?,
        "exists": manifest_exists,
        "targets": manifest_state.as_ref().map(|s| &s.targets),
        "remote_dep_count": remote_deps_count,
        "target_drift": target_drift,
        "leftovers": leftovers,
        "parse_error": parse_error,
    }))
}

fn detect_partial_rollback_leftovers(
    scope: Scope,
    apm_dir: &Path,
    manifest_path: &Path,
    manifest_state: Option<&ApmManifestState>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Vec<Value>, AppError> {
    let mut leftovers = Vec::new();
    let declared_local_names: BTreeSet<String> = manifest_state
        .filter(|state| state.exists)
        .map(|state| {
            state
                .local_apm_deps
                .iter()
                .filter_map(|dep| local_dep_basename(dep))
                .collect()
        })
        .unwrap_or_default();

    // 1. Check `apm_modules/_local/<entry>` without matching `apm.yml` local dependency.
    let local_modules_dir = apm_dir.join("apm_modules").join("_local");
    if local_modules_dir.is_dir() {
        for name in sorted_child_names(&local_modules_dir)? {
            if !declared_local_names.contains(&name) {
                let entry_path = local_modules_dir.join(&name);
                diagnostics.push(
                    Diagnostic::warning(
                        DiagnosticCode::OrphanLedgerEntry,
                        format!(
                            "{scope}-scope partial-rollback leftover `{}` has no matching local dependency in `{}`",
                            entry_path.display(),
                            manifest_path.display()
                        ),
                    )
                    .with_path(&entry_path)
                    .with_hint(
                        "Run `aitools-skills sync` or remove stale `apm_modules/_local/` leftovers",
                    ),
                );
                leftovers.push(json!({
                    "kind": "orphan-local-module",
                    "name": name,
                    "path": to_value(&entry_path)?,
                }));
            }
        }
    }

    // 2. Check stale `.bak` backup files left behind by interrupted operations.
    let mut bak_paths = BTreeSet::new();
    for candidate in ["apm.yml.bak", "apm.lock.yaml.bak", "apm.lock.yml.bak"] {
        let path = apm_dir.join(candidate);
        if fs::symlink_metadata(&path).is_ok() {
            bak_paths.insert(path);
        }
    }
    if scope == Scope::User && apm_dir.is_dir() {
        for name in sorted_child_names(apm_dir)? {
            if name.ends_with(".bak") {
                bak_paths.insert(apm_dir.join(name));
            }
        }
    }
    for bak_path in bak_paths {
        diagnostics.push(
            Diagnostic::warning(
                DiagnosticCode::OrphanLedgerEntry,
                format!(
                    "{scope}-scope stale backup file `{}` suggests a partial or rolled-back APM edit",
                    bak_path.display()
                ),
            )
            .with_path(&bak_path)
            .with_hint("Verify `apm.yml` contents and remove the stale `.bak` file"),
        );
        leftovers.push(json!({
            "kind": "stale-backup",
            "path": to_value(&bak_path)?,
        }));
    }

    // 3. Check stale `apm.lock.yaml` / `apm.lock.yml` mismatch.
    for lock_name in ["apm.lock.yaml", "apm.lock.yml"] {
        let lock_path = apm_dir.join(lock_name);
        if !lock_path.is_file() {
            continue;
        }
        let manifest_exists = manifest_state.is_some_and(|s| s.exists);
        if !manifest_exists {
            diagnostics.push(
                Diagnostic::warning(
                    DiagnosticCode::OrphanLedgerEntry,
                    format!(
                        "{scope}-scope stale lockfile `{}` exists without `{}`",
                        lock_path.display(),
                        manifest_path.display()
                    ),
                )
                .with_path(&lock_path)
                .with_hint("Remove the orphaned lockfile or re-run `aitools-skills sync`"),
            );
            leftovers.push(json!({
                "kind": "orphan-lockfile",
                "path": to_value(&lock_path)?,
            }));
            continue;
        }

        if let Ok(raw_lock) = fs::read_to_string(&lock_path) {
            let stale_lock_locals =
                find_unmatched_lockfile_locals(&raw_lock, &declared_local_names);
            for stale_name in stale_lock_locals {
                diagnostics.push(
                    Diagnostic::warning(
                        DiagnosticCode::OrphanLedgerEntry,
                        format!(
                            "{scope}-scope lockfile `{}` references local package `{stale_name}` absent from `{}`",
                            lock_path.display(),
                            manifest_path.display()
                        ),
                    )
                    .with_path(&lock_path)
                    .with_hint("Run `aitools-skills sync` or refresh `apm.lock.yaml`"),
                );
                leftovers.push(json!({
                    "kind": "lockfile-mismatch",
                    "name": stale_name,
                    "path": to_value(&lock_path)?,
                }));
            }
        }
    }

    Ok(leftovers)
}

fn find_unmatched_lockfile_locals(
    raw_lock: &str,
    declared_local_names: &BTreeSet<String>,
) -> Vec<String> {
    let Ok(parsed) = yaml_serde::from_str::<YamlValue>(raw_lock) else {
        return Vec::new();
    };
    let mut local_refs = BTreeSet::new();
    collect_lockfile_local_names(&parsed, &mut local_refs);
    local_refs
        .into_iter()
        .filter(|name| !declared_local_names.contains(name))
        .collect()
}

fn collect_lockfile_local_names(value: &YamlValue, out: &mut BTreeSet<String>) {
    match value {
        YamlValue::String(text) => {
            if let Some(after) = text.split("apm_modules/_local/").nth(1) {
                let name = after.split('/').next().unwrap_or("").trim();
                if !name.is_empty() {
                    out.insert(name.to_owned());
                }
            } else if let Some(after) = text.strip_prefix("_local/") {
                let name = after.split('/').next().unwrap_or("").trim();
                if !name.is_empty() {
                    out.insert(name.to_owned());
                }
            }
        }
        YamlValue::Sequence(items) => {
            for item in items {
                collect_lockfile_local_names(item, out);
            }
        }
        YamlValue::Mapping(map) => {
            for (k, v) in map {
                collect_lockfile_local_names(k, out);
                collect_lockfile_local_names(v, out);
            }
        }
        _ => {}
    }
}

fn local_dep_basename(dep: &str) -> Option<String> {
    let trimmed = dep.trim();
    let stripped = trimmed
        .strip_prefix("file://")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    Path::new(stripped)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn detect_dual_scope_duplicates(
    ctx: &AppContext,
    user_ledger: Option<&Ledger>,
    project_ledger: Option<&Ledger>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Vec<Value>, AppError> {
    let user_skills = collect_scope_deployed_skills(ctx, Scope::User, user_ledger)?;
    let project_skills = collect_scope_deployed_skills(ctx, Scope::Project, project_ledger)?;

    let mut duplicates = Vec::new();
    for (skill_name, user_paths) in &user_skills {
        let Some(project_paths) = project_skills.get(skill_name) else {
            continue;
        };
        // Avoid false positives if user and project paths resolve to the exact same directory.
        let distinct_project: Vec<&PathBuf> = project_paths
            .iter()
            .filter(|p| !user_paths.contains(*p))
            .collect();
        if distinct_project.is_empty() {
            continue;
        }

        let user_list: Vec<String> = user_paths.iter().map(|p| p.display().to_string()).collect();
        let project_list: Vec<String> = distinct_project
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let mut diag = Diagnostic::warning(
            DiagnosticCode::SkillCollision,
            format!(
                "skill `{skill_name}` is deployed in both user scope ({}) and project scope ({})",
                user_list.join(", "),
                project_list.join(", ")
            ),
        )
        .with_skill(skill_name)
        .with_hint(
            "Keep each skill in either user scope or project scope to avoid ambiguous agent precedence",
        );
        if let Some(first_project) = distinct_project.first() {
            diag = diag.with_path(*first_project);
        }
        diagnostics.push(diag);

        duplicates.push(json!({
            "skill": skill_name,
            "user_paths": to_value(user_paths)?,
            "project_paths": to_value(&distinct_project)?,
        }));
    }

    Ok(duplicates)
}

fn collect_scope_deployed_skills(
    ctx: &AppContext,
    scope: Scope,
    ledger: Option<&Ledger>,
) -> Result<BTreeMap<String, BTreeSet<PathBuf>>, AppError> {
    let mut skills: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();

    if let Some(ledger_ref) = ledger {
        for entry in ledger_ref.entries.values() {
            for (skill_name, record) in &entry.skills {
                for dep in &record.deployments {
                    if fs::symlink_metadata(&dep.path).is_ok() {
                        skills
                            .entry(skill_name.clone())
                            .or_default()
                            .insert(dep.path.clone());
                    }
                }
            }
        }
    }

    // Also inspect existing harness skill directories (strictly read-only, never creating dirs).
    let mut dirs_to_scan = BTreeSet::new();
    for id in HarnessId::ALL {
        for legacy in [false, true] {
            if let Some(dir) = ctx
                .registry
                .destination_dir(id, &ctx.paths, &ctx.env, scope, legacy)
            {
                dirs_to_scan.insert(dir);
            }
        }
    }

    for dir in dirs_to_scan {
        if !dir.is_dir() {
            continue;
        }
        for child_name in sorted_child_names(&dir)? {
            let entry_path = dir.join(&child_name);
            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            let is_skill = (meta.file_type().is_symlink() || meta.is_dir())
                && entry_path.join("SKILL.md").is_file();
            if is_skill {
                skills.entry(child_name).or_default().insert(entry_path);
            }
        }
    }

    Ok(skills)
}

fn scan_untracked_broken_homebrew_symlinks(
    ctx: &AppContext,
    already_inspected: &BTreeSet<PathBuf>,
    user_ledger: Option<&Ledger>,
    project_ledger: Option<&Ledger>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<usize, AppError> {
    let mut broken = 0usize;
    for (scope, ledger_opt) in [(Scope::User, user_ledger), (Scope::Project, project_ledger)] {
        let mut dirs = BTreeSet::new();
        for id in HarnessId::ALL {
            for legacy in [false, true] {
                if let Some(dir) = ctx
                    .registry
                    .destination_dir(id, &ctx.paths, &ctx.env, scope, legacy)
                {
                    dirs.insert(dir);
                }
            }
        }
        for dir in dirs {
            if !dir.is_dir() {
                continue;
            }
            for child in sorted_child_names(&dir)? {
                let path = dir.join(&child);
                if already_inspected.contains(&path) {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_symlink() || fs::metadata(&path).is_ok() {
                    continue;
                }
                if let DestOrigin::BrokenSymlink {
                    link_target,
                    is_homebrew_owned: true,
                    ..
                } = classify_destination(&ctx.paths, &path, ledger_opt)?
                {
                    broken += 1;
                    diagnostics.push(
                        Diagnostic::warning(
                            DiagnosticCode::BrokenSymlink,
                            format!(
                                "untracked broken Homebrew symlink `{}` -> `{}`",
                                path.display(),
                                link_target.display()
                            ),
                        )
                        .with_skill(&child)
                        .with_path(&path)
                        .with_hint("Run `aitools-skills prune` or remove the dangling symlink"),
                    );
                }
            }
        }
    }
    Ok(broken)
}

fn sorted_child_names(dir: &Path) -> Result<Vec<String>, AppError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(AppError::io(dir, err)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| AppError::io(dir, err))?;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

fn push_check(
    checks: &mut Vec<Value>,
    human_lines: &mut Vec<String>,
    name: &str,
    status: &str,
    message: impl Into<String>,
) {
    let msg = message.into();
    human_lines.push(format!("  [{status}] {name}: {msg}"));
    checks.push(json!({
        "name": name,
        "status": status,
        "message": msg,
    }));
}

fn count_check_status(checks: &[Value], status: &str) -> usize {
    checks
        .iter()
        .filter(|check| check.get("status").and_then(Value::as_str) == Some(status))
        .count()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;
    use crate::config::EffectiveConfig;
    use crate::error::ExitCode;
    use crate::ledger::{LedgerEntry, LedgerSourceKind, SkillDeployment, SkillLedgerRecord};
    use crate::paths::{AppPaths, EnvSource, MapEnv};
    use crate::targets::HarnessRegistry;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn context_with_path(root: &Path, path_env: &std::ffi::OsStr) -> Result<AppContext, AppError> {
        let env = EnvSource::Map(
            MapEnv::new()
                .with("HOME", root.join("home"))
                .with("XDG_CONFIG_HOME", root.join("config"))
                .with("XDG_STATE_HOME", root.join("state"))
                .with("XDG_CACHE_HOME", root.join("cache"))
                .with("PATH", path_env.to_os_string()),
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

    fn write_executable(path: &Path, script: &str) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, script)?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    #[test]
    fn clean_environment_never_creates_files_or_dirs() -> TestResult {
        let tmp = TempDir::new()?;
        let empty_bin = tmp.path().join("empty-bin");
        let ctx = context_with_path(tmp.path(), empty_bin.as_os_str())?;

        let report = run(&ctx, &DoctorArgs::default())?;
        assert_eq!(report.command, "doctor");
        assert!(!report.dry_run);
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(report.data["apm"]["available"], false);

        assert!(!ctx.paths.home.exists());
        assert!(!ctx.paths.xdg_state_home.exists());
        assert!(!ctx.paths.xdg_cache_home.exists());
        assert!(!ctx.paths.project_dir.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dry_run_scans_path_without_spawning_apm_and_reports_dry_run() -> TestResult {
        // R8-01: `doctor --dry-run` must never spawn `apm --version`.
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let spawned = root.join("apm-spawned.log");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\necho 'apm 0.35.0'\n",
            spawned.display()
        );
        write_executable(&root.join("bin1/apm"), &script)?;
        write_executable(&root.join("bin2/apm"), &script)?;
        let joined = std::env::join_paths([root.join("bin1"), root.join("bin2")])?;
        let mut ctx = context_with_path(&root, joined.as_os_str())?;
        ctx.config.dry_run = true;

        let report = run(&ctx, &DoctorArgs::default())?;
        assert!(report.dry_run);
        assert_eq!(report.data["apm"]["available"], true);
        assert!(report.data["apm"]["version"].is_null());
        assert_eq!(report.data["apm"]["path"], to_value(root.join("bin1/apm"))?);
        assert_eq!(report.data["apm"]["shadowed"], true);
        assert!(!spawned.exists(), "dry-run must never spawn `apm`");

        ctx.config.dry_run = false;
        let live = run(&ctx, &DoctorArgs::default())?;
        assert!(!live.dry_run);
        assert_eq!(live.data["apm"]["version"], "apm 0.35.0");
        assert_eq!(fs::read_to_string(&spawned)?, "--version\n");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn detects_shadowed_apm_leftovers_dual_scope_duplicates_broken_link_and_orphan_ledger()
    -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let bin1 = root.join("bin1");
        let bin2 = root.join("bin2");
        write_executable(
            &bin1.join("apm"),
            "#!/bin/sh\necho 'apm 0.35.0-microsoft'\nexit 0\n",
        )?;
        write_executable(
            &bin2.join("apm"),
            "#!/bin/sh\necho 'apm 0.35.0-homebrew'\nexit 0\n",
        )?;
        let joined_path = std::env::join_paths([&bin1, &bin2])?;
        let mut ctx = context_with_path(&root, joined_path.as_os_str())?;
        ctx.config.offline = true;
        fs::create_dir_all(ctx.paths.brew_opt_dir())?;

        // Partial-rollback leftover in ~/.apm/apm_modules/_local/stale-pkg + remote dep under --offline.
        let user_apm_dir = ctx.paths.user_apm_dir();
        fs::create_dir_all(user_apm_dir.join("apm_modules/_local/stale-pkg"))?;
        fs::write(
            ctx.paths.user_apm_manifest(),
            "name: user\ntargets:\n  - claude\ndependencies:\n  apm:\n    - https://user:secretpass@example.com/org/repo?token=xyz\n",
        )?;
        fs::write(user_apm_dir.join("apm.yml.bak"), "name: backup\n")?;
        fs::write(
            user_apm_dir.join("apm.lock.yaml"),
            "dependencies:\n  - path: apm_modules/_local/orphan-locked\n",
        )?;

        // Dual-scope duplicate skill (`shared-skill`) in BOTH ~/.claude/skills and <project>/.claude/skills.
        let user_skill = ctx.paths.home.join(".claude/skills/shared-skill");
        let project_skill = ctx.paths.project_dir.join(".claude/skills/shared-skill");
        fs::create_dir_all(&user_skill)?;
        fs::write(user_skill.join("SKILL.md"), "# User copy\n")?;
        fs::create_dir_all(&project_skill)?;
        fs::write(project_skill.join("SKILL.md"), "# Project copy\n")?;

        // Broken symlink + orphan ledger entry for uninstalled formula `ghost-formula`.
        let broken_link = ctx.paths.home.join(".claude/skills/ghost-skill");
        let missing_opt = ctx
            .paths
            .brew_opt_dir()
            .join("ghost-formula/share/ghost-formula/skills/ghost-skill");
        symlink(&missing_opt, &broken_link)?;

        let mut ledger = Ledger::new(Scope::User, None, ctx.paths.brew_prefix.clone());
        ledger.entries.insert(
            "ghost-formula".to_owned(),
            LedgerEntry {
                formula: "ghost-formula".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: ctx
                    .paths
                    .brew_opt_dir()
                    .join("ghost-formula/share/ghost-formula"),
                source_sha256: String::new(),
                skills: BTreeMap::from([(
                    "ghost-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: String::new(),
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Symlink,
                            path: broken_link,
                            link_target: Some(missing_opt),
                        }],
                    },
                )]),
            },
        );
        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
        if let Some(parent) = ledger_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&ledger_path, serde_json::to_string_pretty(&ledger)?)?;

        let report = run(&ctx, &DoctorArgs::default())?;

        // 1. Shadowed apm detected.
        assert_eq!(report.data["apm"]["available"], true);
        assert_eq!(report.data["apm"]["shadowed"], true);
        assert!(
            report.diagnostics.iter().any(
                |d| d.code == DiagnosticCode::ApmUnavailable && d.severity == Severity::Warning
            )
        );

        // 2. Partial-rollback leftovers detected.
        let leftovers = report.data["apm_manifests"]["user"]["leftovers"]
            .as_array()
            .ok_or("leftovers should be an array")?;
        assert!(
            leftovers
                .iter()
                .any(|l| l["kind"] == "orphan-local-module" && l["name"] == "stale-pkg")
        );
        assert!(leftovers.iter().any(|l| l["kind"] == "stale-backup"));
        assert!(
            leftovers
                .iter()
                .any(|l| l["kind"] == "lockfile-mismatch" && l["name"] == "orphan-locked")
        );

        // 3. Offline remote deps warned without leaking credentials.
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::OfflineRemoteDeps)
        );
        let serialized = serde_json::to_string(&report)?;
        assert!(!serialized.contains("secretpass"));
        assert!(!serialized.contains("token=xyz"));

        // 4. Dual-scope duplicate detected.
        assert_eq!(report.data["summary"]["dual_scope_duplicates"], 1);
        assert_eq!(
            report.data["dual_scope_duplicates"][0]["skill"],
            "shared-skill"
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::SkillCollision)
        );

        // 5. Broken symlink and orphan ledger entry detected.
        assert_eq!(report.data["summary"]["broken_symlinks"], 1);
        assert_eq!(report.data["summary"]["orphan_ledger_entries"], 1);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::BrokenSymlink)
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::OrphanLedgerEntry)
        );

        // Never created cache dir or lock file.
        assert!(!ctx.paths.xdg_cache_home.exists());
        assert!(!ctx.paths.ledger_lock_file().exists());
        Ok(())
    }
}
