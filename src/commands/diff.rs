use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, to_value};
use similar::TextDiff;

use crate::backend::{HybridPlanner, PlanInput, SyncAction};
use crate::cli::DiffArgs;
use crate::commands::AppContext;
use crate::commands::sync::find_apm_on_path;
use crate::discovery::{DiscoveryOptions, DiscoveryResult, discover_tap_formulae};
use crate::error::{AppError, Diagnostic, DiagnosticCode};
use crate::ledger::{BackendKind, Ledger, read_ledger_for_scope};
use crate::output::CommandReport;
use crate::preflight::{PreflightOptions, PreflightReport, run_preflight};
use crate::targets::{
    BackendChoice, HarnessId, ResolvedTargets, RoutingBackend, Scope, TargetResolveRequest,
};
use crate::yaml_edit::{TargetUpdateMode, inspect_apm_manifest, reconcile_apm_manifest};

/// Execute `aitools-skills diff` (100% read-only plan and unified diffs; never invokes `apm`
/// install, uninstall, audit, or dry-run).
pub fn run(ctx: &AppContext, args: &DiffArgs) -> Result<CommandReport, AppError> {
    let config = &ctx.config;
    let include_contributor = args.contributor || config.contributor;
    let dedupe_identical = args.dedupe_identical || config.dedupe_identical;
    let antigravity_ide = args.antigravity_ide || config.antigravity_ide;
    let prefer_formulae = if !args.prefer.is_empty() {
        args.prefer.clone()
    } else {
        config.prefer.clone()
    };

    let discovery_opts = DiscoveryOptions {
        tap: config.tap.clone(),
        include_generic: config.include_generic,
        include_contributor,
        include_passive_assets: false,
        compute_hashes: true,
        only_formulae: config.formulae.clone(),
        exclude_formulae: config.exclude.clone(),
    };
    let discovery = discover_tap_formulae(&ctx.paths, &discovery_opts)?;

    // For `--backend symlink`, skip APM detection entirely.
    // For `auto`/`apm`, use the subprocess-free `PATH` scan shared with `sync --dry-run`;
    // `diff` NEVER spawns `apm` (not even `apm --version`).
    let apm_available = match config.backend {
        BackendChoice::Symlink => false,
        BackendChoice::Auto | BackendChoice::Apm => find_apm_on_path(&ctx.env).is_some(),
    };

    let targets = ctx.registry.resolve_targets(
        &ctx.paths,
        &ctx.env,
        &TargetResolveRequest {
            scope: config.scope,
            backend: config.backend,
            requested_targets: config.targets.clone(),
            all_detected: config.all_detected,
            legacy_skill_paths: config.legacy_skill_paths,
            antigravity_ide,
            allow_symlink_fallback: false,
            apm_available,
        },
    )?;

    // Read-only unlocked ledger inspection (never creates state directories or lock files).
    let ledger_path = Ledger::ledger_path(&ctx.paths, config.scope);
    let expected_project_root =
        (config.scope == Scope::Project).then_some(ctx.paths.project_dir.as_path());
    let ledger = read_ledger_for_scope(&ledger_path, config.scope, expected_project_root)?;

    let manifest_path = match config.scope {
        Scope::User => ctx.paths.user_apm_manifest(),
        Scope::Project => ctx.paths.project_apm_manifest(),
    };
    let apm_manifest = inspect_apm_manifest(&manifest_path)?;

    let transitioning_apm_targets = collect_transitioning_apm_targets(ledger.as_ref(), &targets);

    let preflight_opts = PreflightOptions {
        force: config.force,
        include_generic: config.include_generic,
        dedupe_identical,
        prefer_formulae,
        transitioning_apm_targets,
    };
    let preflight = run_preflight(
        &ctx.paths,
        &discovery,
        &targets,
        ledger.as_ref(),
        &preflight_opts,
    )?;

    let mut plan = HybridPlanner::plan_sync(&PlanInput {
        paths: &ctx.paths,
        config,
        discovery: &discovery,
        targets: &targets,
        preflight: &preflight,
        ledger: ledger.as_ref(),
        apm_manifest: Some(&apm_manifest),
        target_update_override: None,
    })?;

    if config.offline && !plan.zero_apm_workload && !apm_manifest.remote_apm_deps.is_empty() {
        let count = apm_manifest.remote_apm_deps.len();
        let message = format!(
            "--offline forbids {count} remote APM dependenc{} in `{}`: {}",
            if count == 1 { "y" } else { "ies" },
            apm_manifest.path.display(),
            apm_manifest.remote_apm_deps.join(", ")
        );
        plan.diagnostics.push(
            Diagnostic::error(DiagnosticCode::OfflineRemoteDeps, message)
                .with_path(&apm_manifest.path)
                .with_hint(
                    "Rerun with `--backend symlink`, or drop `--offline` to allow remote APM dependencies",
                ),
        );
        plan.diagnostics.sort();
        plan.diagnostics.dedup();
        plan.summary.errors = plan
            .diagnostics
            .iter()
            .filter(|d| d.severity == crate::error::Severity::Error)
            .count();
    }

    let unified_diffs = build_unified_diffs(&plan.actions, &discovery, &preflight)?;

    let mut human_lines = vec![format!(
        "Diff Plan (scope: {}, backend: {}, actions: {})",
        config.scope,
        config.backend,
        plan.actions.len()
    )];
    if plan.actions.is_empty() && unified_diffs.is_empty() {
        human_lines.push("  No changes planned.".to_owned());
    } else {
        for action in &plan.actions {
            human_lines.push(format!("  {}", describe_action(action)));
        }
        for diff_entry in &unified_diffs {
            if let Some(label) = diff_entry.get("label").and_then(serde_json::Value::as_str) {
                human_lines.push(format!("Unified Diff: {label}"));
            }
            if let Some(text) = diff_entry.get("diff").and_then(serde_json::Value::as_str) {
                for line in text.lines() {
                    human_lines.push(line.to_owned());
                }
            }
        }
    }

    let data = json!({
        "scope": config.scope,
        "tap": discovery.tap,
        "brew_prefix": to_value(&ctx.paths.brew_prefix)?,
        "backend": config.backend,
        "apm_available": apm_available,
        "plan": to_value(&plan)?,
        "summary": to_value(&plan.summary)?,
        "unified_diffs": unified_diffs,
    });

    let mut report = CommandReport::new("diff", true, data);
    report.human_lines = human_lines;
    report.diagnostics = plan.diagnostics;
    Ok(report)
}

fn collect_transitioning_apm_targets(
    ledger: Option<&Ledger>,
    targets: &ResolvedTargets,
) -> BTreeSet<HarnessId> {
    let Some(ledger) = ledger else {
        return BTreeSet::new();
    };

    let mut transitioning = BTreeSet::new();
    for entry in ledger.entries.values() {
        for skill in entry.skills.values() {
            for dep in &skill.deployments {
                if dep.backend == BackendKind::Apm
                    && targets
                        .decisions
                        .get(&dep.target)
                        .is_some_and(|decision| decision.backend == RoutingBackend::Symlink)
                {
                    transitioning.insert(dep.target);
                }
            }
        }
    }

    for (&harness, decision) in &targets.decisions {
        if decision.backend == RoutingBackend::Symlink {
            let legacy_apm_name = (harness == HarnessId::Antigravity).then_some("antigravity");
            if harness
                .apm_target_name()
                .or(legacy_apm_name)
                .is_some_and(|name| ledger.options.managed_apm_targets.contains(name))
            {
                transitioning.insert(harness);
            }
        }
    }

    transitioning
}

fn build_unified_diffs(
    actions: &[SyncAction],
    discovery: &DiscoveryResult,
    preflight: &PreflightReport,
) -> Result<Vec<serde_json::Value>, AppError> {
    let mut diffs = Vec::new();

    // 1. In-memory unified diff for planned `apm.yml` target reconciliations.
    for action in actions {
        if let SyncAction::ReconcileApmManifest {
            manifest_path,
            desired_targets,
            ..
        } = action
            && manifest_path.is_file()
        {
            let raw = fs::read_to_string(manifest_path)
                .map_err(|err| AppError::io(manifest_path, err))?;
            let reconciled =
                reconcile_apm_manifest(&raw, &TargetUpdateMode::Replace(desired_targets.clone()))?;
            if reconciled.changed && reconciled.rendered_yaml != raw {
                let diff_text =
                    render_unified_diff(&raw, &reconciled.rendered_yaml, "a/apm.yml", "b/apm.yml");
                diffs.push(json!({
                    "kind": "apm-manifest",
                    "label": manifest_path.display().to_string(),
                    "path": to_value(manifest_path)?,
                    "formula": serde_json::Value::Null,
                    "skill": serde_json::Value::Null,
                    "target": serde_json::Value::Null,
                    "diff": diff_text,
                }));
            }
        }
    }

    // 2. Unified diffs for existing real-directory skill destinations whose `SKILL.md`
    //    differs from the tap source `SKILL.md`.
    let mut skill_dests: BTreeMap<PathBuf, (&str, &str, HarnessId)> = BTreeMap::new();
    for check in &preflight.dest_checks {
        skill_dests
            .entry(check.destination_path.clone())
            .or_insert((&check.formula, &check.skill_name, check.target));
    }

    for (dest_dir, (formula_name, skill_name, target)) in skill_dests {
        let Ok(meta) = fs::symlink_metadata(&dest_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(bundle) = discovery
            .formulae
            .get(formula_name)
            .and_then(|formula| formula.skills.iter().find(|s| s.name == skill_name))
        else {
            continue;
        };

        let source_bytes = fs::read(&bundle.skill_md_path)
            .map_err(|err| AppError::io(&bundle.skill_md_path, err))?;
        let source_text = String::from_utf8_lossy(&source_bytes);

        let dest_skill_md = dest_dir.join("SKILL.md");
        let dest_text = read_regular_file_lossy(&dest_skill_md)?;
        if dest_text != source_text {
            let old_header = format!("a/{skill_name}/SKILL.md");
            let new_header = format!("b/{skill_name}/SKILL.md");
            let diff_text = render_unified_diff(&dest_text, &source_text, &old_header, &new_header);
            diffs.push(json!({
                "kind": "skill-md",
                "label": dest_skill_md.display().to_string(),
                "path": to_value(&dest_skill_md)?,
                "formula": formula_name,
                "skill": skill_name,
                "target": target,
                "diff": diff_text,
            }));
        }
    }

    Ok(diffs)
}

fn read_regular_file_lossy(path: &Path) -> Result<String, AppError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(err) => return Err(AppError::io(path, err)),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(String::new());
    }
    let bytes = fs::read(path).map_err(|err| AppError::io(path, err))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn render_unified_diff(old: &str, new: &str, old_header: &str, new_header: &str) -> String {
    TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(old_header, new_header)
        .to_string()
}

fn describe_action(action: &SyncAction) -> String {
    match action {
        SyncAction::RemoveHomebrewSymlink { path, .. } => {
            format!("[cleanup-homebrew-symlinks] remove {}", path.display())
        }
        SyncAction::PruneApmPackage {
            formula, reason, ..
        } => format!("[prune-apm] uninstall {formula} ({reason})"),
        SyncAction::ReconcileApmManifest {
            manifest_path,
            previous_targets,
            desired_targets,
            ..
        } => format!(
            "[reconcile-apm-targets] {} targets [{}] -> [{}]",
            manifest_path.display(),
            previous_targets.join(", "),
            desired_targets.join(", ")
        ),
        SyncAction::InstallApmPackages {
            formulae, targets, ..
        } => format!(
            "[install-apm] install [{}] for targets [{}]",
            formulae.join(", "),
            targets.join(", ")
        ),
        SyncAction::PruneSymlink {
            formula,
            skill,
            target,
            path,
            ..
        } => format!(
            "[prune-symlinks] remove {formula}/{skill} [{target}] at {}",
            path.display()
        ),
        SyncAction::CreateOrUpdateSymlink {
            formula,
            skill,
            target,
            source_dir,
            destination_path,
            ..
        } => format!(
            "[apply-symlinks] link {formula}/{skill} [{target}] {} -> {}",
            destination_path.display(),
            source_dir.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::*;
    use crate::config::EffectiveConfig;
    use crate::discovery::hash_skill_tree;
    use crate::error::ExitCode;
    use crate::ledger::{LedgerEntry, LedgerSourceKind, SkillDeployment, SkillLedgerRecord};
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
    fn diff_is_completely_write_free_and_never_invokes_apm() -> TestResult {
        let tmp = TempDir::new()?;
        let mut ctx = context(tmp.path())?;
        ctx.config.backend = BackendChoice::Symlink;
        ctx.config.targets = vec!["claude".to_owned()];
        create_formula_skill(tmp.path(), "demo", "demo-skill", "# Demo skill\n")?;

        let apm_log = tmp.path().join("apm-called.log");
        write_executable(
            &tmp.path().join("bin/apm"),
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nexit 1\n",
                apm_log.display()
            ),
        )?;

        let report = run(&ctx, &DiffArgs::default())?;
        assert_eq!(report.command, "diff");
        assert!(report.dry_run);
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(report.data["summary"]["planned_symlink_updates"], 1);

        // Zero filesystem writes and zero `apm` invocations.
        assert!(!apm_log.exists());
        assert!(!ctx.paths.xdg_state_home.exists());
        assert!(!ctx.paths.xdg_cache_home.exists());
        assert!(!ctx.paths.home.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn auto_and_apm_backends_detect_apm_on_path_without_spawning_it() -> TestResult {
        for backend in [BackendChoice::Auto, BackendChoice::Apm] {
            let tmp = TempDir::new()?;
            let mut ctx = context(tmp.path())?;
            ctx.config.backend = backend;
            ctx.config.targets = vec!["claude".to_owned()];
            create_formula_skill(tmp.path(), "demo", "demo-skill", "# Demo skill\n")?;

            // Any invocation, including `apm --version`, leaves a marker.
            let apm_log = tmp.path().join("apm-called.log");
            write_executable(
                &tmp.path().join("bin/apm"),
                &format!(
                    "#!/bin/sh\necho \"$*\" >> '{}'\nexit 99\n",
                    apm_log.display()
                ),
            )?;

            let report = run(&ctx, &DiffArgs::default())?;
            assert!(report.dry_run);
            assert_eq!(report.data["apm_available"], true, "{backend:?}");
            assert!(!apm_log.exists(), "{backend:?}: diff spawned `apm`");
            assert!(!ctx.paths.xdg_state_home.exists());
            assert!(!ctx.paths.xdg_cache_home.exists());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn renders_unified_diffs_for_apm_manifest_and_drifted_skill_md() -> TestResult {
        let tmp = TempDir::new()?;
        let mut ctx = context(tmp.path())?;
        ctx.config.backend = BackendChoice::Auto;
        ctx.config.targets = vec!["claude".to_owned(), "codex".to_owned()];

        let source_dir = create_formula_skill(
            tmp.path(),
            "demo",
            "demo-skill",
            "# Demo Skill\nline one\nupdated tap line\n",
        )?;
        let source_sha = hash_skill_tree(&source_dir)?;

        // Stub `apm` responds to `--version` for read-only probe, but logs any subcommand.
        let subcmd_log = tmp.path().join("apm-subcmd.log");
        write_executable(
            &tmp.path().join("bin/apm"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'apm 0.35.0'; exit 0; fi\necho \"$*\" >> '{}'\nexit 1\n",
                subcmd_log.display()
            ),
        )?;

        // Pre-existing ~/.apm/apm.yml only targets `claude`, so adding `codex` triggers ReconcileApmManifest.
        fs::create_dir_all(ctx.paths.user_apm_dir())?;
        fs::write(
            ctx.paths.user_apm_manifest(),
            "# keep user comment\nname: user\ntargets:\n  - claude\n",
        )?;

        // Existing ledger-tracked APM skill copy at ~/.claude/skills/demo-skill with local edits.
        let claude_skill_dir = ctx.paths.home.join(".claude/skills/demo-skill");
        fs::create_dir_all(&claude_skill_dir)?;
        fs::write(
            claude_skill_dir.join("SKILL.md"),
            "# Demo Skill\nline one\nlocal hand edit\n",
        )?;

        let mut ledger = Ledger::new(Scope::User, None, ctx.paths.brew_prefix.clone());
        ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());
        ledger.entries.insert(
            "demo".to_owned(),
            LedgerEntry {
                formula: "demo".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Apm,
                source_kind: LedgerSourceKind::Phase1Cache,
                source_path: ctx.paths.phase1_packages_cache_dir().join("demo"),
                source_sha256: source_sha.clone(),
                skills: BTreeMap::from([(
                    "demo-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: source_sha,
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Apm,
                            path: claude_skill_dir.clone(),
                            link_target: None,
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

        let report = run(&ctx, &DiffArgs::default())?;
        assert!(report.dry_run);
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        // `apm` install/uninstall/audit/--dry-run must NEVER have been called.
        assert!(!subcmd_log.exists());

        let diffs = report.data["unified_diffs"]
            .as_array()
            .ok_or("unified_diffs should be an array")?;
        let apm_diff = diffs
            .iter()
            .find(|d| d["kind"] == "apm-manifest")
            .and_then(|d| d["diff"].as_str())
            .ok_or("expected apm-manifest unified diff")?;
        assert!(apm_diff.contains("--- a/apm.yml"));
        assert!(apm_diff.contains("+++ b/apm.yml"));
        assert!(apm_diff.contains("+  - codex"));

        let skill_diff = diffs
            .iter()
            .find(|d| d["kind"] == "skill-md")
            .and_then(|d| d["diff"].as_str())
            .ok_or("expected skill-md unified diff")?;
        assert!(skill_diff.contains("--- a/demo-skill/SKILL.md"));
        assert!(skill_diff.contains("+++ b/demo-skill/SKILL.md"));
        assert!(skill_diff.contains("-local hand edit"));
        assert!(skill_diff.contains("+updated tap line"));

        // Verify `apm.yml` on disk was NOT modified.
        let disk_yaml = fs::read_to_string(ctx.paths.user_apm_manifest())?;
        assert!(!disk_yaml.contains("codex"));
        assert!(!ctx.paths.xdg_cache_home.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn transitioning_apm_to_symlink_plans_teardown_before_links_and_blocks_foreign_symlink()
    -> TestResult {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new()?;
        let mut ctx = context(tmp.path())?;
        ctx.config.backend = BackendChoice::Symlink;
        ctx.config.targets = vec!["claude".to_owned()];

        let source_dir = create_formula_skill(tmp.path(), "demo", "demo-skill", "# Tap\n")?;
        let source_sha = hash_skill_tree(&source_dir)?;

        // Existing APM real directory tracked in ledger -> transitioning to symlink should not block.
        let claude_skill = ctx.paths.home.join(".claude/skills/demo-skill");
        fs::create_dir_all(&claude_skill)?;
        fs::write(claude_skill.join("SKILL.md"), "# Tap\n")?;

        let mut ledger = Ledger::new(Scope::User, None, ctx.paths.brew_prefix.clone());
        ledger
            .options
            .managed_apm_targets
            .insert("claude".to_owned());
        ledger.entries.insert(
            "demo".to_owned(),
            LedgerEntry {
                formula: "demo".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Apm,
                source_kind: LedgerSourceKind::Phase1Cache,
                source_path: ctx.paths.phase1_packages_cache_dir().join("demo"),
                source_sha256: source_sha.clone(),
                skills: BTreeMap::from([(
                    "demo-skill".to_owned(),
                    SkillLedgerRecord {
                        sha256: source_sha,
                        deployments: vec![SkillDeployment {
                            target: HarnessId::Claude,
                            backend: BackendKind::Apm,
                            path: claude_skill.clone(),
                            link_target: None,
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

        let transition = run(&ctx, &DiffArgs::default())?;
        assert_eq!(transition.data["summary"]["planned_apm_prunes"], 1);
        assert_eq!(transition.data["summary"]["planned_symlink_updates"], 1);

        // Now replace destination with a foreign symlink -> preflight must block cleanly.
        fs::remove_dir_all(&claude_skill)?;
        let external = tmp.path().join("external");
        fs::create_dir_all(&external)?;
        symlink(&external, &claude_skill)?;

        let blocked = run(&ctx, &DiffArgs::default());
        assert!(matches!(
            blocked,
            Err(AppError::PreflightBlocked { diagnostics, .. })
                if diagnostics
                    .iter()
                    .any(|d| d.code == DiagnosticCode::ForeignSymlinkConflict)
        ));
        Ok(())
    }

    #[test]
    fn collect_transitioning_apm_targets_recognizes_legacy_antigravity_in_managed_targets() {
        let mut ledger = Ledger::new(Scope::User, None, PathBuf::from("/opt/homebrew"));
        ledger
            .options
            .managed_apm_targets
            .insert("antigravity".to_owned());

        let mut targets = ResolvedTargets::default();
        targets.decisions.insert(
            HarnessId::Antigravity,
            crate::targets::RoutingDecision {
                harness: HarnessId::Antigravity,
                backend: RoutingBackend::Symlink,
                apm_target: None,
                destination_dir: PathBuf::from("/tmp/home/.gemini/antigravity-cli/skills"),
                reason: "symlink".to_owned(),
            },
        );

        let transitioning = collect_transitioning_apm_targets(Some(&ledger), &targets);
        assert!(transitioning.contains(&HarnessId::Antigravity));
    }
}
