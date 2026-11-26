use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::backend::apm::ensure_offline_manifest_safe;
use crate::backend::{
    ActionPhase, ActionResult, ActionStatus, ApmBackend, ApmProbeInfo, ApplyReport, ExecutionPlan,
    HybridPlanner, PlanInput, PlanSummary, SkillBackend, SymlinkBackend, SyncAction,
};
use crate::cli::SyncArgs;
use crate::commands::AppContext;
use crate::config::EffectiveConfig;
use crate::discovery::{
    DiscoveryOptions, DiscoveryResult, discover_tap_formulae, synthesize_phase1_cache,
};
use crate::error::{AppError, Diagnostic, DiagnosticCode};
use crate::ledger::{BackendKind, Ledger, LedgerLock, read_ledger_for_scope};
use crate::output::CommandReport;
use crate::paths::{AppPaths, EnvLookup};
use crate::preflight::{CollisionRecord, PreflightOptions, PreflightReport, run_preflight};
use crate::targets::{
    BackendChoice, HarnessId, HarnessRegistry, ResolvedTargets, RoutingBackend, RoutingDecision,
    Scope, TargetResolveRequest,
};
use crate::yaml_edit::{ApmManifestState, TargetUpdateMode, inspect_apm_manifest};

/// Ordered `sync` execution phases (APM teardown strictly before symlink creation).
const SYNC_PHASES: [ActionPhase; 6] = [
    ActionPhase::CleanupHomebrewSymlinks,
    ActionPhase::PruneApm,
    ActionPhase::ReconcileApmTargets,
    ActionPhase::InstallApm,
    ActionPhase::PruneSymlinks,
    ActionPhase::ApplySymlinks,
];

/// APM availability observed for one `sync` run.
#[derive(Debug, Clone, Default, Serialize)]
struct ApmStatus {
    available: bool,
    path: Option<PathBuf>,
    version: Option<String>,
}

#[derive(Debug, Serialize)]
struct SyncData<'a> {
    scope: Scope,
    backend: BackendChoice,
    brew_prefix: &'a Path,
    ledger_path: &'a Path,
    apm: &'a ApmStatus,
    targets: Vec<&'a RoutingDecision>,
    apm_targets: &'a [String],
    transitioning_apm_targets: &'a BTreeSet<HarnessId>,
    target_update: Option<&'a [String]>,
    zero_apm_workload: bool,
    collisions: &'a [CollisionRecord],
    summary: &'a PlanSummary,
    apply: &'a ApplyReport,
}

/// Execute `aitools-skills sync` (preflight -> APM teardown -> APM install -> symlinks -> ledger).
pub fn run(ctx: &AppContext, args: &SyncArgs) -> Result<CommandReport, AppError> {
    let config = effective_sync_config(&ctx.config, args);
    let dry_run = config.dry_run;

    // Usage validation is pure and runs before any lock or state directory exists.
    let set_targets = apm_target_names(&ctx.registry, &args.set_targets, "--set-targets")?;
    let remove_targets = apm_target_names(&ctx.registry, &args.remove_target, "--remove-target")?;

    let apm_status = detect_apm(&ctx.env, config.backend, dry_run)?;
    let sources = SyncSources {
        ctx,
        config: &config,
        allow_symlink_fallback: args.allow_symlink_fallback,
        apm_available: apm_status.available,
    };
    let planning_args = PlanningArgs {
        set_targets: &set_targets,
        remove_targets: &remove_targets,
    };

    // Live runs first plan against an unlocked, read-only ledger snapshot, so a fail-closed
    // preflight, offline, or planning error never creates the state directory or `.lock` file.
    if !dry_run {
        let (resolved, discovery) = sources.load()?;
        let scope = config.scope;
        let snapshot_path = Ledger::ledger_path(&ctx.paths, scope);
        let project_root = (scope == Scope::Project).then_some(ctx.paths.project_dir.as_path());
        let snapshot = read_ledger_for_scope(&snapshot_path, scope, project_root)?;
        let input = planning_args.input(ctx, &config, &resolved, &discovery);
        plan_against_ledger(&input, snapshot.as_ref())?;
    }

    // Live runs hold the ledger lock from the authoritative ledger re-read until after the
    // ledger write, and re-plan under the lock so a concurrent writer cannot cause TOCTOU drift.
    let mut access = LedgerAccess::open(ctx)?;
    // R8-10: refresh source inventory, hashes, and routing under the lock so the locked pass
    // never reuses discovery taken while a concurrent writer (or `brew upgrade`) was active.
    let (resolved, discovery) = sources.load()?;
    let planning_input = planning_args.input(ctx, &config, &resolved, &discovery);
    // Fails closed with `PreflightBlocked` / `OfflineRemoteDeps` before any mutation.
    let SyncPlanning {
        target_update_override,
        transitioning,
        preflight,
        plan,
    } = plan_against_ledger(&planning_input, access.ledger.as_ref())?;

    let apm = apm_backend_for(ctx, &plan.actions, apm_status.path.clone())?;
    // R8-12: publish the subset-filtered Phase 1 packages before ANY phase runs, so the bare
    // narrowing `apm install` in `ReconcileApmTargets` already sees the current selection.
    if !dry_run {
        materialize_phase1_cache(&ctx.paths, &plan.actions, &discovery, &preflight)?;
    }
    let mut results = Vec::new();
    for phase in SYNC_PHASES {
        run_phase(
            &ctx.paths,
            &apm,
            phase,
            &plan.actions,
            dry_run,
            &mut results,
        )?;
    }

    let ledger_updated = match &plan.next_ledger {
        Some(next) => access.persist(next)?,
        None => false,
    };

    let apply = ApplyReport {
        dry_run,
        results,
        summary: plan.summary.clone(),
        diagnostics: plan.diagnostics.clone(),
        ledger_updated,
    };

    let target_update = match &target_update_override {
        Some(TargetUpdateMode::Replace(targets) | TargetUpdateMode::Union(targets)) => {
            Some(targets.as_slice())
        }
        None => None,
    };
    let data = SyncData {
        scope: config.scope,
        backend: config.backend,
        brew_prefix: &ctx.paths.brew_prefix,
        ledger_path: &access.path,
        apm: &apm_status,
        targets: resolved.decisions.values().collect(),
        apm_targets: &resolved.apm_targets,
        transitioning_apm_targets: &transitioning,
        target_update,
        zero_apm_workload: plan.zero_apm_workload,
        collisions: &preflight.collisions,
        summary: &plan.summary,
        apply: &apply,
    };

    let mut human_lines = vec![format!(
        "Sync{} (scope {}, backend {})",
        if dry_run { " plan (dry-run)" } else { "" },
        config.scope,
        config.backend
    )];
    for decision in resolved.decisions.values() {
        human_lines.push(format!(
            "  target {} -> {}",
            decision.harness,
            routing_label(decision.backend)
        ));
    }
    human_lines.extend(result_lines(&apply.results));
    human_lines.push(summary_line(&plan.summary));
    if ledger_updated {
        human_lines.push(format!(
            "  ledger updated: {}",
            access.path.to_string_lossy().escape_debug()
        ));
    }

    let mut report = CommandReport::new("sync", dry_run, serde_json::to_value(&data)?);
    report.human_lines = human_lines;
    report.diagnostics = plan.diagnostics;
    Ok(report)
}

/// Inputs for re-reading targets and the Homebrew source inventory (once per planning pass).
struct SyncSources<'a> {
    ctx: &'a AppContext,
    config: &'a EffectiveConfig,
    allow_symlink_fallback: bool,
    apm_available: bool,
}

impl SyncSources<'_> {
    /// Resolve targets and discover tap formulae (read-only; never spawns `apm`).
    fn load(&self) -> Result<(ResolvedTargets, DiscoveryResult), AppError> {
        let SyncSources {
            ctx,
            config,
            allow_symlink_fallback,
            apm_available,
        } = *self;
        let request = TargetResolveRequest {
            scope: config.scope,
            backend: config.backend,
            requested_targets: config.targets.clone(),
            all_detected: config.all_detected,
            legacy_skill_paths: config.legacy_skill_paths,
            antigravity_ide: config.antigravity_ide,
            allow_symlink_fallback,
            apm_available,
        };
        let resolved = ctx
            .registry
            .resolve_targets(&ctx.paths, &ctx.env, &request)?;
        let discovery_opts = DiscoveryOptions {
            tap: config.tap.clone(),
            include_generic: config.include_generic,
            include_contributor: config.contributor,
            include_passive_assets: false,
            // Live sync always hashes so the ledger records accurate digests for audit/status.
            compute_hashes: config.dedupe_identical || !config.dry_run,
            only_formulae: config.formulae.clone(),
            exclude_formulae: config.exclude.clone(),
        };
        let discovery = discover_tap_formulae(&ctx.paths, &discovery_opts)?;
        Ok((resolved, discovery))
    }
}

/// Validated `--set-targets` / `--remove-target` names shared by both planning passes.
struct PlanningArgs<'a> {
    set_targets: &'a [String],
    remove_targets: &'a [String],
}

impl<'a> PlanningArgs<'a> {
    fn input(
        &self,
        ctx: &'a AppContext,
        config: &'a EffectiveConfig,
        resolved: &'a ResolvedTargets,
        discovery: &'a DiscoveryResult,
    ) -> PlanningInput<'a> {
        PlanningInput {
            ctx,
            config,
            resolved,
            discovery,
            set_targets: self.set_targets,
            remove_targets: self.remove_targets,
        }
    }
}

/// Ledger-independent inputs shared by the unlocked pre-check and the locked re-plan.
#[derive(Clone, Copy)]
struct PlanningInput<'a> {
    ctx: &'a AppContext,
    config: &'a EffectiveConfig,
    resolved: &'a ResolvedTargets,
    discovery: &'a DiscoveryResult,
    set_targets: &'a [String],
    remove_targets: &'a [String],
}

/// Preflight and plan computed against one ledger snapshot.
struct SyncPlanning {
    target_update_override: Option<TargetUpdateMode>,
    transitioning: BTreeSet<HarnessId>,
    preflight: PreflightReport,
    plan: ExecutionPlan,
}

/// Run preflight and hybrid planning against `ledger` (read-only; never writes or spawns `apm`).
fn plan_against_ledger(
    input: &PlanningInput<'_>,
    ledger: Option<&Ledger>,
) -> Result<SyncPlanning, AppError> {
    let PlanningInput {
        ctx,
        config,
        resolved,
        discovery,
        set_targets,
        remove_targets,
    } = *input;

    let manifest_path = match config.scope {
        Scope::User => ctx.paths.user_apm_manifest(),
        Scope::Project => ctx.paths.project_apm_manifest(),
    };
    let apm_manifest = inspect_apm_manifest(&manifest_path)?;
    let target_update_override = target_update_override(
        set_targets,
        remove_targets,
        &apm_manifest,
        &resolved.apm_targets,
    );

    let transitioning = transitioning_apm_targets(ledger, &resolved.decisions);
    let preflight_opts = PreflightOptions {
        force: config.force,
        include_generic: config.include_generic,
        dedupe_identical: config.dedupe_identical,
        prefer_formulae: config.prefer.clone(),
        transitioning_apm_targets: transitioning.clone(),
    };
    let preflight = run_preflight(&ctx.paths, discovery, resolved, ledger, &preflight_opts)?;

    let plan = HybridPlanner::plan_sync(&PlanInput {
        paths: &ctx.paths,
        config,
        discovery,
        targets: resolved,
        preflight: &preflight,
        ledger,
        apm_manifest: Some(&apm_manifest),
        target_update_override: target_update_override.clone(),
    })?;

    // R8-06: `--offline` with remote APM dependencies fails closed during BOTH planning passes,
    // i.e. before the ledger lock exists and before `CleanupHomebrewSymlinks` can unlink
    // anything. This also covers prune-only plans, which the planner's own guard omits.
    if plan.actions.iter().any(is_apm_action) {
        ensure_offline_manifest_safe(config.offline, &apm_manifest, "sync")?;
    }

    Ok(SyncPlanning {
        target_update_override,
        transitioning,
        preflight,
        plan,
    })
}

/// Overlay `sync`-only flags onto the effective configuration.
fn effective_sync_config(base: &EffectiveConfig, args: &SyncArgs) -> EffectiveConfig {
    let mut config = base.clone();
    config.dedupe_identical |= args.dedupe_identical;
    config.contributor |= args.contributor;
    config.antigravity_ide |= args.antigravity_ide;
    if !args.prefer.is_empty() {
        config.prefer.clone_from(&args.prefer);
    }
    config
}

/// Resolve user target tokens to canonical OpenAPM target names (fail closed on non-APM harnesses).
fn apm_target_names(
    registry: &HarnessRegistry,
    tokens: &[String],
    flag: &str,
) -> Result<Vec<String>, AppError> {
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for token in tokens {
        let id = registry.resolve_alias(token)?;
        let name = id.apm_target_name().ok_or_else(|| {
            AppError::Usage(format!(
                "{flag} `{}`: harness `{id}` has no OpenAPM target (it is managed via native symlinks)",
                token.trim().escape_debug()
            ))
        })?;
        if seen.insert(name) {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn target_update_override(
    set_targets: &[String],
    remove_targets: &[String],
    manifest: &ApmManifestState,
    resolved_apm_targets: &[String],
) -> Option<TargetUpdateMode> {
    if !set_targets.is_empty() {
        return Some(TargetUpdateMode::Replace(set_targets.to_vec()));
    }
    if remove_targets.is_empty() {
        return None;
    }
    let existing = if manifest.exists {
        &manifest.targets
    } else {
        resolved_apm_targets
    };
    let remaining = existing
        .iter()
        .filter(|target| {
            !remove_targets
                .iter()
                .any(|removed| removed == target.trim())
        })
        .cloned()
        .collect();
    Some(TargetUpdateMode::Replace(remaining))
}

/// Harnesses with a ledger-tracked APM deployment that are now routed to native symlinks.
fn transitioning_apm_targets(
    ledger: Option<&Ledger>,
    decisions: &std::collections::BTreeMap<HarnessId, RoutingDecision>,
) -> BTreeSet<HarnessId> {
    ledger
        .into_iter()
        .flat_map(|ledger| ledger.entries.values())
        .flat_map(|entry| entry.skills.values())
        .flat_map(|skill| skill.deployments.iter())
        .filter(|deployment| deployment.backend == BackendKind::Apm)
        .map(|deployment| deployment.target)
        .filter(|harness| {
            decisions
                .get(harness)
                .is_some_and(|decision| decision.backend == RoutingBackend::Symlink)
        })
        .collect()
}

/// Detect `apm` without ever spawning it during `--dry-run` (PATH scan only).
fn detect_apm(
    env: &dyn EnvLookup,
    backend: BackendChoice,
    dry_run: bool,
) -> Result<ApmStatus, AppError> {
    if backend == BackendChoice::Symlink {
        return Ok(ApmStatus::default());
    }
    if dry_run {
        let path = find_apm_on_path(env);
        return Ok(ApmStatus {
            available: path.is_some(),
            path,
            version: None,
        });
    }
    let ApmProbeInfo {
        available,
        path,
        version,
        ..
    } = ApmBackend::probe(env)?;
    Ok(ApmStatus {
        available,
        path,
        version,
    })
}

/// Write-free, subprocess-free lookup of the first absolute `PATH` entry holding an executable `apm`.
///
/// Read-only commands (`sync --dry-run`, `diff`) use this instead of `ApmBackend::probe`, which
/// spawns `apm --version`.
pub(crate) fn find_apm_on_path(env: &dyn EnvLookup) -> Option<PathBuf> {
    let raw = env.get_os("PATH")?;
    std::env::split_paths(&raw)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("apm"))
        .find(|candidate| is_executable_file(candidate))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Synthesize subset-filtered Phase 1 cache packages for `InstallApmPackages` (live runs only).
///
/// Only the skills that won preflight for each formula are staged, so excluded generic skills
/// and losing collision duplicates never reach `apm install`.
fn materialize_phase1_cache(
    paths: &AppPaths,
    actions: &[SyncAction],
    discovery: &DiscoveryResult,
    preflight: &PreflightReport,
) -> Result<(), AppError> {
    let cache_root = paths.phase1_packages_cache_dir();
    let synth_opts = DiscoveryOptions {
        include_generic: true,
        include_contributor: true,
        ..DiscoveryOptions::default()
    };
    for action in actions {
        let SyncAction::InstallApmPackages {
            formulae,
            package_paths,
            ..
        } = action
        else {
            continue;
        };
        if formulae.len() != package_paths.len() {
            return Err(AppError::Apm(format!(
                "planned APM install lists {} formula(e) but {} package path(s)",
                formulae.len(),
                package_paths.len()
            )));
        }
        for (formula_name, package_path) in formulae.iter().zip(package_paths) {
            if !package_path.starts_with(&cache_root) {
                continue;
            }
            let formula = discovery.formulae.get(formula_name).ok_or_else(|| {
                AppError::Discovery(format!(
                    "planned Phase 1 cache package for undiscovered formula `{formula_name}`"
                ))
            })?;
            let winners: BTreeSet<&str> = preflight
                .selected_skills
                .iter()
                .filter(|(_, winner)| *winner == formula_name)
                .map(|(skill, _)| skill.as_str())
                .collect();
            let mut filtered = formula.clone();
            filtered
                .skills
                .retain(|skill| winners.contains(skill.name.as_str()));
            let written = synthesize_phase1_cache(&filtered, &cache_root, &synth_opts)?;
            if written != *package_path {
                return Err(AppError::Discovery(format!(
                    "synthesized Phase 1 package `{}` does not match planned path `{}`",
                    written.display(),
                    package_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Ledger handle for one command: locked for live runs, lock-free for `--dry-run`.
pub(crate) struct LedgerAccess {
    lock: Option<LedgerLock>,
    pub(crate) path: PathBuf,
    pub(crate) ledger: Option<Ledger>,
}

impl LedgerAccess {
    /// Read the scope ledger, acquiring the advisory lock first unless `--dry-run` is set.
    pub(crate) fn open(ctx: &AppContext) -> Result<Self, AppError> {
        let scope = ctx.config.scope;
        let path = Ledger::ledger_path(&ctx.paths, scope);
        let project_root = match scope {
            Scope::Project => Some(ctx.paths.project_dir.as_path()),
            Scope::User => None,
        };
        if ctx.config.dry_run {
            let ledger = read_ledger_for_scope(&path, scope, project_root)?;
            return Ok(Self {
                lock: None,
                path,
                ledger,
            });
        }
        let lock = LedgerLock::acquire(&ctx.paths)?;
        let ledger = lock.read_ledger_for_scope(&path, scope, project_root)?;
        Ok(Self {
            lock: Some(lock),
            path,
            ledger,
        })
    }

    /// Atomically persist `next` while holding the lock; a no-op returning `false` on `--dry-run`.
    pub(crate) fn persist(&mut self, next: &Ledger) -> Result<bool, AppError> {
        let Some(lock) = self.lock.as_mut() else {
            return Ok(false);
        };
        lock.write_ledger_atomic(&self.path, next)?;
        Ok(true)
    }

    /// Persist `next` only when it differs from the ledger that was read.
    pub(crate) fn persist_if_changed(&mut self, next: Option<&Ledger>) -> Result<bool, AppError> {
        match next {
            Some(next) if self.ledger.as_ref() != Some(next) => self.persist(next),
            _ => Ok(false),
        }
    }
}

/// True for actions executed by the OpenAPM backend.
const fn is_apm_action(action: &SyncAction) -> bool {
    matches!(
        action,
        SyncAction::PruneApmPackage { .. }
            | SyncAction::ReconcileApmManifest { .. }
            | SyncAction::InstallApmPackages { .. }
    )
}

/// Build the APM backend; live runs that schedule APM work require a probed absolute `apm` path.
pub(crate) fn apm_backend_for(
    ctx: &AppContext,
    actions: &[SyncAction],
    known_path: Option<PathBuf>,
) -> Result<ApmBackend, AppError> {
    let offline = ctx.config.offline;
    let needs_apm = actions.iter().any(is_apm_action);
    if ctx.config.dry_run || !needs_apm {
        return Ok(ApmBackend {
            binary_path: None,
            offline,
        });
    }
    let binary_path = match known_path {
        Some(path) => path,
        None => ApmBackend::probe(&ctx.env)?.path.ok_or_else(|| {
            let diagnostic = Diagnostic::error(
                DiagnosticCode::ApmUnavailable,
                "OpenAPM (`apm`) is required to tear down ledger-tracked APM packages",
            )
            .with_hint("Install OpenAPM via `brew install apm`, then rerun this command");
            AppError::Operational {
                command: "apm".to_owned(),
                message: "OpenAPM (`apm`) was not found on PATH".to_owned(),
                diagnostics: vec![diagnostic],
            }
        })?,
    };
    Ok(ApmBackend {
        binary_path: Some(binary_path),
        offline,
    })
}

/// Execute one ordered phase on the backend that owns it, appending its results.
pub(crate) fn run_phase(
    paths: &AppPaths,
    apm: &ApmBackend,
    phase: ActionPhase,
    actions: &[SyncAction],
    dry_run: bool,
    results: &mut Vec<ActionResult>,
) -> Result<(), AppError> {
    let phase_results = match phase {
        ActionPhase::CleanupHomebrewSymlinks
        | ActionPhase::PruneSymlinks
        | ActionPhase::ApplySymlinks => {
            SymlinkBackend.apply_phase(paths, phase, actions, dry_run)?
        }
        ActionPhase::PruneApm | ActionPhase::ReconcileApmTargets | ActionPhase::InstallApm => {
            apm.apply_phase(paths, phase, actions, dry_run)?
        }
        ActionPhase::PersistLedger => Vec::new(),
    };
    results.extend(phase_results);
    Ok(())
}

/// Concise, control-character-safe human lines for executed or planned actions.
pub(crate) fn result_lines(results: &[ActionResult]) -> Vec<String> {
    results
        .iter()
        .map(|result| {
            let status = match result.status {
                ActionStatus::Applied => "applied",
                ActionStatus::Planned => "planned",
                ActionStatus::Skipped => "skipped",
                ActionStatus::Failed => "failed",
            };
            let (op, subject) = describe_action(&result.action);
            format!("  {status} {op} {}", subject.escape_debug())
        })
        .collect()
}

fn describe_action(action: &SyncAction) -> (&'static str, String) {
    let lossy = |path: &Path| path.to_string_lossy().into_owned();
    match action {
        SyncAction::RemoveHomebrewSymlink { path, .. } => ("remove-homebrew-symlink", lossy(path)),
        SyncAction::PruneApmPackage { formula, .. } => ("prune-apm-package", formula.clone()),
        SyncAction::ReconcileApmManifest {
            manifest_path,
            desired_targets,
            ..
        } => (
            "reconcile-apm-manifest",
            format!("{} [{}]", lossy(manifest_path), desired_targets.join(", ")),
        ),
        SyncAction::InstallApmPackages { formulae, .. } => {
            ("install-apm-packages", formulae.join(", "))
        }
        SyncAction::PruneSymlink { path, .. } => ("prune-symlink", lossy(path)),
        SyncAction::CreateOrUpdateSymlink {
            destination_path, ..
        } => ("link", lossy(destination_path)),
    }
}

pub(crate) fn summary_line(summary: &PlanSummary) -> String {
    format!(
        "  {} link(s), {} symlink prune(s), {} APM prune(s), {} APM install(s), {} unchanged",
        summary.planned_symlink_updates,
        summary.planned_symlink_prunes,
        summary.planned_apm_prunes,
        summary.planned_apm_installs,
        summary.unchanged
    )
}

const fn routing_label(backend: RoutingBackend) -> &'static str {
    match backend {
        RoutingBackend::Apm => "apm",
        RoutingBackend::Symlink => "symlink",
        RoutingBackend::Skipped => "skipped",
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::fs;
    use std::path::{Path, PathBuf};

    use crate::commands::AppContext;
    use crate::config::EffectiveConfig;
    use crate::error::AppError;
    use crate::paths::{AppPaths, EnvSource, MapEnv};
    use crate::targets::HarnessRegistry;

    pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Hermetic context rooted at a canonical temp dir (no live dotfiles, `PATH` = `<root>/bin`).
    pub(crate) fn context(root: &Path) -> Result<AppContext, AppError> {
        let env = EnvSource::Map(
            MapEnv::new()
                .with("HOME", root.join("home"))
                .with("XDG_CONFIG_HOME", root.join("home/.config"))
                .with("XDG_STATE_HOME", root.join("state"))
                .with("XDG_CACHE_HOME", root.join("cache"))
                .with("XDG_DATA_HOME", root.join("data"))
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

    pub(crate) fn formula_dir(root: &Path, name: &str) -> std::io::Result<PathBuf> {
        let opt = root.join("brew/opt").join(name);
        fs::create_dir_all(&opt)?;
        fs::write(
            opt.join("INSTALL_RECEIPT.json"),
            r#"{"source":{"tap":"artagon/aitools","versions":{"stable":"1.0.0"}}}"#,
        )?;
        Ok(opt.join("share").join(name))
    }

    pub(crate) fn skill(dir: &Path, contents: &str) -> std::io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("SKILL.md"), contents)
    }

    pub(crate) fn executable(path: &Path, contents: &str) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, contents)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    }

    /// Stub `apm` that logs argv and writes a minimal `~/.apm/apm.yml` on first `install -g`.
    pub(crate) fn stub_apm(root: &Path) -> std::io::Result<PathBuf> {
        let log = root.join("apm.log");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{log}'
if [ "$1" = "install" ] && [ "$2" = "-g" ]; then
  shift 2
  deps=""
  targets=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --target) targets="$2"; shift 2 ;;
      *) deps="$deps $1"; shift ;;
    esac
  done
  manifest="$HOME/.apm/apm.yml"
  if [ -n "$deps" ] && [ ! -f "$manifest" ]; then
    mkdir -p "$HOME/.apm"
    {{
      echo "name: user"
      echo "targets: [$targets]"
      echo "dependencies:"
      echo "  apm:"
      for dep in $deps; do echo "    - $dep"; done
    }} > "$manifest"
  fi
fi
exit 0
"#,
            log = log.display()
        );
        executable(&root.join("bin/apm"), &script)?;
        Ok(log)
    }

    /// Snapshot of every path below `root` (sorted), used to prove write-free runs.
    pub(crate) fn tree(root: &Path) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = walkdir::WalkDir::new(root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_map(Result::ok)
            .map(|entry| entry.path().to_path_buf())
            .collect();
        paths.sort();
        paths
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::test_support::{
        TestResult, context, executable, formula_dir, skill, stub_apm, tree,
    };
    use super::*;
    use crate::error::ExitCode;
    use crate::ledger::read_ledger_unlocked;

    fn read_log(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn dry_run_is_write_free_and_never_spawns_apm() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        let pkgshare = formula_dir(&root, "alpha")?;
        skill(&pkgshare.join("skills/alpha-skill"), "# alpha")?;
        let log = stub_apm(&root)?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;
        fs::create_dir_all(root.join("home"))?;
        ctx.config.dry_run = true;

        let before = tree(&root);
        let report = run(&ctx, &SyncArgs::default())?;
        assert_eq!(tree(&root), before, "dry-run must not create any path");
        assert!(!log.exists(), "dry-run must never spawn `apm`");
        assert!(report.dry_run);
        assert_eq!(report.data["apm"]["available"], true);
        assert_eq!(report.data["apply"]["ledger_updated"], false);
        assert!(!ctx.paths.xdg_state_home.exists());
        assert!(!ctx.paths.xdg_cache_home.exists());
        let results = report.data["apply"]["results"]
            .as_array()
            .ok_or("results array")?;
        assert!(!results.is_empty());
        assert!(results.iter().all(|r| r["status"] == "planned"));

        ctx.config.backend = BackendChoice::Symlink;
        let report = run(&ctx, &SyncArgs::default())?;
        assert_eq!(tree(&root), before);
        assert_eq!(report.data["apm"]["available"], false);
        assert_eq!(
            report.data["apply"]["results"][0]["action"]["op"],
            "create-or-update-symlink"
        );
        Ok(())
    }

    #[test]
    fn symlink_backend_links_opt_paths_writes_private_ledger_and_is_idempotent() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.backend = BackendChoice::Symlink;
        let pkgshare = formula_dir(&root, "alpha")?;
        skill(&pkgshare.join("skills/alpha-skill"), "# alpha")?;
        let log = stub_apm(&root)?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;
        let user_skill = root.join("home/.claude/skills/my-own");
        skill(&user_skill, "# mine")?;

        let report = run(&ctx, &SyncArgs::default())?;
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        let dest = root.join("home/.claude/skills/alpha-skill");
        let link = fs::read_link(&dest)?;
        assert_eq!(link, pkgshare.join("skills/alpha-skill"));
        assert!(link.starts_with(root.join("brew/opt")));
        assert!(!link.to_string_lossy().contains("Cellar"));
        assert!(user_skill.join("SKILL.md").is_file());
        assert!(!log.exists(), "symlink backend must never spawn `apm`");

        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&ledger_path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        let ledger = read_ledger_unlocked(&ledger_path)?.ok_or("ledger written")?;
        let entry = ledger.entries.get("alpha").ok_or("alpha entry")?;
        assert_eq!(entry.backend, BackendKind::Symlink);
        let record = entry.skills.get("alpha-skill").ok_or("skill record")?;
        assert_eq!(record.sha256.len(), 64, "live sync records SHA-256 digests");
        assert!(!entry.skills.contains_key("my-own"));

        let rerun = run(&ctx, &SyncArgs::default())?;
        assert_eq!(rerun.data["summary"]["planned_symlink_updates"], 0);
        assert_eq!(rerun.data["summary"]["unchanged"], 1);
        assert_eq!(rerun.data["apply"]["results"], serde_json::json!([]));
        assert_eq!(read_ledger_unlocked(&ledger_path)?.as_ref(), Some(&ledger));
        assert_eq!(fs::read_link(&dest)?, link);
        assert!(user_skill.join("SKILL.md").is_file());
        Ok(())
    }

    #[test]
    fn apm_sync_filters_phase1_cache_and_transitions_to_symlinks_first() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        fs::create_dir_all(root.join("home"))?;
        // Native APM formula with every skill selected (no cache needed).
        let native = formula_dir(&root, "alpha")?.join("apm/alpha");
        skill(&native.join("skills/alpha-skill"), "# alpha")?;
        fs::write(native.join("apm.yml"), "name: alpha\nversion: 1.0.0\n")?;
        // Pkgshare formula with an excluded generic skill and a losing collision duplicate.
        let beta = formula_dir(&root, "beta")?;
        skill(&beta.join("skills/beta-skill"), "# beta")?;
        skill(&beta.join("skills/setup"), "# generic")?;
        skill(&beta.join("skills/shared"), "# beta shared")?;
        let gamma = formula_dir(&root, "gamma")?;
        skill(&gamma.join("skills/shared"), "# gamma shared")?;
        let log = stub_apm(&root)?;
        executable(&root.join("bin/codex"), "#!/bin/sh\nexit 0\n")?;
        ctx.config.prefer = vec!["gamma".to_owned()];

        ctx.config.dry_run = true;
        run(&ctx, &SyncArgs::default())?;
        assert!(!ctx.paths.phase1_packages_cache_dir().exists());
        assert!(!log.exists());
        ctx.config.dry_run = false;

        let report = run(&ctx, &SyncArgs::default())?;
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        let cache = ctx.paths.phase1_packages_cache_dir();
        let beta_pkg = cache.join("beta/skills");
        assert!(beta_pkg.join("beta-skill/SKILL.md").is_file());
        assert!(
            !beta_pkg.join("setup").exists(),
            "unselected generic skill staged"
        );
        assert!(
            !beta_pkg.join("shared").exists(),
            "losing collision duplicate staged"
        );
        assert!(cache.join("gamma/skills/shared/SKILL.md").is_file());
        assert!(!cache.join("alpha").exists());
        let calls = read_log(&log);
        let install = calls
            .lines()
            .find(|line| line.starts_with("install -g "))
            .ok_or("apm install call")?;
        assert!(install.contains(&native.to_string_lossy().into_owned()));
        assert!(install.contains(&cache.join("beta").to_string_lossy().into_owned()));
        assert!(install.ends_with("--target codex"));
        assert!(!calls.contains("--legacy-skill-paths"));
        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
        let ledger = read_ledger_unlocked(&ledger_path)?.ok_or("ledger")?;
        assert!(
            ledger
                .entries
                .values()
                .all(|e| e.backend == BackendKind::Apm)
        );

        // `--legacy-skill-paths` reroutes codex to `~/.codex/skills` via symlinks.
        fs::write(&log, "")?;
        ctx.config.legacy_skill_paths = true;
        let report = run(&ctx, &SyncArgs::default())?;
        assert_eq!(
            report.data["transitioning_apm_targets"],
            serde_json::json!(["codex"])
        );
        assert_eq!(report.data["zero_apm_workload"], true);
        let ops: Vec<String> = report.data["apply"]["results"]
            .as_array()
            .ok_or("results")?
            .iter()
            .filter_map(|r| r["action"]["op"].as_str().map(str::to_owned))
            .collect();
        let last_teardown = ops
            .iter()
            .rposition(|op| op == "prune-apm-package" || op == "reconcile-apm-manifest")
            .ok_or("teardown ops")?;
        let first_link = ops
            .iter()
            .position(|op| op == "create-or-update-symlink")
            .ok_or("link ops")?;
        assert!(
            last_teardown < first_link,
            "APM teardown must precede symlinks: {ops:?}"
        );
        assert!(ops.contains(&"reconcile-apm-manifest".to_owned()));
        let calls = read_log(&log);
        assert_eq!(
            calls
                .lines()
                .filter(|l| l.starts_with("uninstall -g "))
                .count(),
            3
        );
        assert!(!calls.lines().any(|l| l.starts_with("install")));
        assert!(fs::read_link(root.join("home/.codex/skills/alpha-skill")).is_ok());
        let manifest = inspect_apm_manifest(&ctx.paths.user_apm_manifest())?;
        assert!(manifest.targets.is_empty());
        let ledger = read_ledger_unlocked(&ledger_path)?.ok_or("ledger")?;
        assert!(
            ledger
                .entries
                .values()
                .all(|e| e.backend == BackendKind::Symlink)
        );
        Ok(())
    }

    #[test]
    fn dedupe_identical_enables_hashes_and_resolves_identical_collisions() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.backend = BackendChoice::Symlink;
        ctx.config.dry_run = true;
        for name in ["alpha", "beta"] {
            skill(&formula_dir(&root, name)?.join("skills/shared"), "# same")?;
        }
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;

        let blocked = run(&ctx, &SyncArgs::default());
        assert!(matches!(blocked, Err(AppError::PreflightBlocked { .. })));

        let args = SyncArgs {
            dedupe_identical: true,
            ..SyncArgs::default()
        };
        let report = run(&ctx, &args)?;
        assert_eq!(report.data["collisions"][0]["deduped_identical"], true);
        assert_eq!(report.data["collisions"][0]["chosen_formula"], "alpha");
        assert_eq!(report.data["summary"]["planned_symlink_updates"], 1);
        assert!(!ctx.paths.xdg_state_home.exists());

        ctx.config.dry_run = false;
        run(&ctx, &args)?;
        let link = fs::read_link(root.join("home/.claude/skills/shared"))?;
        assert_eq!(link, root.join("brew/opt/alpha/share/alpha/skills/shared"));
        Ok(())
    }

    #[test]
    fn live_blocked_preflight_creates_no_state_dir_or_lock() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.backend = BackendChoice::Symlink;
        ctx.config.targets = vec!["claude".to_owned()];
        skill(&formula_dir(&root, "alpha")?.join("skills/shared"), "# a")?;
        skill(&formula_dir(&root, "beta")?.join("skills/shared"), "# b")?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;
        fs::create_dir_all(root.join("home"))?;

        let before = tree(&root);
        let blocked = run(&ctx, &SyncArgs::default());
        assert!(matches!(
            blocked,
            Err(AppError::PreflightBlocked { ref diagnostics, .. })
                if diagnostics.iter().any(|d| d.code == DiagnosticCode::SkillCollision)
        ));
        assert_eq!(tree(&root), before, "blocked live sync must not write");
        assert!(!ctx.paths.xdg_state_home.exists());
        assert!(!ctx.paths.ledger_lock_file().exists());

        // Once unblocked, the live run takes the lock, re-plans, and persists the ledger.
        ctx.config.prefer = vec!["beta".to_owned()];
        let report = run(&ctx, &SyncArgs::default())?;
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(report.data["apply"]["ledger_updated"], true);
        assert!(ctx.paths.ledger_lock_file().is_file());
        assert_eq!(
            fs::read_link(root.join("home/.claude/skills/shared"))?,
            root.join("brew/opt/beta/share/beta/skills/shared")
        );
        Ok(())
    }

    #[test]
    fn target_overrides_fail_closed_before_any_state_is_created() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let ctx = context(&root)?;
        for bad in ["kimi", "not-a-harness"] {
            let args = SyncArgs {
                set_targets: vec![bad.to_owned()],
                ..SyncArgs::default()
            };
            assert!(matches!(run(&ctx, &args), Err(AppError::Usage(_))));
        }
        assert!(!ctx.paths.xdg_state_home.exists());

        let manifest = ApmManifestState {
            exists: true,
            targets: vec!["claude".to_owned(), "codex".to_owned()],
            ..ApmManifestState::default()
        };
        let removed = apm_target_names(&ctx.registry, &["cc".to_owned()], "--remove-target")?;
        assert_eq!(
            target_update_override(&[], &removed, &manifest, &[]),
            Some(TargetUpdateMode::Replace(vec!["codex".to_owned()]))
        );
        let set = apm_target_names(&ctx.registry, &["cod".to_owned(), "codex".to_owned()], "x")?;
        assert_eq!(
            target_update_override(&set, &[], &manifest, &[]),
            Some(TargetUpdateMode::Replace(vec!["codex".to_owned()]))
        );
        assert_eq!(target_update_override(&[], &[], &manifest, &[]), None);
        Ok(())
    }

    fn is_offline_error(result: &Result<CommandReport, AppError>) -> bool {
        matches!(
            result,
            Err(AppError::Operational { diagnostics, .. })
                if diagnostics.iter().any(|d| d.code == DiagnosticCode::OfflineRemoteDeps)
        )
    }

    fn non_probe_calls(log: &Path) -> Vec<String> {
        read_log(log)
            .lines()
            .filter(|line| *line != "--version")
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn offline_remote_deps_fail_closed_before_lock_and_teardown() -> TestResult {
        // R8-06 (a): an APM-routed target would first clean up a working Homebrew symlink.
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.targets = vec!["claude".to_owned()];
        let pkgshare = formula_dir(&root, "alpha")?;
        skill(&pkgshare.join("skills/alpha-skill"), "# alpha")?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;
        let log = stub_apm(&root)?;
        ctx.config.backend = BackendChoice::Symlink;
        run(&ctx, &SyncArgs::default())?;
        let link = root.join("home/.claude/skills/alpha-skill");
        let link_target = fs::read_link(&link)?;

        let manifest = ctx.paths.user_apm_manifest();
        fs::create_dir_all(ctx.paths.user_apm_dir())?;
        let remote = "name: user\ntargets: [claude]\ndependencies:\n  apm:\n    - https://example.com/org/repo\n";
        fs::write(&manifest, remote)?;
        fs::remove_file(ctx.paths.ledger_lock_file())?;
        ctx.config.backend = BackendChoice::Apm;
        ctx.config.offline = true;
        let result = run(&ctx, &SyncArgs::default());
        assert!(is_offline_error(&result), "got {result:?}");
        assert_eq!(
            fs::read_link(&link)?,
            link_target,
            "cleanup ran before guard"
        );
        assert!(!ctx.paths.ledger_lock_file().exists(), "lock created");
        assert!(non_probe_calls(&log).is_empty());
        assert_eq!(fs::read_to_string(&manifest)?, remote);

        // R8-06 (b): a prune-only APM transition (no reconcile, zero install workload).
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        fs::create_dir_all(root.join("home"))?;
        let native = formula_dir(&root, "alpha")?.join("apm/alpha");
        skill(&native.join("skills/alpha-skill"), "# alpha")?;
        fs::write(native.join("apm.yml"), "name: alpha\nversion: 1.0.0\n")?;
        executable(&root.join("bin/codex"), "#!/bin/sh\nexit 0\n")?;
        let log = stub_apm(&root)?;
        run(&ctx, &SyncArgs::default())?;
        let manifest = ctx.paths.user_apm_manifest();
        let remote = format!(
            "name: user\ndependencies:\n  apm:\n    - {}\n    - https://example.com/org/repo\n",
            native.display()
        );
        fs::write(&manifest, &remote)?;
        fs::remove_file(ctx.paths.ledger_lock_file())?;
        fs::write(&log, "")?;
        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
        let ledger_before = fs::read(&ledger_path)?;
        ctx.config.legacy_skill_paths = true;
        ctx.config.offline = true;
        for dry_run in [true, false] {
            ctx.config.dry_run = dry_run;
            let result = run(&ctx, &SyncArgs::default());
            assert!(is_offline_error(&result), "dry_run={dry_run}: {result:?}");
        }
        assert!(!ctx.paths.ledger_lock_file().exists(), "lock created");
        assert!(non_probe_calls(&log).is_empty(), "{}", read_log(&log));
        assert!(!root.join("home/.codex/skills/alpha-skill").exists());
        assert_eq!(fs::read(&ledger_path)?, ledger_before);
        assert_eq!(fs::read_to_string(&manifest)?, remote);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn locked_pass_refreshes_discovery_and_hashes_after_waiting_for_lock() -> TestResult {
        // R8-10: the skill changes while sync waits for the ledger lock.
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let ctx = context(&root)?;
        let skill_dir = formula_dir(&root, "alpha")?.join("skills/alpha-skill");
        skill(&skill_dir, "# before upgrade")?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;

        let held = LedgerLock::acquire(&ctx.paths)?;
        let worker_root = root.clone();
        let worker = std::thread::spawn(move || -> Result<bool, String> {
            let mut ctx = context(&worker_root).map_err(|e| e.to_string())?;
            ctx.config.backend = BackendChoice::Symlink;
            ctx.config.targets = vec!["claude".to_owned()];
            let report = run(&ctx, &SyncArgs::default()).map_err(|e| e.to_string())?;
            Ok(report.data["apply"]["ledger_updated"] == true)
        });
        // Let the worker finish its unlocked pass and block on the lock.
        std::thread::sleep(std::time::Duration::from_millis(500));
        skill(&skill_dir, "# after upgrade, new bytes")?;
        drop(held);
        let updated = worker.join().map_err(|_| "worker panicked")??;
        assert!(updated);

        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
        let ledger = read_ledger_unlocked(&ledger_path)?.ok_or("ledger")?;
        let record = ledger
            .entries
            .get("alpha")
            .and_then(|entry| entry.skills.get("alpha-skill"))
            .ok_or("skill record")?;
        assert_eq!(
            record.sha256,
            crate::discovery::hash_skill_tree(&skill_dir)?,
            "locked pass recorded a stale pre-lock digest"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn narrowing_install_sees_current_phase1_selection() -> TestResult {
        // R8-12: the bare narrowing `apm install` must not read the previous cache selection.
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        fs::create_dir_all(root.join("home"))?;
        let beta = formula_dir(&root, "beta")?;
        skill(&beta.join("skills/beta-skill"), "# beta")?;
        skill(&beta.join("skills/setup"), "# generic")?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;
        executable(&root.join("bin/codex"), "#!/bin/sh\nexit 0\n")?;
        let log = root.join("apm.log");
        let generic = ctx
            .paths
            .phase1_packages_cache_dir()
            .join("beta/skills/setup");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{log}'
if [ "$1" = "install" ]; then
  if [ -e '{generic}' ]; then echo "saw-generic: $*" >> '{log}'; fi
fi
if [ "$1" = "install" ] && [ "$2" = "-g" ] && [ $# -gt 2 ]; then
  shift 2
  deps=""
  targets=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --target) targets="$2"; shift 2 ;;
      *) deps="$deps $1"; shift ;;
    esac
  done
  manifest="$HOME/.apm/apm.yml"
  if [ ! -f "$manifest" ]; then
    mkdir -p "$HOME/.apm"
    {{
      echo "name: user"
      echo "targets: [$targets]"
      echo "dependencies:"
      echo "  apm:"
      for dep in $deps; do echo "    - $dep"; done
    }} > "$manifest"
  fi
fi
exit 0
"#,
            log = log.display(),
            generic = generic.display()
        );
        executable(&root.join("bin/apm"), &script)?;

        ctx.config.include_generic = true;
        ctx.config.targets = vec!["claude".to_owned(), "codex".to_owned()];
        run(&ctx, &SyncArgs::default())?;
        assert!(generic.join("SKILL.md").is_file());
        assert!(read_log(&log).contains("--target claude,codex"));

        fs::write(&log, "")?;
        ctx.config.include_generic = false;
        ctx.config.targets = vec!["claude".to_owned()];
        let narrow = SyncArgs {
            remove_target: vec!["codex".to_owned()],
            ..SyncArgs::default()
        };
        let report = run(&ctx, &narrow)?;
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        let calls = read_log(&log);
        assert!(
            calls.lines().any(|line| line == "install -g"),
            "expected a bare narrowing install: {calls}"
        );
        assert!(
            !calls.contains("saw-generic"),
            "an install read the stale selection: {calls}"
        );
        assert!(!generic.exists());
        Ok(())
    }
}
