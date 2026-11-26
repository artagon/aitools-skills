use crate::backend::ExecutionPlan;
use crate::config::EffectiveConfig;
use crate::discovery::DiscoveryResult;
use crate::error::AppError;
use crate::ledger::Ledger;
use crate::paths::AppPaths;
use crate::preflight::PreflightReport;
use crate::targets::ResolvedTargets;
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
    pub fn plan_sync(_input: &PlanInput<'_>) -> Result<ExecutionPlan, AppError> {
        Err(AppError::NotImplemented("backend::planner::plan_sync"))
    }

    /// Plan pruning of uninstalled tap formulae and dangling tap-managed symlinks.
    pub fn plan_prune(
        _paths: &AppPaths,
        _config: &EffectiveConfig,
        _discovery: &DiscoveryResult,
        _ledger: Option<&Ledger>,
    ) -> Result<ExecutionPlan, AppError> {
        Err(AppError::NotImplemented("backend::planner::plan_prune"))
    }

    /// Plan deregistration of named tap formulae (or `--all`) while preserving user skills.
    pub fn plan_uninstall(
        _paths: &AppPaths,
        _config: &EffectiveConfig,
        _ledger: Option<&Ledger>,
        _formulae: &[String],
        _all: bool,
    ) -> Result<ExecutionPlan, AppError> {
        Err(AppError::NotImplemented("backend::planner::plan_uninstall"))
    }
}
