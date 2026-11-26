use std::path::Path;

use serde::Serialize;

use crate::backend::{ActionPhase, ApplyReport, HybridPlanner, PlanSummary};
use crate::cli::PruneArgs;
use crate::commands::AppContext;
use crate::commands::sync::{LedgerAccess, apm_backend_for, result_lines, run_phase, summary_line};
use crate::discovery::{DiscoveryOptions, discover_tap_formulae};
use crate::error::AppError;
use crate::output::CommandReport;
use crate::targets::Scope;

/// Ordered `prune` phases: APM teardown strictly before symlink removal.
const PRUNE_PHASES: [ActionPhase; 2] = [ActionPhase::PruneApm, ActionPhase::PruneSymlinks];

#[derive(Debug, Serialize)]
struct PruneData<'a> {
    scope: Scope,
    brew_prefix: &'a Path,
    ledger_path: &'a Path,
    ledger_found: bool,
    summary: &'a PlanSummary,
    apply: &'a ApplyReport,
}

/// Execute `aitools-skills prune` (reconcile uninstalled tap formulae and dangling symlinks).
pub fn run(ctx: &AppContext, _args: &PruneArgs) -> Result<CommandReport, AppError> {
    let config = &ctx.config;
    let dry_run = config.dry_run;
    // Include every skill kind so still-installed formulae never look partially uninstalled.
    let discovery = discover_tap_formulae(
        &ctx.paths,
        &DiscoveryOptions {
            tap: config.tap.clone(),
            include_generic: true,
            include_contributor: true,
            include_passive_assets: false,
            compute_hashes: false,
            only_formulae: config.formulae.clone(),
            exclude_formulae: config.exclude.clone(),
        },
    )?;

    let mut access = LedgerAccess::open(ctx)?;
    let plan = HybridPlanner::plan_prune(&ctx.paths, config, &discovery, access.ledger.as_ref())?;

    let apm = apm_backend_for(ctx, &plan.actions, None)?;
    let mut results = Vec::new();
    for phase in PRUNE_PHASES {
        run_phase(
            &ctx.paths,
            &apm,
            phase,
            &plan.actions,
            dry_run,
            &mut results,
        )?;
    }
    let ledger_updated = access.persist_if_changed(plan.next_ledger.as_ref())?;

    let apply = ApplyReport {
        dry_run,
        results,
        summary: plan.summary.clone(),
        diagnostics: plan.diagnostics.clone(),
        ledger_updated,
    };
    let data = PruneData {
        scope: config.scope,
        brew_prefix: &ctx.paths.brew_prefix,
        ledger_path: &access.path,
        ledger_found: access.ledger.is_some(),
        summary: &plan.summary,
        apply: &apply,
    };

    let mut human_lines = vec![format!(
        "Prune{} (scope {})",
        if dry_run { " plan (dry-run)" } else { "" },
        config.scope
    )];
    if access.ledger.is_none() {
        human_lines.push("  No ownership ledger for this scope; nothing to prune".to_owned());
    }
    human_lines.extend(result_lines(&apply.results));
    human_lines.push(summary_line(&plan.summary));
    if ledger_updated {
        human_lines.push(format!(
            "  ledger updated: {}",
            access.path.to_string_lossy().escape_debug()
        ));
    }

    let mut report = CommandReport::new("prune", dry_run, serde_json::to_value(&data)?);
    report.human_lines = human_lines;
    report.diagnostics = plan.diagnostics;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::cli::SyncArgs;
    use crate::commands::sync;
    use crate::commands::sync::test_support::{
        TestResult, context, executable, formula_dir, skill, tree,
    };
    use crate::ledger::{Ledger, read_ledger_unlocked};
    use crate::targets::BackendChoice;

    #[test]
    fn prunes_uninstalled_formulae_and_keeps_installed_and_user_skills() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.backend = BackendChoice::Symlink;
        skill(
            &formula_dir(&root, "alpha")?.join("skills/alpha-skill"),
            "# a",
        )?;
        skill(
            &formula_dir(&root, "beta")?.join("skills/beta-skill"),
            "# b",
        )?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;
        let skills_dir = root.join("home/.claude/skills");
        let user_skill = skills_dir.join("my-own");
        skill(&user_skill, "# mine")?;
        sync::run(&ctx, &SyncArgs::default())?;
        assert!(fs::read_link(skills_dir.join("beta-skill")).is_ok());

        fs::remove_dir_all(root.join("brew/opt/beta"))?;
        ctx.config.dry_run = true;
        let before = tree(&root);
        let preview = run(&ctx, &PruneArgs::default())?;
        assert_eq!(tree(&root), before, "dry-run prune must be write-free");
        assert_eq!(preview.data["summary"]["planned_symlink_prunes"], 1);
        assert_eq!(preview.data["apply"]["ledger_updated"], false);

        ctx.config.dry_run = false;
        let report = run(&ctx, &PruneArgs::default())?;
        assert_eq!(report.data["apply"]["ledger_updated"], true);
        assert!(fs::symlink_metadata(skills_dir.join("beta-skill")).is_err());
        assert!(fs::read_link(skills_dir.join("alpha-skill")).is_ok());
        assert!(user_skill.join("SKILL.md").is_file());
        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
        let ledger = read_ledger_unlocked(&ledger_path)?.ok_or("ledger")?;
        assert!(ledger.entries.contains_key("alpha"));
        assert!(!ledger.entries.contains_key("beta"));

        let again = run(&ctx, &PruneArgs::default())?;
        assert_eq!(again.data["apply"]["ledger_updated"], false);
        assert_eq!(again.data["apply"]["results"], serde_json::json!([]));
        Ok(())
    }

    #[test]
    fn corrupt_install_receipt_fails_closed_without_mutation() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.backend = BackendChoice::Symlink;
        let alpha = formula_dir(&root, "alpha")?;
        skill(&alpha.join("skills/alpha-skill"), "# a")?;
        executable(&root.join("bin/claude"), "#!/bin/sh\nexit 0\n")?;
        sync::run(&ctx, &SyncArgs::default())?;
        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);
        let ledger_before = fs::read(&ledger_path)?;

        fs::write(
            root.join("brew/opt/alpha/INSTALL_RECEIPT.json"),
            b"{not json",
        )?;
        assert!(matches!(
            run(&ctx, &PruneArgs::default()),
            Err(AppError::PreflightBlocked { .. })
        ));
        assert!(fs::read_link(root.join("home/.claude/skills/alpha-skill")).is_ok());
        assert_eq!(fs::read(&ledger_path)?, ledger_before);
        Ok(())
    }

    #[test]
    fn missing_ledger_is_a_no_op() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.dry_run = true;
        let report = run(&ctx, &PruneArgs::default())?;
        assert_eq!(report.data["ledger_found"], false);
        assert!(!ctx.paths.xdg_state_home.exists());
        Ok(())
    }
}
