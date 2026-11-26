use std::path::Path;

use serde::Serialize;

use crate::backend::{ActionPhase, ApplyReport, HybridPlanner, PlanSummary};
use crate::cli::UninstallArgs;
use crate::commands::AppContext;
use crate::commands::sync::{LedgerAccess, apm_backend_for, result_lines, run_phase, summary_line};
use crate::error::AppError;
use crate::output::CommandReport;
use crate::targets::Scope;

/// Ordered `uninstall` phases: APM teardown strictly before symlink removal.
const UNINSTALL_PHASES: [ActionPhase; 2] = [ActionPhase::PruneApm, ActionPhase::PruneSymlinks];

#[derive(Debug, Serialize)]
struct UninstallData<'a> {
    scope: Scope,
    all: bool,
    requested: &'a [String],
    /// Requested formula names that the ledger does not track (nothing to deregister).
    untracked: Vec<&'a str>,
    ledger_path: &'a Path,
    ledger_found: bool,
    summary: &'a PlanSummary,
    apply: &'a ApplyReport,
}

/// Execute `aitools-skills uninstall` (deregister named tap formulae or `--all`, preserving user skills).
pub fn run(ctx: &AppContext, args: &UninstallArgs) -> Result<CommandReport, AppError> {
    if args.formulae.is_empty() && !args.all {
        return Err(AppError::Usage(
            "specify at least one formula name or pass --all".to_owned(),
        ));
    }
    let dry_run = ctx.config.dry_run;

    let mut access = LedgerAccess::open(ctx)?;
    // Only ledger-tracked deployments are planned, so non-tap user skills are never touched.
    let plan = HybridPlanner::plan_uninstall(
        &ctx.paths,
        &ctx.config,
        access.ledger.as_ref(),
        &args.formulae,
        args.all,
    )?;

    let apm = apm_backend_for(ctx, &plan.actions, None)?;
    let mut results = Vec::new();
    for phase in UNINSTALL_PHASES {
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

    let untracked: Vec<&str> = args
        .formulae
        .iter()
        .map(String::as_str)
        .filter(|name| {
            access
                .ledger
                .as_ref()
                .is_none_or(|ledger| !ledger.entries.contains_key(*name))
        })
        .collect();
    let apply = ApplyReport {
        dry_run,
        results,
        summary: plan.summary.clone(),
        diagnostics: plan.diagnostics.clone(),
        ledger_updated,
    };
    let data = UninstallData {
        scope: ctx.config.scope,
        all: args.all,
        requested: &args.formulae,
        untracked: untracked.clone(),
        ledger_path: &access.path,
        ledger_found: access.ledger.is_some(),
        summary: &plan.summary,
        apply: &apply,
    };

    let mut human_lines = vec![format!(
        "Uninstall{} (scope {})",
        if dry_run { " plan (dry-run)" } else { "" },
        ctx.config.scope
    )];
    for name in &untracked {
        human_lines.push(format!("  not tracked in ledger: {}", name.escape_debug()));
    }
    human_lines.extend(result_lines(&apply.results));
    human_lines.push(summary_line(&plan.summary));
    if ledger_updated {
        human_lines.push(format!(
            "  ledger updated: {}",
            access.path.to_string_lossy().escape_debug()
        ));
    }

    let mut report = CommandReport::new("uninstall", dry_run, serde_json::to_value(&data)?);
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
    use crate::error::ExitCode;
    use crate::ledger::{Ledger, read_ledger_unlocked};
    use crate::targets::BackendChoice;

    fn args(formulae: &[&str], all: bool) -> UninstallArgs {
        UninstallArgs {
            formulae: formulae.iter().map(|name| (*name).to_owned()).collect(),
            all,
        }
    }

    #[test]
    fn missing_formula_and_all_is_a_usage_error() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let ctx = context(&root)?;
        let err = run(&ctx, &args(&[], false))
            .err()
            .ok_or("expected usage error")?;
        assert!(matches!(err, AppError::Usage(_)));
        assert_eq!(err.exit_code(), ExitCode::UsageOrBlocked);
        assert_eq!(err.exit_code().code(), 2);
        assert!(!ctx.paths.xdg_state_home.exists());
        Ok(())
    }

    #[test]
    fn uninstall_named_then_all_preserves_user_skills() -> TestResult {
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
        let ledger_path = Ledger::ledger_path(&ctx.paths, Scope::User);

        ctx.config.dry_run = true;
        let before = tree(&root);
        let preview = run(&ctx, &args(&["beta", "ghost"], false))?;
        assert_eq!(tree(&root), before, "dry-run uninstall must be write-free");
        assert_eq!(preview.data["untracked"], serde_json::json!(["ghost"]));
        assert_eq!(preview.data["summary"]["planned_symlink_prunes"], 1);

        ctx.config.dry_run = false;
        let report = run(&ctx, &args(&["beta"], false))?;
        assert_eq!(report.data["apply"]["ledger_updated"], true);
        assert!(fs::symlink_metadata(skills_dir.join("beta-skill")).is_err());
        assert!(fs::read_link(skills_dir.join("alpha-skill")).is_ok());
        assert!(user_skill.join("SKILL.md").is_file());
        let ledger = read_ledger_unlocked(&ledger_path)?.ok_or("ledger")?;
        assert!(ledger.entries.contains_key("alpha"));
        assert!(!ledger.entries.contains_key("beta"));

        let report = run(&ctx, &args(&[], true))?;
        assert_eq!(report.data["apply"]["ledger_updated"], true);
        assert!(fs::symlink_metadata(skills_dir.join("alpha-skill")).is_err());
        assert!(user_skill.join("SKILL.md").is_file());
        let ledger = read_ledger_unlocked(&ledger_path)?.ok_or("ledger")?;
        assert!(ledger.entries.is_empty());
        // The Homebrew sources themselves are never touched.
        assert!(
            root.join("brew/opt/alpha/share/alpha/skills/alpha-skill/SKILL.md")
                .is_file()
        );
        Ok(())
    }
}
