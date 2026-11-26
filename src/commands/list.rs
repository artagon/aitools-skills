use serde_json::{json, to_value};

use crate::cli::ListArgs;
use crate::commands::AppContext;
use crate::discovery::{BundleKind, DiscoveryOptions, discover_tap_formulae};
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills list` (read-only tap skill, CLI detection, and passive asset inventory).
pub fn run(ctx: &AppContext, args: &ListArgs) -> Result<CommandReport, AppError> {
    let config = &ctx.config;
    let discovery_opts = DiscoveryOptions {
        tap: config.tap.clone(),
        include_generic: config.include_generic,
        include_contributor: false,
        include_passive_assets: args.assets,
        compute_hashes: false,
        only_formulae: config.formulae.clone(),
        exclude_formulae: config.exclude.clone(),
    };
    let discovery = discover_tap_formulae(&ctx.paths, &discovery_opts)?;
    let detected = ctx.registry.detect_installed(&ctx.paths, &ctx.env)?;

    let mut human_lines = vec![format!(
        "Tap Formulae & Skills ({})",
        discovery.tap.escape_debug()
    )];
    let mut passive_lines = Vec::new();
    let mut formulae = Vec::new();
    let mut skill_count = 0;
    let mut generic_count = 0;
    let mut passive_count = 0;

    for formula in discovery.formulae.values() {
        human_lines.push(format!(
            "  {} {}",
            formula.name,
            formula.version.escape_debug()
        ));
        let mut skills = Vec::new();
        for skill in &formula.skills {
            let generic = skill.kind == BundleKind::GenericSkill;
            generic_count += usize::from(generic);
            let kind_label = if generic { " (generic)" } else { "" };
            human_lines.push(format!("    {}{kind_label}", skill.name.escape_debug()));
            skills.push(json!({
                "name": skill.name,
                "kind": skill.kind,
                "source_dir": to_value(&skill.source_dir)?,
                "description": skill.description,
            }));
        }
        skill_count += skills.len();
        let mut entry = json!({
            "name": formula.name,
            "version": formula.version,
            "package_format": formula.package_format,
            "opt_prefix": to_value(&formula.opt_prefix)?,
            "pkgshare": to_value(&formula.pkgshare)?,
            "skills": skills,
        });
        if args.assets {
            passive_count += formula.passive_assets.len();
            for asset in &formula.passive_assets {
                passive_lines.push(format!(
                    "  {}/{}  {}",
                    formula.name,
                    asset.name.escape_debug(),
                    asset.path.to_string_lossy().escape_debug(),
                ));
            }
            entry["passive_assets"] = to_value(&formula.passive_assets)?;
        }
        formulae.push(entry);
    }
    if formulae.is_empty() {
        human_lines.push("  No tap formulae with discoverable bundles".to_owned());
    }

    let mut selected = detected.clone();
    if !args.detected_only && !args.all_targets {
        for token in config.targets.iter().flat_map(|target| target.split(',')) {
            if !token.trim().eq_ignore_ascii_case("detected") {
                selected.insert(ctx.registry.resolve_alias(token)?);
            }
        }
    }
    let show_all = !args.detected_only && (args.all_targets || selected.is_empty());
    let mut targets = Vec::new();
    human_lines.push(format!(
        "Detected Agent Harnesses ({} detected)",
        detected.len()
    ));
    for spec in ctx.registry.specs().values() {
        if !show_all && !selected.contains(&spec.id) {
            continue;
        }
        let is_detected = detected.contains(&spec.id);
        let destination_dir = ctx.registry.destination_dir(
            spec.id,
            &ctx.paths,
            &ctx.env,
            config.scope,
            config.legacy_skill_paths,
        );
        let status = if is_detected {
            "detected"
        } else {
            "undetected"
        };
        human_lines.push(format!("  {} ({status})", spec.display_name));
        targets.push(json!({
            "id": spec.id,
            "display_name": spec.display_name,
            "detected": is_detected,
            "apm_target": spec.apm_target,
            "destination_dir": to_value(destination_dir)?,
            "aliases": spec.aliases,
        }));
    }
    if targets.is_empty() {
        human_lines.push("  No harnesses detected".to_owned());
    }
    if args.assets {
        human_lines.push("Passive Non-Skill Assets (never auto-activated)".to_owned());
        if passive_lines.is_empty() {
            passive_lines.push("  None found".to_owned());
        }
        human_lines.extend(passive_lines);
    }

    let data = json!({
        "tap": discovery.tap,
        "brew_prefix": to_value(&discovery.brew_prefix)?,
        "scope": config.scope,
        "totals": {
            "formulae": formulae.len(),
            "skills": skill_count,
            "generic_skills": generic_count,
            "passive_assets": passive_count,
            "detected_targets": detected.len(),
        },
        "formulae": formulae,
        "targets": targets,
    });
    let mut report = CommandReport::new("list", config.dry_run, data);
    report.human_lines = human_lines;
    report.diagnostics = discovery.diagnostics;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::*;
    use crate::config::EffectiveConfig;
    use crate::error::{DiagnosticCode, ExitCode};
    use crate::paths::{AppPaths, EnvSource, MapEnv};
    use crate::targets::{HarnessId, HarnessRegistry, Scope};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn context(root: &Path) -> Result<AppContext, AppError> {
        let env = EnvSource::Map(
            MapEnv::new()
                .with("HOME", root.join("home"))
                .with("XDG_STATE_HOME", root.join("state"))
                .with("PATH", root.join("bin")),
        );
        Ok(AppContext {
            paths: AppPaths::resolve_with(
                Some(&root.join("brew")),
                Some(root),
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

    fn formula(root: &Path, name: &str) -> std::io::Result<PathBuf> {
        let opt = root.join("brew/opt").join(name);
        fs::create_dir_all(&opt)?;
        fs::write(
            opt.join("INSTALL_RECEIPT.json"),
            r#"{"source":{"tap":"artagon/aitools","versions":{"stable":"1.2.3"}}}"#,
        )?;
        Ok(opt.join("share").join(name))
    }

    fn skill(dir: &Path, contents: &str) -> std::io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("SKILL.md"), contents)
    }

    fn executable(path: &Path, contents: &[u8]) -> std::io::Result<()> {
        fs::write(path, contents)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    }

    #[test]
    fn reports_sorted_inventory_and_keeps_passive_assets_opt_in() -> TestResult {
        let tmp = TempDir::new()?;
        let mut ctx = context(tmp.path())?;
        ctx.config.contributor = true;
        let pkgshare = formula(tmp.path(), "zeta")?;
        skill(&pkgshare.join("skills/setup"), "# Generic skill")?;
        let native = formula(tmp.path(), "alpha")?.join("apm/alpha");
        skill(
            &native.join("skills/alpha-skill"),
            "---\ndescription: Example skill\n---\n",
        )?;
        skill(
            &native.join("skills/maintainer"),
            "---\naudience: contributor\n---\n",
        )?;
        fs::write(native.join("apm.yml"), "name: alpha\n")?;
        let hook = pkgshare.join("hooks/fixture.sh");
        fs::create_dir_all(pkgshare.join("hooks"))?;
        fs::write(&hook, b"passive asset")?;
        let bin = tmp.path().join("bin");
        fs::create_dir(&bin)?;
        executable(&bin.join("claude"), b"#!/bin/sh\nexit 0\n")?;
        executable(&bin.join("apm"), b"#!/bin/sh\n: > \"$0.called\"\nexit 1\n")?;

        let args = ListArgs::default();
        let report = run(&ctx, &args)?;
        assert_eq!(report.data, run(&ctx, &args)?.data);
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert!(report.diagnostics.is_empty());
        assert_eq!(report.data["tap"], "artagon/aitools");
        assert_eq!(report.data["scope"], "user");
        assert_eq!(
            report.data["brew_prefix"],
            to_value(&ctx.paths.brew_prefix)?
        );
        assert_eq!(
            report.data["totals"],
            json!({
                "formulae": 2, "skills": 2, "generic_skills": 1,
                "passive_assets": 0, "detected_targets": 1,
            })
        );
        assert_eq!(
            report.data["formulae"][0],
            json!({
                "name": "alpha", "version": "1.2.3", "package_format": "native-apm",
                "opt_prefix": ctx.paths.brew_prefix.join("opt/alpha"),
                "pkgshare": ctx.paths.brew_prefix.join("opt/alpha/share/alpha"),
                "skills": [{
                    "name": "alpha-skill", "kind": "skill", "description": "Example skill",
                    "source_dir": native.join("skills/alpha-skill"),
                }],
            }),
        );
        let zeta = &report.data["formulae"][1];
        assert_eq!(zeta["name"], "zeta");
        assert_eq!(zeta["package_format"], "pkgshare-skills");
        assert_eq!(zeta["skills"][0]["kind"], "generic-skill");
        assert!(zeta.get("passive_assets").is_none());
        assert_eq!(report.data["targets"][0]["id"], "claude");
        assert_eq!(report.data["targets"][0]["detected"], true);
        assert!(
            report
                .human_lines
                .iter()
                .all(|line| !line.contains("Passive Non-Skill Assets"))
        );

        let report = run(
            &ctx,
            &ListArgs {
                assets: true,
                ..args
            },
        )?;
        assert_eq!(report.data["totals"]["passive_assets"], 1);
        assert_eq!(report.data["formulae"][0]["passive_assets"], json!([]));
        let asset = &report.data["formulae"][1]["passive_assets"][0];
        assert_eq!(asset["kind"], "hook");
        assert_eq!(asset["path"], to_value(&hook)?);
        assert!(
            report
                .human_lines
                .iter()
                .any(|line| line.contains("never auto-activated"))
        );

        ctx.config.exclude = vec!["zeta".to_owned()];
        fs::write(native.join("apm.yml"), "targets: [claude]\n")?;
        let invalid = run(&ctx, &ListArgs::default())?;
        assert_eq!(invalid.data["totals"]["formulae"], 1);
        assert_eq!(invalid.diagnostics.len(), 1);
        assert_eq!(
            invalid.diagnostics[0].code,
            DiagnosticCode::InvalidPackageManifest
        );
        assert_eq!(
            invalid.effective_exit_code(false),
            ExitCode::OperationalError
        );
        assert!(!ctx.paths.home.exists());
        assert!(!ctx.paths.home.join(".apm").exists());
        assert!(!ctx.paths.xdg_state_home.exists());
        assert!(!bin.join("apm.called").exists());
        Ok(())
    }

    #[test]
    fn target_filters_and_empty_tap_keep_totals_consistent() -> TestResult {
        let tmp = TempDir::new()?;
        let mut ctx = context(tmp.path())?;
        let empty = run(&ctx, &ListArgs::default())?;
        assert!(empty.diagnostics.is_empty());
        assert_eq!(empty.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(empty.data["formulae"], json!([]));
        assert_eq!(empty.data["totals"]["formulae"], 0);
        assert_eq!(empty.data["totals"]["detected_targets"], 0);
        assert_eq!(
            empty.data["targets"].as_array().map(Vec::len),
            Some(HarnessId::ALL.len())
        );

        let bin = tmp.path().join("bin");
        fs::create_dir(&bin)?;
        executable(&bin.join("claude"), b"#!/bin/sh\nexit 0\n")?;
        ctx.config.targets = vec!["claude-code,cod".to_owned()];
        ctx.config.scope = Scope::Project;

        let default = run(&ctx, &ListArgs::default())?;
        assert_eq!(default.data["targets"].as_array().map(Vec::len), Some(2));
        let codex = &default.data["targets"][1];
        assert_eq!(codex["id"], "codex");
        assert_eq!(codex["detected"], false);
        assert_eq!(codex["apm_target"], "codex");
        assert_eq!(
            codex["destination_dir"],
            to_value(tmp.path().join(".agents/skills"))?
        );
        assert!(
            codex["aliases"]
                .as_array()
                .is_some_and(|aliases| aliases.contains(&json!("cod")))
        );

        let detected = run(
            &ctx,
            &ListArgs {
                detected_only: true,
                ..ListArgs::default()
            },
        )?;
        assert_eq!(
            detected.data["targets"],
            json!([default.data["targets"][0]])
        );
        let all = run(
            &ctx,
            &ListArgs {
                all_targets: true,
                ..ListArgs::default()
            },
        )?;
        assert_eq!(
            all.data["targets"].as_array().map(Vec::len),
            Some(HarnessId::ALL.len())
        );
        assert_eq!(all.data["totals"]["detected_targets"], 1);
        assert_eq!(all.effective_exit_code(false), ExitCode::Ok);

        ctx.config.targets = vec!["unknown-harness".to_owned()];
        assert!(matches!(
            run(&ctx, &ListArgs::default()),
            Err(AppError::Usage(_))
        ));
        assert!(!ctx.paths.brew_prefix.exists());
        assert!(!ctx.paths.xdg_state_home.exists());
        Ok(())
    }
}
