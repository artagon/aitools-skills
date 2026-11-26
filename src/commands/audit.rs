use std::path::PathBuf;

use serde_json::{json, to_value};

use crate::backend::apm::redact_sensitive_text;
use crate::backend::{ApmBackend, SymlinkBackend};
use crate::cli::AuditArgs;
use crate::commands::AppContext;
use crate::discovery::{DiscoveryOptions, PackageFormat, discover_tap_formulae, hash_skill_tree};
use crate::error::{AppError, Diagnostic, DiagnosticCode, ExitCode, Severity};
use crate::ledger::{BackendKind, Ledger, read_ledger_for_scope};
use crate::output::CommandReport;
use crate::preflight::{DestOrigin, classify_destination};
use crate::targets::{BackendChoice, Scope};

const SNIPPET_CHARS: usize = 600;

/// Execute `aitools-skills audit` (`apm audit --ci` in `~/.apm` for user scope or `<project_dir>`
/// for project scope, plus native symlink and SHA-256 ledger integrity verification).
///
/// `--dry-run` never spawns `apm` (neither `--version` nor `audit --ci`); it only scans `PATH`.
pub fn run(ctx: &AppContext, _args: &AuditArgs) -> Result<CommandReport, AppError> {
    let config = &ctx.config;
    let dry_run = config.dry_run;
    let mut diagnostics = Vec::new();
    let mut exit_code_override: Option<ExitCode> = None;
    let mut human_lines = vec![format!(
        "Audit (scope: {}, backend: {})",
        config.scope, config.backend
    )];

    // 1. OpenAPM `apm audit --ci` with strict scope working-directory rule.
    let audit_dir: PathBuf = match config.scope {
        Scope::User => ctx.paths.user_apm_dir(),
        Scope::Project => ctx.paths.project_dir.clone(),
    };
    let manifest_path = audit_dir.join("apm.yml");
    let manifest_exists = manifest_path.is_file();

    let (apm_audit_status, apm_audit_json) = match config.backend {
        BackendChoice::Symlink => {
            human_lines.push("  OpenAPM audit: skipped (--backend symlink)".to_owned());
            (
                "skipped",
                json!({
                    "status": "skipped",
                    "reason": "symlink backend selected",
                    "working_dir": to_value(&audit_dir)?,
                    "manifest_exists": manifest_exists,
                }),
            )
        }
        BackendChoice::Auto | BackendChoice::Apm => {
            let probe = if dry_run {
                ApmBackend::probe_path_only(&ctx.env)
            } else {
                ApmBackend::probe(&ctx.env)?
            };
            if !probe.available {
                if config.backend == BackendChoice::Apm {
                    diagnostics.push(
                        Diagnostic::error(
                            DiagnosticCode::ApmUnavailable,
                            "OpenAPM (`apm`) executable was not found on PATH (required by `--backend apm`)",
                        )
                        .with_hint(
                            "Install OpenAPM via `brew install apm`, or retry with `--backend auto` or `--backend symlink`",
                        ),
                    );
                } else {
                    diagnostics.push(
                        Diagnostic::info(
                            DiagnosticCode::ApmUnavailable,
                            "OpenAPM (`apm`) was not found on PATH; running native symlink and SHA-256 checks only",
                        )
                        .with_hint("Install OpenAPM via `brew install apm` to include `apm audit --ci`"),
                    );
                }
                human_lines
                    .push("  OpenAPM audit: unavailable (`apm` not found on PATH)".to_owned());
                (
                    "unavailable",
                    json!({
                        "status": "unavailable",
                        "working_dir": to_value(&audit_dir)?,
                        "manifest_exists": manifest_exists,
                    }),
                )
            } else if !manifest_exists {
                human_lines.push(format!(
                    "  OpenAPM audit: skipped (no apm.yml in `{}`)",
                    audit_dir.display()
                ));
                (
                    "skipped",
                    json!({
                        "status": "skipped",
                        "reason": "apm.yml not present in scope working directory",
                        "working_dir": to_value(&audit_dir)?,
                        "manifest_exists": false,
                        "apm_path": to_value(&probe.path)?,
                        "apm_version": probe.version,
                    }),
                )
            } else if dry_run {
                human_lines.push(format!(
                    "  OpenAPM audit: skipped (dry-run; would run `apm audit --ci` in `{}`)",
                    audit_dir.display()
                ));
                (
                    "skipped",
                    json!({
                        "status": "skipped",
                        "reason": "dry-run never spawns `apm audit --ci`",
                        "working_dir": to_value(&audit_dir)?,
                        "manifest_exists": true,
                        "apm_path": to_value(&probe.path)?,
                        "apm_version": probe.version,
                    }),
                )
            } else {
                let backend = ApmBackend {
                    binary_path: probe.path.clone(),
                    offline: config.offline,
                };
                let result = backend.run_audit_ci(&audit_dir)?;

                if result.exit_code != 0 {
                    exit_code_override = Some(ExitCode::OperationalError);
                    // R8-04: only a redacted, bounded snippet reaches the diagnostic; raw child
                    // text never reaches `data`.
                    let snippet = audit_failure_snippet(
                        &redact_sensitive_text(&result.stderr),
                        &redact_sensitive_text(&result.stdout),
                    );
                    diagnostics.push(
                        Diagnostic::error(
                            DiagnosticCode::InvalidPackageManifest,
                            format!(
                                "`apm audit --ci` exited with status {} in `{}`: {snippet}",
                                result.exit_code,
                                audit_dir.display()
                            ),
                        )
                        .with_path(&manifest_path)
                        .with_hint(
                            "Inspect `apm audit --ci` findings and remediate before syncing",
                        ),
                    );
                    human_lines.push(format!(
                        "  OpenAPM audit: failed (exit {}, cwd: {})",
                        result.exit_code,
                        audit_dir.display()
                    ));
                    (
                        "failed",
                        json!({
                            "status": "failed",
                            "exit_code": result.exit_code,
                            "working_dir": to_value(&result.working_dir)?,
                            "manifest_exists": true,
                            "apm_path": to_value(&probe.path)?,
                            "apm_version": probe.version,
                            "output": child_output_summary(&result.stdout, &result.stderr),
                        }),
                    )
                } else {
                    human_lines.push(format!(
                        "  OpenAPM audit: passed (cwd: {})",
                        audit_dir.display()
                    ));
                    (
                        "passed",
                        json!({
                            "status": "passed",
                            "exit_code": 0,
                            "working_dir": to_value(&result.working_dir)?,
                            "manifest_exists": true,
                            "apm_path": to_value(&probe.path)?,
                            "apm_version": probe.version,
                            "output": child_output_summary(&result.stdout, &result.stderr),
                        }),
                    )
                }
            }
        }
    };

    // 2. Native tap package validation (always runs; surfaces `SymlinkInPackage` / `InvalidPackageManifest`).
    let discovery_opts = DiscoveryOptions {
        tap: config.tap.clone(),
        include_generic: config.include_generic,
        include_contributor: config.contributor,
        include_passive_assets: false,
        compute_hashes: false,
        only_formulae: config.formulae.clone(),
        exclude_formulae: config.exclude.clone(),
    };
    let discovery = discover_tap_formulae(&ctx.paths, &discovery_opts)?;
    let package_issues = discovery.diagnostics.len();
    let native_apm_packages = discovery
        .formulae
        .values()
        .filter(|formula| formula.package_format == PackageFormat::NativeApm)
        .count();
    diagnostics.extend(discovery.diagnostics.iter().cloned());

    // 3. Native ledger symlink & SHA-256 integrity checks (always runs, read-only unlocked).
    let ledger_path = Ledger::ledger_path(&ctx.paths, config.scope);
    let expected_project_root =
        (config.scope == Scope::Project).then_some(ctx.paths.project_dir.as_path());
    let ledger = read_ledger_for_scope(&ledger_path, config.scope, expected_project_root)?;

    let mut symlink_checks = Vec::new();
    let mut integrity_checks = Vec::new();
    let mut symlink_failed = 0usize;
    let mut integrity_hand_edited = 0usize;
    let mut integrity_failed = 0usize;

    if let Some(ledger_ref) = ledger.as_ref() {
        for (formula_name, entry) in &ledger_ref.entries {
            let in_filter = (config.formulae.is_empty()
                || config.formulae.iter().any(|f| f == formula_name))
                && !config.exclude.iter().any(|f| f == formula_name);
            if !in_filter {
                continue;
            }

            for (skill_name, record) in &entry.skills {
                for dep in &record.deployments {
                    let origin = classify_destination(&ctx.paths, &dep.path, Some(ledger_ref))?;
                    match dep.backend {
                        BackendKind::Symlink => {
                            let (ok, status, detail) = match &origin {
                                DestOrigin::BrokenSymlink { link_target, .. } => {
                                    diagnostics.push(
                                        Diagnostic::error(
                                            DiagnosticCode::BrokenSymlink,
                                            format!(
                                                "managed symlink `{}` is broken (target `{}` does not exist)",
                                                dep.path.display(),
                                                link_target.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(&dep.path)
                                        .with_hint("Run `aitools-skills prune` or `aitools-skills sync`"),
                                    );
                                    (
                                        false,
                                        "broken-symlink",
                                        Some(link_target.display().to_string()),
                                    )
                                }
                                DestOrigin::ForeignSymlink { link_target, .. } => {
                                    diagnostics.push(
                                        Diagnostic::error(
                                            DiagnosticCode::ForeignSymlinkConflict,
                                            format!(
                                                "managed symlink `{}` was replaced by foreign symlink -> `{}`",
                                                dep.path.display(),
                                                link_target.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(&dep.path),
                                    );
                                    (
                                        false,
                                        "foreign-symlink",
                                        Some(link_target.display().to_string()),
                                    )
                                }
                                DestOrigin::SymlinkedAncestor { ancestor } => {
                                    diagnostics.push(
                                        Diagnostic::error(
                                            DiagnosticCode::ForeignSymlinkConflict,
                                            format!(
                                                "managed symlink `{}` traverses symlinked ancestor `{}`",
                                                dep.path.display(),
                                                ancestor.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(ancestor),
                                    );
                                    (
                                        false,
                                        "symlinked-ancestor",
                                        Some(ancestor.display().to_string()),
                                    )
                                }
                                DestOrigin::LedgerSymlink { link_target, .. }
                                | DestOrigin::HomebrewSymlink { link_target, .. } => {
                                    match SymlinkBackend::verify_opt_source(
                                        &ctx.paths.brew_prefix,
                                        link_target,
                                    ) {
                                        Ok(()) => {
                                            (true, "ok", Some(link_target.display().to_string()))
                                        }
                                        Err(err) => {
                                            diagnostics.push(
                                                Diagnostic::error(
                                                    DiagnosticCode::ForeignSymlinkConflict,
                                                    format!(
                                                        "managed symlink `{}` failed opt-source validation: {err}",
                                                        dep.path.display()
                                                    ),
                                                )
                                                .with_formula(formula_name)
                                                .with_skill(skill_name)
                                                .with_target(dep.target.as_str())
                                                .with_path(&dep.path)
                                                .with_hint(
                                                    "Re-sync so symlinks point to stable `<brew_prefix>/opt/` paths, never `Cellar/`",
                                                ),
                                            );
                                            (false, "invalid-opt-target", Some(err.to_string()))
                                        }
                                    }
                                }
                                DestOrigin::Missing => {
                                    diagnostics.push(
                                        Diagnostic::warning(
                                            DiagnosticCode::BrokenSymlink,
                                            format!(
                                                "ledger-tracked symlink `{}` is missing on disk",
                                                dep.path.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(&dep.path),
                                    );
                                    (false, "missing", None)
                                }
                                DestOrigin::LedgerApmDir { .. }
                                | DestOrigin::UnmanagedDir { .. }
                                | DestOrigin::UnmanagedFile { .. } => {
                                    diagnostics.push(
                                        Diagnostic::error(
                                            DiagnosticCode::UnmanagedDirConflict,
                                            format!(
                                                "managed symlink `{}` was replaced by a non-symlink entry",
                                                dep.path.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(&dep.path),
                                    );
                                    (false, "replaced-by-non-symlink", None)
                                }
                            };
                            if !ok {
                                symlink_failed += 1;
                            }
                            symlink_checks.push(json!({
                                "formula": formula_name,
                                "skill": skill_name,
                                "target": dep.target,
                                "path": to_value(&dep.path)?,
                                "ok": ok,
                                "status": status,
                                "detail": detail,
                            }));
                        }
                        BackendKind::Apm => {
                            let (ok, status, actual_sha, detail) = match &origin {
                                DestOrigin::SymlinkedAncestor { ancestor } => {
                                    integrity_failed += 1;
                                    diagnostics.push(
                                        Diagnostic::error(
                                            DiagnosticCode::ForeignSymlinkConflict,
                                            format!(
                                                "deployed APM skill `{}` traverses symlinked ancestor `{}`",
                                                dep.path.display(),
                                                ancestor.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(ancestor),
                                    );
                                    (
                                        false,
                                        "symlinked-ancestor",
                                        None,
                                        Some(ancestor.display().to_string()),
                                    )
                                }
                                DestOrigin::ForeignSymlink { link_target, .. } => {
                                    integrity_failed += 1;
                                    diagnostics.push(
                                        Diagnostic::error(
                                            DiagnosticCode::ForeignSymlinkConflict,
                                            format!(
                                                "deployed APM skill `{}` was replaced by foreign symlink -> `{}`",
                                                dep.path.display(),
                                                link_target.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(&dep.path),
                                    );
                                    (
                                        false,
                                        "foreign-symlink",
                                        None,
                                        Some(link_target.display().to_string()),
                                    )
                                }
                                DestOrigin::BrokenSymlink { link_target, .. } => {
                                    integrity_failed += 1;
                                    diagnostics.push(
                                        Diagnostic::error(
                                            DiagnosticCode::BrokenSymlink,
                                            format!(
                                                "deployed APM skill `{}` was replaced by broken symlink -> `{}`",
                                                dep.path.display(),
                                                link_target.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(&dep.path),
                                    );
                                    (
                                        false,
                                        "broken-symlink",
                                        None,
                                        Some(link_target.display().to_string()),
                                    )
                                }
                                DestOrigin::Missing => {
                                    diagnostics.push(
                                        Diagnostic::warning(
                                            DiagnosticCode::HandEditedSkill,
                                            format!(
                                                "ledger-tracked APM skill `{}` is missing on disk",
                                                dep.path.display()
                                            ),
                                        )
                                        .with_formula(formula_name)
                                        .with_skill(skill_name)
                                        .with_target(dep.target.as_str())
                                        .with_path(&dep.path),
                                    );
                                    (false, "missing", None, None)
                                }
                                _ => {
                                    if record.sha256.is_empty() {
                                        (true, "unhashed", None, None)
                                    } else {
                                        match SymlinkBackend::is_hand_edited(
                                            &dep.path,
                                            &record.sha256,
                                        ) {
                                            Ok(true) => {
                                                integrity_hand_edited += 1;
                                                let actual = hash_skill_tree(&dep.path).ok();
                                                diagnostics.push(
                                                    Diagnostic::warning(
                                                        DiagnosticCode::HandEditedSkill,
                                                        format!(
                                                            "deployed skill directory `{}` differs from ledger SHA-256",
                                                            dep.path.display()
                                                        ),
                                                    )
                                                    .with_formula(formula_name)
                                                    .with_skill(skill_name)
                                                    .with_target(dep.target.as_str())
                                                    .with_path(&dep.path)
                                                    .with_hint(
                                                        "Run `aitools-skills diff` to review local edits or `aitools-skills sync` to restore",
                                                    ),
                                                );
                                                (false, "hand-edited", actual, None)
                                            }
                                            Ok(false) => {
                                                (true, "ok", Some(record.sha256.clone()), None)
                                            }
                                            Err(err) => {
                                                integrity_failed += 1;
                                                diagnostics.push(
                                                    Diagnostic::error(
                                                        DiagnosticCode::SymlinkInPackage,
                                                        format!(
                                                            "deployed skill directory `{}` failed SHA-256 verification: {err}",
                                                            dep.path.display()
                                                        ),
                                                    )
                                                    .with_formula(formula_name)
                                                    .with_skill(skill_name)
                                                    .with_target(dep.target.as_str())
                                                    .with_path(&dep.path),
                                                );
                                                (
                                                    false,
                                                    "integrity-error",
                                                    None,
                                                    Some(err.to_string()),
                                                )
                                            }
                                        }
                                    }
                                }
                            };

                            integrity_checks.push(json!({
                                "formula": formula_name,
                                "skill": skill_name,
                                "target": dep.target,
                                "path": to_value(&dep.path)?,
                                "ok": ok,
                                "status": status,
                                "expected_sha256": record.sha256,
                                "actual_sha256": actual_sha,
                                "detail": detail,
                            }));
                        }
                    }
                }
            }
        }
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
        "  Symlink checks: {} checked, {} failed",
        symlink_checks.len(),
        symlink_failed
    ));
    human_lines.push(format!(
        "  SHA-256 integrity checks: {} checked, {} hand-edited, {} failed",
        integrity_checks.len(),
        integrity_hand_edited,
        integrity_failed
    ));
    human_lines.push(format!(
        "  Native APM packages validated: {} ({} issue(s))",
        native_apm_packages, package_issues
    ));

    let data = json!({
        "scope": config.scope,
        "tap": discovery.tap,
        "brew_prefix": to_value(&ctx.paths.brew_prefix)?,
        "ledger_present": ledger.is_some(),
        "apm_audit": apm_audit_json,
        "symlink_checks": symlink_checks,
        "integrity_checks": integrity_checks,
        "package_checks": {
            "formulae_checked": discovery.formulae.len(),
            "native_apm_packages": native_apm_packages,
            "issues": package_issues,
        },
        "summary": {
            "apm_audit_status": apm_audit_status,
            "symlink_checks_total": symlink_checks.len(),
            "symlink_checks_failed": symlink_failed,
            "integrity_checks_total": integrity_checks.len(),
            "integrity_checks_hand_edited": integrity_hand_edited,
            "integrity_checks_failed": integrity_failed,
            "package_issues": package_issues,
            "warnings": warnings,
            "errors": errors,
        },
    });

    let mut report = CommandReport::new("audit", dry_run, data);
    report.human_lines = human_lines;
    report.diagnostics = diagnostics;
    report.exit_code_override = exit_code_override;
    Ok(report)
}

fn audit_failure_snippet(redacted_stderr: &str, redacted_stdout: &str) -> String {
    let source = if !redacted_stderr.trim().is_empty() {
        redacted_stderr.trim()
    } else if !redacted_stdout.trim().is_empty() {
        redacted_stdout.trim()
    } else {
        return "<no output>".to_owned();
    };
    truncate_chars(source, SNIPPET_CHARS)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() > max_chars {
        let mut out: String = text.chars().take(max_chars).collect();
        out.push_str("...");
        out
    } else {
        text.to_owned()
    }
}

/// Allowlisted metadata about `apm audit --ci` output.
///
/// Arbitrary child text never enters structured `data` (R8-04): a credential that slips past
/// redaction must not reach machine-parsed `--json` payloads. Failures carry a redacted,
/// bounded snippet in their diagnostic instead.
fn child_output_summary(stdout: &str, stderr: &str) -> serde_json::Value {
    json!({
        "omitted": true,
        "stdout_bytes": stdout.len(),
        "stderr_bytes": stderr.len(),
        "stdout_lines": stdout.lines().count(),
        "stderr_lines": stderr.lines().count(),
    })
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
    use crate::ledger::{LedgerEntry, LedgerSourceKind, SkillDeployment, SkillLedgerRecord};
    use crate::paths::{AppPaths, EnvSource, MapEnv};
    use crate::targets::{HarnessId, HarnessRegistry};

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

    fn write_executable(path: &Path, script: &str) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, script)?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn write_ledger(paths: &AppPaths, ledger: &Ledger) -> TestResult {
        let path = Ledger::ledger_path(paths, ledger.scope);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, serde_json::to_string_pretty(ledger)?)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn invokes_apm_audit_ci_in_correct_scope_working_directory() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;

        let pwd_log = root.join("audit-pwd.log");
        write_executable(
            &root.join("bin/apm"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'apm 0.35.0'; exit 0; fi\nprintf '%s|%s\\n' \"$(pwd -P)\" \"$*\" >> '{}'\necho 'audit ok'\nexit 0\n",
                pwd_log.display()
            ),
        )?;

        // User scope -> must run in ~/.apm
        fs::create_dir_all(ctx.paths.user_apm_dir())?;
        fs::write(ctx.paths.user_apm_manifest(), "name: user\n")?;
        ctx.config.scope = Scope::User;
        let user_report = run(&ctx, &AuditArgs::default())?;
        assert_eq!(user_report.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(user_report.data["apm_audit"]["status"], "passed");

        // Project scope -> must run in <project_dir>
        fs::create_dir_all(&ctx.paths.project_dir)?;
        fs::write(ctx.paths.project_apm_manifest(), "name: project\n")?;
        ctx.config.scope = Scope::Project;
        let project_report = run(&ctx, &AuditArgs::default())?;
        assert_eq!(project_report.effective_exit_code(false), ExitCode::Ok);
        assert_eq!(project_report.data["apm_audit"]["status"], "passed");

        let logged = fs::read_to_string(&pwd_log)?;
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            format!("{}|audit --ci", ctx.paths.user_apm_dir().display())
        );
        assert_eq!(
            lines[1],
            format!("{}|audit --ci", ctx.paths.project_dir.display())
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn nonzero_apm_audit_sets_exit_one_and_redacts_credentials() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let ctx = context(&root)?;

        fs::create_dir_all(ctx.paths.user_apm_dir())?;
        fs::write(ctx.paths.user_apm_manifest(), "name: user\n")?;

        write_executable(
            &root.join("bin/apm"),
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'apm 0.35.0'; exit 0; fi\necho 'auth failed: https://alice:supersecret@example.com/pkg?token=abc Bearer ghp_1234567890' >&2\nexit 1\n",
        )?;

        let report = run(&ctx, &AuditArgs::default())?;
        assert_eq!(report.exit_code_override, Some(ExitCode::OperationalError));
        assert_eq!(
            report.effective_exit_code(false),
            ExitCode::OperationalError
        );
        assert_eq!(report.data["apm_audit"]["status"], "failed");

        let serialized = serde_json::to_string(&report)?;
        assert!(!serialized.contains("supersecret"));
        assert!(!serialized.contains("ghp_1234567890"));
        assert!(!serialized.contains("token=abc"));
        assert!(serialized.contains("<redacted>"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn compact_json_and_multiline_child_output_never_leaks_values() -> TestResult {
        // R8-04: inert markers only; the child prints compact JSON and multiline key/values.
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let ctx = context(&root)?;
        fs::create_dir_all(ctx.paths.user_apm_dir())?;
        fs::write(ctx.paths.user_apm_manifest(), "name: user\n")?;

        for exit_code in [0, 1] {
            write_executable(
                &root.join("bin/apm"),
                &format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'apm 0.35.0'; exit 0; fi\n\
                     printf '%s\\n' '{{\"token\":\"inert-marker-a\"}}' '{{\"api_key\": \"inert-marker-b\"}}'\n\
                     printf '%s\\n' 'password:' '  inert-marker-c' '{{\"token\":\"inert-marker-d\"}}' >&2\n\
                     exit {exit_code}\n"
                ),
            )?;
            let report = run(&ctx, &AuditArgs::default())?;
            let serialized = serde_json::to_string(&report)?;
            assert!(
                !serialized.contains("inert-marker"),
                "exit {exit_code} leaked: {serialized}"
            );
            let apm = &report.data["apm_audit"];
            assert!(apm.get("stdout").is_none() && apm.get("stderr").is_none());
            assert_eq!(apm["output"]["omitted"], true);
            assert_eq!(apm["output"]["stdout_lines"], 2);
            assert_eq!(apm["output"]["stderr_lines"], 3);
            if exit_code == 0 {
                assert_eq!(apm["status"], "passed");
            } else {
                assert_eq!(apm["status"], "failed");
                assert!(serialized.contains("<redacted>"));
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dry_run_never_spawns_apm_and_reports_dry_run() -> TestResult {
        // R8-01: neither `apm --version` nor `apm audit --ci` may run during `--dry-run`.
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        let spawned = root.join("apm-spawned.log");
        write_executable(
            &root.join("bin/apm"),
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nexit 0\n",
                spawned.display()
            ),
        )?;
        fs::create_dir_all(ctx.paths.user_apm_dir())?;
        fs::write(ctx.paths.user_apm_manifest(), "name: user\n")?;
        ctx.config.dry_run = true;

        for backend in [BackendChoice::Auto, BackendChoice::Apm] {
            ctx.config.backend = backend;
            let report = run(&ctx, &AuditArgs::default())?;
            assert!(report.dry_run, "{backend:?}");
            assert_eq!(report.data["apm_audit"]["status"], "skipped");
            assert_eq!(
                report.data["apm_audit"]["apm_path"],
                to_value(root.join("bin/apm"))?
            );
            assert!(report.data["apm_audit"]["apm_version"].is_null());
        }
        assert!(!spawned.exists(), "dry-run must never spawn `apm`");

        ctx.config.dry_run = false;
        ctx.config.backend = BackendChoice::Auto;
        let live = run(&ctx, &AuditArgs::default())?;
        assert!(!live.dry_run);
        assert_eq!(fs::read_to_string(&spawned)?, "--version\naudit --ci\n");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn catches_broken_symlink_cellar_link_and_hand_edited_dir_under_symlink_backend() -> TestResult
    {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;
        ctx.config.backend = BackendChoice::Symlink;

        // Stub `apm` must NEVER be called under `--backend symlink`.
        let apm_called = root.join("apm-called.log");
        write_executable(
            &root.join("bin/apm"),
            &format!(
                "#!/bin/sh\necho called >> '{}'\nexit 1\n",
                apm_called.display()
            ),
        )?;

        let skills_root = ctx.paths.home.join(".claude/skills");
        fs::create_dir_all(&skills_root)?;

        // 1. Broken symlink.
        let broken_link = skills_root.join("broken-skill");
        let missing_opt = ctx
            .paths
            .brew_opt_dir()
            .join("demo/share/demo/skills/broken-skill");
        symlink(&missing_opt, &broken_link)?;

        // 2. Cellar symlink (must fail verify_opt_source).
        let cellar_dir = ctx
            .paths
            .brew_cellar_dir()
            .join("demo/1.0.0/share/demo/skills/cellar-skill");
        fs::create_dir_all(&cellar_dir)?;
        let cellar_link = skills_root.join("cellar-skill");
        symlink(&cellar_dir, &cellar_link)?;

        // 3. Hand-edited real APM directory.
        let apm_skill_dir = skills_root.join("edited-skill");
        fs::create_dir_all(&apm_skill_dir)?;
        fs::write(apm_skill_dir.join("SKILL.md"), "# Original\n")?;
        let original_sha = hash_skill_tree(&apm_skill_dir)?;
        fs::write(apm_skill_dir.join("SKILL.md"), "# Tampered\n")?;

        let mut ledger = Ledger::new(Scope::User, None, ctx.paths.brew_prefix.clone());
        ledger.entries.insert(
            "demo".to_owned(),
            LedgerEntry {
                formula: "demo".to_owned(),
                version: "1.0.0".to_owned(),
                backend: BackendKind::Symlink,
                source_kind: LedgerSourceKind::PkgshareSkills,
                source_path: ctx.paths.brew_opt_dir().join("demo/share/demo"),
                source_sha256: String::new(),
                skills: BTreeMap::from([
                    (
                        "broken-skill".to_owned(),
                        SkillLedgerRecord {
                            sha256: String::new(),
                            deployments: vec![SkillDeployment {
                                target: HarnessId::Claude,
                                backend: BackendKind::Symlink,
                                path: broken_link,
                                link_target: Some(missing_opt),
                            }],
                        },
                    ),
                    (
                        "cellar-skill".to_owned(),
                        SkillLedgerRecord {
                            sha256: String::new(),
                            deployments: vec![SkillDeployment {
                                target: HarnessId::Claude,
                                backend: BackendKind::Symlink,
                                path: cellar_link,
                                link_target: Some(cellar_dir),
                            }],
                        },
                    ),
                    (
                        "edited-skill".to_owned(),
                        SkillLedgerRecord {
                            sha256: original_sha,
                            deployments: vec![SkillDeployment {
                                target: HarnessId::Claude,
                                backend: BackendKind::Apm,
                                path: apm_skill_dir,
                                link_target: None,
                            }],
                        },
                    ),
                ]),
            },
        );
        write_ledger(&ctx.paths, &ledger)?;

        let report = run(&ctx, &AuditArgs::default())?;
        assert!(!apm_called.exists());
        assert_eq!(
            report.effective_exit_code(false),
            ExitCode::OperationalError
        );
        assert_eq!(report.data["summary"]["symlink_checks_failed"], 2);
        assert_eq!(report.data["summary"]["integrity_checks_hand_edited"], 1);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::BrokenSymlink && d.severity == Severity::Error)
        );
        assert!(report.diagnostics.iter().any(|d| {
            d.code == DiagnosticCode::ForeignSymlinkConflict && d.severity == Severity::Error
        }));
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::HandEditedSkill
                    && d.severity == Severity::Warning)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reports_apm_unavailable_by_backend_and_surfaces_native_package_symlink_error() -> TestResult
    {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let mut ctx = context(&root)?;

        // Native APM package containing a prohibited symlink.
        let opt = root.join("brew/opt/badpkg");
        let native_pkg = opt.join("share/badpkg/apm/badpkg");
        let skill_dir = native_pkg.join("skills/bad-skill");
        fs::create_dir_all(&skill_dir)?;
        fs::write(
            opt.join("INSTALL_RECEIPT.json"),
            r#"{"source":{"tap":"artagon/aitools","versions":{"stable":"1.0.0"}}}"#,
        )?;
        fs::write(native_pkg.join("apm.yml"), "name: badpkg\n")?;
        fs::write(skill_dir.join("SKILL.md"), "# Bad\n")?;
        symlink(skill_dir.join("SKILL.md"), skill_dir.join("alias.md"))?;

        // Under Auto without `apm`, emits Info ApmUnavailable + Error SymlinkInPackage.
        ctx.config.backend = BackendChoice::Auto;
        let auto_report = run(&ctx, &AuditArgs::default())?;
        assert!(
            auto_report.diagnostics.iter().any(|d| {
                d.code == DiagnosticCode::ApmUnavailable && d.severity == Severity::Info
            })
        );
        assert!(auto_report.diagnostics.iter().any(|d| {
            d.code == DiagnosticCode::SymlinkInPackage && d.severity == Severity::Error
        }));
        assert_eq!(
            auto_report.effective_exit_code(false),
            ExitCode::OperationalError
        );

        // Under BackendChoice::Apm without `apm`, emits Error ApmUnavailable.
        ctx.config.backend = BackendChoice::Apm;
        let apm_report = run(&ctx, &AuditArgs::default())?;
        assert!(apm_report.diagnostics.iter().any(|d| {
            d.code == DiagnosticCode::ApmUnavailable && d.severity == Severity::Error
        }));
        Ok(())
    }
}
