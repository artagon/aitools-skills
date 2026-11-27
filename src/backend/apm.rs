use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde::{Deserialize, Serialize};

use crate::backend::{ActionPhase, ActionResult, ActionStatus, SkillBackend, SyncAction};
use crate::error::{AppError, Diagnostic, DiagnosticCode};
use crate::ledger::BackendKind;
use crate::paths::{AppPaths, EnvLookup};
use crate::targets::Scope;
use crate::yaml_edit::{
    ApmManifestState, TargetUpdateMode, inspect_apm_manifest, is_known_apm_target,
    read_apm_manifest_snapshot, reconcile_apm_manifest, write_apm_manifest_snapshot,
};

const APM_PROGRAM: &str = "apm";
const LEGACY_SKILL_PATHS_FLAG: &str = "--legacy-skill-paths";
/// OpenAPM's `--force` relaxes collision and security checks; the registrar never forwards it.
const FORCE_FLAG: &str = "--force";
const TARGET_FLAG: &str = "--target";
const BARE_ALL_TARGET: &str = "all";
const STDERR_SNIPPET_CHARS: usize = 800;
const REDACTED: &str = "<redacted>";
/// Key fragments whose `key=value` / `key: value` values are always redacted.
const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "secret",
    "apikey",
    "api_key",
    "api-key",
    "auth",
    "credential",
    "private-key",
    "private_key",
    "privatekey",
    "access-key",
    "access_key",
    "accesskey",
    "cookie",
];
/// Words whose following token is a credential (`Bearer <token>`, `Basic <b64>`).
const SENSITIVE_SCHEME_WORDS: &[&str] = &["bearer", "basic", "token"];
/// Well-known credential prefixes (GitHub, GitLab, Slack).
const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
];
/// Environment variables forwarded to the `apm --version` probe (everything else is cleared).
const PROBE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "SYSTEMROOT",
];

/// Discovery metadata for an `apm` binary on `$PATH`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApmProbeInfo {
    pub available: bool,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    /// Additional `apm` executables on `$PATH` (detects `microsoft/apm/apm` vs `homebrew/core/apm` shadowing).
    pub shadowed_paths: Vec<PathBuf>,
}

/// Result of invoking `apm audit --ci` in `~/.apm` (user scope) or `<project_dir>` (project scope).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApmAuditResult {
    pub exit_code: i32,
    pub working_dir: PathBuf,
    pub stdout: String,
    pub stderr: String,
}

/// OpenAPM (`apm`) subprocess backend enforcing all verified `apm` invariants:
/// - Never invoked during `--dry-run` or `diff`.
/// - Never passes `--legacy-skill-paths` or bare `--target all`.
/// - Prunes stale/migrated/transitioning packages FIRST (`apm uninstall`), then runs single-call `apm install`.
#[derive(Debug, Default, Clone)]
pub struct ApmBackend {
    pub binary_path: Option<PathBuf>,
    pub offline: bool,
}

/// One fully validated `apm` subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Invocation {
    args: Vec<OsString>,
    cwd: PathBuf,
}

impl Invocation {
    /// `apm <verb> -g` in `$HOME` (user scope) or `apm <verb>` in `<project_dir>` (project scope).
    fn scoped(paths: &AppPaths, scope: Scope, verb: &str) -> Self {
        match scope {
            Scope::User => Self {
                args: vec![verb.into(), "-g".into()],
                cwd: paths.home.clone(),
            },
            Scope::Project => Self {
                args: vec![verb.into()],
                cwd: paths.project_dir.clone(),
            },
        }
    }

    fn label(&self) -> String {
        let mut label = String::from(APM_PROGRAM);
        for arg in &self.args {
            label.push(' ');
            label.push_str(&arg.to_string_lossy());
        }
        label
    }
}

impl ApmBackend {
    /// Probe `$PATH` for `apm`, its version, and any shadowing binaries.
    pub fn probe(env: &dyn EnvLookup) -> Result<ApmProbeInfo, AppError> {
        let mut info = Self::probe_path_only(env);
        if let Some(first) = info.path.as_deref() {
            info.version = probe_version(first, env);
        }
        Ok(info)
    }

    /// Subprocess-free `$PATH` scan for `apm` and any shadowing binaries (`version` is `None`).
    ///
    /// Read-only previews (`--dry-run`) use this so they never spawn `apm --version`.
    pub fn probe_path_only(env: &dyn EnvLookup) -> ApmProbeInfo {
        let Some(path_var) = env.get_os("PATH") else {
            return ApmProbeInfo::default();
        };

        let mut found: Vec<PathBuf> = Vec::new();
        let mut identities: BTreeSet<PathBuf> = BTreeSet::new();
        for dir in std::env::split_paths(&path_var) {
            // Empty or relative `PATH` entries resolve against the cwd; never trust them.
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(APM_PROGRAM);
            if !is_executable_file(&candidate) {
                continue;
            }
            // Canonical identity only deduplicates aliases of one binary; the reported path
            // stays the `PATH` spelling so `opt/<formula>` links are never dereferenced.
            let identity = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if identities.insert(identity) {
                found.push(candidate);
            }
        }

        let mut found = found.into_iter();
        let Some(first) = found.next() else {
            return ApmProbeInfo::default();
        };
        ApmProbeInfo {
            available: true,
            path: Some(first),
            version: None,
            shadowed_paths: found.collect(),
        }
    }

    /// Execute `apm audit --ci` inside `working_dir` (`~/.apm` for user scope, `<project_dir>` for project scope).
    pub fn run_audit_ci(&self, working_dir: &Path) -> Result<ApmAuditResult, AppError> {
        ensure_working_dir(working_dir)?;
        let label = "apm audit --ci";
        let mut command = Command::new(self.program());
        command
            .args(["audit", "--ci"])
            .current_dir(working_dir)
            .stdin(Stdio::null());
        let output = spawn_output(&mut command, label)?;
        Ok(ApmAuditResult {
            exit_code: output.status.code().unwrap_or(1),
            working_dir: working_dir.to_path_buf(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn program(&self) -> &OsStr {
        self.binary_path
            .as_deref()
            .map_or_else(|| OsStr::new(APM_PROGRAM), Path::as_os_str)
    }

    /// Spawn one validated `apm` invocation with isolated `HOME`/XDG variables from `paths`.
    ///
    /// Clears `CI` so OpenAPM 0.39+ does not auto-enable `--frozen` during mutating
    /// `install`/`uninstall` reconciliation when `apm.lock.yaml` already exists.
    fn run(&self, paths: &AppPaths, invocation: &Invocation) -> Result<Output, AppError> {
        guard_argv(&invocation.args)?;
        ensure_working_dir(&invocation.cwd)?;
        let label = invocation.label();
        let mut command = Command::new(self.program());
        command
            .args(&invocation.args)
            .current_dir(&invocation.cwd)
            .env("HOME", &paths.home)
            .env("XDG_CONFIG_HOME", &paths.xdg_config_home)
            .env("XDG_CACHE_HOME", &paths.xdg_cache_home)
            .env("XDG_STATE_HOME", &paths.xdg_state_home)
            .env("XDG_DATA_HOME", &paths.xdg_data_home)
            .env_remove("CI")
            .stdin(Stdio::null());
        let output = spawn_output(&mut command, &label)?;
        if !output.status.success() {
            let status = output
                .status
                .code()
                .map_or_else(|| "a signal".to_owned(), |code| code.to_string());
            return Err(AppError::Apm(format!(
                "`{label}` exited with {status}: {}",
                stderr_snippet(&output.stderr)
            )));
        }
        Ok(output)
    }

    fn ensure_offline_safe(&self, state: &ApmManifestState, command: &str) -> Result<(), AppError> {
        ensure_offline_manifest_safe(self.offline, state, command)
    }

    /// Describe an APM action without spawning `apm` or touching the filesystem.
    fn plan_action(paths: &AppPaths, action: &SyncAction) -> Result<ActionResult, AppError> {
        let detail = match action {
            SyncAction::PruneApmPackage {
                source_path, scope, ..
            } => format!(
                "dry-run: would run `{}`",
                prune_invocation(paths, *scope, source_path)?.label()
            ),
            SyncAction::ReconcileApmManifest {
                manifest_path,
                desired_targets,
                scope,
                trigger_target_narrowing_install,
                ..
            } => {
                validate_targets(desired_targets)?;
                let mut detail = format!(
                    "dry-run: would reconcile `{}` targets to [{}]",
                    manifest_path.display(),
                    desired_targets.join(", ")
                );
                if *trigger_target_narrowing_install && !desired_targets.is_empty() {
                    detail.push_str(&format!(
                        " and run `{}`",
                        Invocation::scoped(paths, *scope, "install").label()
                    ));
                }
                detail
            }
            SyncAction::InstallApmPackages {
                package_paths,
                targets,
                scope,
                initial_manifest_creation,
                ..
            } => match install_invocation(
                paths,
                *scope,
                package_paths,
                targets,
                *initial_manifest_creation,
            )? {
                Some(invocation) => format!("dry-run: would run `{}`", invocation.label()),
                None => "dry-run: zero APM workload; `apm install` would be skipped".to_owned(),
            },
            _ => {
                return Err(AppError::Apm(
                    "non-APM action routed to the APM backend".to_owned(),
                ));
            }
        };
        Ok(result(action, ActionStatus::Planned, detail))
    }

    fn execute(&self, paths: &AppPaths, action: &SyncAction) -> Result<ActionResult, AppError> {
        match action {
            SyncAction::PruneApmPackage {
                source_path, scope, ..
            } => {
                let invocation = prune_invocation(paths, *scope, source_path)?;
                // Retry safety: `apm uninstall` exits 1 when the declaration is already gone
                // (for example after a mid-migration failure), so verify presence first.
                let manifest = scope_manifest(paths, *scope);
                let state = inspect_apm_manifest(&manifest)?;
                if !state.exists {
                    ensure_no_residual_deployment(&manifest, source_path)?;
                    return Ok(result(
                        action,
                        ActionStatus::Skipped,
                        format!(
                            "`{}` does not exist; already absent from apm.yml",
                            manifest.display()
                        ),
                    ));
                }
                if !manifest_declares_package(&state, source_path, paths, *scope) {
                    ensure_no_residual_deployment(&manifest, source_path)?;
                    return Ok(result(
                        action,
                        ActionStatus::Skipped,
                        "already absent from apm.yml",
                    ));
                }
                self.run(paths, &invocation)?;
                Ok(result(
                    action,
                    ActionStatus::Applied,
                    format!("ran `{}`", invocation.label()),
                ))
            }
            SyncAction::ReconcileApmManifest {
                manifest_path,
                desired_targets,
                scope,
                trigger_target_narrowing_install,
                ..
            } => self.reconcile(
                paths,
                action,
                manifest_path,
                desired_targets,
                *scope,
                *trigger_target_narrowing_install,
            ),
            SyncAction::InstallApmPackages {
                package_paths,
                targets,
                scope,
                initial_manifest_creation,
                ..
            } => {
                let Some(invocation) = install_invocation(
                    paths,
                    *scope,
                    package_paths,
                    targets,
                    *initial_manifest_creation,
                )?
                else {
                    return Ok(result(
                        action,
                        ActionStatus::Skipped,
                        "zero APM workload (no packages or no targets); skipped `apm install`",
                    ));
                };
                let manifest = scope_manifest(paths, *scope);
                if self.offline {
                    let state = inspect_apm_manifest(&manifest)?;
                    self.ensure_offline_safe(&state, "apm install")?;
                }
                self.run(paths, &invocation)?;
                Ok(result(
                    action,
                    ActionStatus::Applied,
                    format!("ran `{}`", invocation.label()),
                ))
            }
            _ => Err(AppError::Apm(
                "non-APM action routed to the APM backend".to_owned(),
            )),
        }
    }

    fn reconcile(
        &self,
        paths: &AppPaths,
        action: &SyncAction,
        manifest_path: &Path,
        desired_targets: &[String],
        scope: Scope,
        trigger_install: bool,
    ) -> Result<ActionResult, AppError> {
        validate_targets(desired_targets)?;
        // YAML-01: read once; inspect, guard, reconcile, and commit from this one snapshot.
        let snapshot = read_apm_manifest_snapshot(manifest_path)?;
        self.ensure_offline_safe(&snapshot.state, "apm install")?;
        let Some(raw) = snapshot.raw.as_deref() else {
            return Ok(result(
                action,
                ActionStatus::Skipped,
                format!(
                    "`{}` does not exist; no APM targets to reconcile",
                    manifest_path.display()
                ),
            ));
        };

        let reconciled =
            reconcile_apm_manifest(raw, &TargetUpdateMode::Replace(desired_targets.to_vec()))?;
        if reconciled.changed {
            write_apm_manifest_snapshot(&snapshot, &reconciled.rendered_yaml)?;
        }

        let mut notes = vec![if reconciled.changed {
            format!(
                "updated `{}` targets [{}] -> [{}]",
                manifest_path.display(),
                reconciled.previous_targets.join(", "),
                reconciled.updated_targets.join(", ")
            )
        } else {
            format!("`{}` targets already match", manifest_path.display())
        }];

        let mut ran_install = false;
        if trigger_install {
            if reconciled.updated_targets.is_empty() {
                // Zero APM targets remain: never run `apm install` (it could auto-detect targets).
                notes.push("0 APM targets remain; skipped narrowing `apm install`".to_owned());
            } else {
                // Bare install (no `--target`) so APM tears down directories of removed targets
                // BEFORE `ApplySymlinks` runs.
                let invocation = Invocation::scoped(paths, scope, "install");
                self.run(paths, &invocation)?;
                notes.push(format!("ran `{}`", invocation.label()));
                ran_install = true;
            }
        }

        let status = if reconciled.changed || ran_install {
            ActionStatus::Applied
        } else {
            ActionStatus::Skipped
        };
        Ok(result(action, status, notes.join("; ")))
    }
}

impl SkillBackend for ApmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Apm
    }

    fn apply_phase(
        &self,
        paths: &AppPaths,
        phase: ActionPhase,
        actions: &[SyncAction],
        dry_run: bool,
    ) -> Result<Vec<ActionResult>, AppError> {
        let mut results = Vec::new();
        for action in actions {
            if action.phase() != phase {
                continue;
            }
            let routed = matches!(
                (phase, action),
                (ActionPhase::PruneApm, SyncAction::PruneApmPackage { .. })
                    | (
                        ActionPhase::ReconcileApmTargets,
                        SyncAction::ReconcileApmManifest { .. }
                    )
                    | (
                        ActionPhase::InstallApm,
                        SyncAction::InstallApmPackages { .. }
                    )
            );
            if !routed {
                if is_apm_action(action) {
                    return Err(AppError::Apm(format!(
                        "APM action scheduled in unexpected phase {phase:?}"
                    )));
                }
                // Symlink-backend actions are executed by `SymlinkBackend`.
                continue;
            }
            let outcome = if dry_run {
                Self::plan_action(paths, action)?
            } else {
                self.execute(paths, action)?
            };
            results.push(outcome);
        }
        Ok(results)
    }
}

const fn is_apm_action(action: &SyncAction) -> bool {
    matches!(
        action,
        SyncAction::PruneApmPackage { .. }
            | SyncAction::ReconcileApmManifest { .. }
            | SyncAction::InstallApmPackages { .. }
    )
}

fn result(action: &SyncAction, status: ActionStatus, detail: impl Into<String>) -> ActionResult {
    ActionResult {
        action: action.clone(),
        status,
        detail: Some(detail.into()),
    }
}

fn scope_manifest(paths: &AppPaths, scope: Scope) -> PathBuf {
    match scope {
        Scope::User => paths.user_apm_manifest(),
        Scope::Project => paths.project_apm_manifest(),
    }
}

/// Lockfile names that OpenAPM may write beside a scope `apm.yml`.
const SCOPE_LOCK_FILES: &[&str] = &["apm.lock.yaml", "apm.lock.yml"];

/// Fail closed when `apm.yml` no longer declares `source_path` but the scope lockfile or
/// `apm_modules/_local/<basename>` still records it.
///
/// Retiring the ledger entry in that partial state would strand the deployment, so the error
/// keeps ledger ownership until the operator repairs the scope.
fn ensure_no_residual_deployment(manifest: &Path, source_path: &Path) -> Result<(), AppError> {
    let Some(scope_dir) = manifest.parent() else {
        return Err(AppError::Apm(format!(
            "cannot resolve the scope directory of `{}`",
            manifest.display()
        )));
    };
    let Some(basename) = source_path.file_name().and_then(OsStr::to_str) else {
        return Err(AppError::Apm(format!(
            "cannot derive an APM package name from `{}`",
            source_path.display()
        )));
    };
    let mut residue = Vec::new();
    let module_dir = scope_dir.join("apm_modules").join("_local").join(basename);
    match fs::symlink_metadata(&module_dir) {
        Ok(_) => residue.push(format!("`{}`", module_dir.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(AppError::Apm(format!(
                "cannot inspect `{}`: {err}",
                module_dir.display()
            )));
        }
    }
    for lock_name in SCOPE_LOCK_FILES {
        let lock_path = scope_dir.join(lock_name);
        let raw = match fs::read_to_string(&lock_path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(AppError::Apm(format!(
                    "cannot read `{}`: {err}",
                    lock_path.display()
                )));
            }
        };
        if lockfile_mentions_package(&raw, source_path, basename) {
            residue.push(format!("`{}`", lock_path.display()));
        }
    }
    if residue.is_empty() {
        return Ok(());
    }
    Err(AppError::Apm(format!(
        "inconsistent APM state: `{}` no longer declares `{}`, but {} still record(s) it; \
         keeping ledger ownership (run `apm install` in the scope or restore the declaration, then rerun)",
        manifest.display(),
        source_path.display(),
        residue.join(" and ")
    )))
}

/// True if `raw` lockfile text names `source_path` or the `_local/<basename>` module.
fn lockfile_mentions_package(raw: &str, source_path: &Path, basename: &str) -> bool {
    let full = source_path.to_string_lossy();
    if !full.is_empty() && raw.contains(full.as_ref()) {
        return true;
    }
    let needle = format!("_local/{basename}");
    raw.match_indices(&needle).any(|(idx, _)| {
        raw[idx + needle.len()..]
            .chars()
            .next()
            .is_none_or(|next| !(next.is_ascii_alphanumeric() || matches!(next, '_' | '-' | '.')))
    })
}

/// True if any local APM dependency in `state` resolves to `source_path`.
///
/// Matching is deliberately permissive (lexical match against every plausible base directory,
/// or equal canonical paths) so that a genuine declaration is never misread as absent.
fn manifest_declares_package(
    state: &ApmManifestState,
    source_path: &Path,
    paths: &AppPaths,
    scope: Scope,
) -> bool {
    let wanted = normalize_lexical(source_path);
    let wanted_canonical = fs::canonicalize(source_path).ok();
    let manifest_dir = state
        .path
        .parent()
        .map_or_else(|| paths.home.clone(), Path::to_path_buf);
    let invocation_dir = match scope {
        Scope::User => paths.home.clone(),
        Scope::Project => paths.project_dir.clone(),
    };
    state.local_apm_deps.iter().any(|dep| {
        let spec = dep.trim();
        let spec = spec.strip_prefix("file://").unwrap_or(spec);
        let candidates: Vec<PathBuf> = if spec == "~" {
            vec![paths.home.clone()]
        } else if let Some(rest) = spec.strip_prefix("~/") {
            vec![paths.home.join(rest)]
        } else if Path::new(spec).is_absolute() {
            vec![PathBuf::from(spec)]
        } else {
            vec![manifest_dir.join(spec), invocation_dir.join(spec)]
        };
        candidates.iter().any(|candidate| {
            normalize_lexical(candidate) == wanted
                || wanted_canonical
                    .as_ref()
                    .is_some_and(|canon| fs::canonicalize(candidate).ok().as_ref() == Some(canon))
        })
    })
}

/// Lexically normalize `path` (drop `.`, fold `..`) without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(component);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn prune_invocation(
    paths: &AppPaths,
    scope: Scope,
    source_path: &Path,
) -> Result<Invocation, AppError> {
    validate_positional(source_path)?;
    let mut invocation = Invocation::scoped(paths, scope, "uninstall");
    invocation.args.push(source_path.as_os_str().to_owned());
    Ok(invocation)
}

/// Build the single-call `apm install`, or `None` for a zero workload.
fn install_invocation(
    paths: &AppPaths,
    scope: Scope,
    package_paths: &[PathBuf],
    targets: &[String],
    initial_manifest_creation: bool,
) -> Result<Option<Invocation>, AppError> {
    validate_targets(targets)?;
    if package_paths.is_empty() || targets.is_empty() {
        return Ok(None);
    }
    let mut invocation = Invocation::scoped(paths, scope, "install");
    for package in package_paths {
        validate_positional(package)?;
        invocation.args.push(package.as_os_str().to_owned());
    }
    if initial_manifest_creation {
        // Only on first creation; afterwards `ReconcileApmManifest` owns `apm.yml` `targets:`.
        let sorted: BTreeSet<&str> = targets.iter().map(String::as_str).collect();
        let joined = sorted.into_iter().collect::<Vec<_>>().join(",");
        invocation.args.push(TARGET_FLAG.into());
        invocation.args.push(joined.into());
    }
    Ok(Some(invocation))
}

fn validate_targets(targets: &[String]) -> Result<(), AppError> {
    for target in targets {
        if target.eq_ignore_ascii_case(BARE_ALL_TARGET) {
            return Err(AppError::Apm(
                "refusing to pass bare `all` to `apm`; explicit targets are required".to_owned(),
            ));
        }
        let malformed = target.is_empty()
            || target.starts_with('-')
            || target
                .chars()
                .any(|c| c == ',' || c.is_whitespace() || c.is_control());
        if malformed {
            return Err(AppError::Apm(format!("invalid APM target name {target:?}")));
        }
        if !is_known_apm_target(target) {
            return Err(AppError::Apm(format!(
                "unknown OpenAPM target {target:?}; refusing to pass it to `apm`"
            )));
        }
    }
    Ok(())
}

/// Reject empty positionals and values that `apm` would parse as options.
fn validate_positional(path: &Path) -> Result<(), AppError> {
    let text = path.to_string_lossy();
    if text.is_empty() || text.starts_with('-') {
        return Err(AppError::Apm(format!(
            "refusing to pass unsafe package path {text:?} to `apm`"
        )));
    }
    Ok(())
}

/// Final fail-closed check: no `--legacy-skill-paths`, no `--force`, no bare `all` target in
/// any form.
fn guard_argv(args: &[OsString]) -> Result<(), AppError> {
    let mut expect_target_value = false;
    for arg in args {
        let text = arg.to_string_lossy();
        if text == LEGACY_SKILL_PATHS_FLAG || text.starts_with("--legacy-skill-paths=") {
            return Err(AppError::Apm(
                "refusing to pass `--legacy-skill-paths` to `apm`".to_owned(),
            ));
        }
        if text == FORCE_FLAG || text.starts_with("--force=") || text == "-f" {
            return Err(AppError::Apm(
                "refusing to pass `--force` to `apm`; it relaxes OpenAPM collision and security checks"
                    .to_owned(),
            ));
        }
        let target_value = if expect_target_value {
            Some(text.as_ref())
        } else {
            text.strip_prefix("--target=")
        };
        if let Some(value) = target_value
            && value
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(BARE_ALL_TARGET))
        {
            return Err(AppError::Apm(
                "refusing to pass bare `--target all` to `apm`".to_owned(),
            ));
        }
        expect_target_value = text == TARGET_FLAG;
    }
    Ok(())
}

fn ensure_working_dir(dir: &Path) -> Result<(), AppError> {
    if dir.is_dir() {
        Ok(())
    } else {
        Err(AppError::Apm(format!(
            "`apm` working directory `{}` does not exist",
            dir.display()
        )))
    }
}

fn spawn_output(command: &mut Command, label: &str) -> Result<Output, AppError> {
    command.output().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            AppError::Operational {
                command: label.to_owned(),
                message: format!("`apm` executable not found: {err}"),
                diagnostics: vec![
                    Diagnostic::error(
                        DiagnosticCode::ApmUnavailable,
                        "OpenAPM (`apm`) is not installed or not on PATH",
                    )
                    .with_hint("install `apm`, or rerun with `--backend symlink`"),
                ],
            }
        } else {
            AppError::Apm(format!("failed to spawn `{label}`: {err}"))
        }
    })
}

/// Redacted, length-bounded child stderr. Redaction runs before truncation so a cut can never
/// expose part of a credential that the full-text pass would have matched.
fn stderr_snippet(stderr: &[u8]) -> String {
    let text = redact_sensitive_text(&String::from_utf8_lossy(stderr));
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "<no stderr>".to_owned();
    }
    if trimmed.chars().count() > STDERR_SNIPPET_CHARS {
        let mut snippet: String = trimmed.chars().take(STDERR_SNIPPET_CHARS).collect();
        snippet.push_str("...");
        snippet
    } else {
        trimmed.to_owned()
    }
}

/// Fail closed when `--offline` is set and `state` declares remote APM dependencies.
///
/// `sync` calls this during both planning passes (before the ledger lock and before any
/// teardown); the APM backend calls it again before each `apm install`.
pub(crate) fn ensure_offline_manifest_safe(
    offline: bool,
    state: &ApmManifestState,
    command: &str,
) -> Result<(), AppError> {
    if !offline || state.remote_apm_deps.is_empty() {
        return Ok(());
    }
    // `remote_apm_deps` holds field locators and safe hints only; redact again as a
    // defense-in-depth measure so no credential can reach diagnostics.
    let count = state.remote_apm_deps.len();
    let message = redact_sensitive_text(&format!(
        "--offline forbids {count} remote APM dependenc{} in `{}`: {}",
        if count == 1 { "y" } else { "ies" },
        state.path.display(),
        state.remote_apm_deps.join(", ")
    ));
    Err(AppError::Operational {
        command: command.to_owned(),
        message: message.clone(),
        diagnostics: vec![
            Diagnostic::error(DiagnosticCode::OfflineRemoteDeps, message)
                .with_path(&state.path)
                .with_hint(
                    "rerun with `--backend symlink`, or drop `--offline` to let `apm` fetch remote dependencies",
                ),
        ],
    })
}

/// Scrub credentials from free text before it reaches errors, diagnostics, or JSON.
///
/// Pass 1 works on whitespace-separated tokens: URL userinfo (`://user:pass@` ->
/// `://<redacted>@`), query strings (`?a=b` -> `?<redacted>`), `Bearer <credential>`, and
/// well-known token prefixes anywhere in a token. Pass 2 is a structural key/value scan that
/// ignores surrounding punctuation, so compact JSON (`{"token":"x"}`), spaced separators
/// (`api_key = x`), quoted values, and values on the next line are all redacted.
/// Whitespace is preserved.
pub(crate) fn redact_sensitive_text(s: &str) -> String {
    redact_key_values(&redact_tokens(s))
}

fn redact_tokens(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut redact_next = false;
    let mut rest = s;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..ws_len]);
        rest = &rest[ws_len..];
        let token_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let token = &rest[..token_len];
        rest = &rest[token_len..];
        if token.is_empty() {
            continue;
        }
        if redact_next {
            // `Authorization: Bearer <token>`: keep the scheme word, redact what follows it.
            if is_scheme_word(token) {
                out.push_str(token);
            } else {
                out.push_str(REDACTED);
                redact_next = false;
            }
            continue;
        }
        // `Bearer` alone is unambiguous; `Basic`/`token` only count after an auth key (pass 2).
        if bare_lower(token) == "bearer" {
            out.push_str(token);
            redact_next = true;
            continue;
        }
        out.push_str(&redact_secret_prefixes(&redact_url_parts(token)));
    }
    out
}

fn bare_lower(token: &str) -> String {
    token
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | '<' | '>' | ','))
        .to_ascii_lowercase()
}

fn is_scheme_word(token: &str) -> bool {
    SENSITIVE_SCHEME_WORDS.contains(&bare_lower(token).as_str())
}

/// Replace every well-known credential (`ghp_...`, `glpat-...`) that starts at a word boundary.
fn redact_secret_prefixes(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    let bytes = token.as_bytes();
    let mut out = String::with_capacity(token.len());
    let mut idx = 0;
    while idx < bytes.len() {
        let at_boundary = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let matched = at_boundary
            && SECRET_PREFIXES
                .iter()
                .any(|prefix| lower[idx..].starts_with(prefix));
        if matched {
            let mut end = idx;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
            {
                end += 1;
            }
            out.push_str(REDACTED);
            idx = end;
            continue;
        }
        // Copy one full UTF-8 character.
        let ch_len = token[idx..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&token[idx..idx + ch_len]);
        idx += ch_len;
    }
    out
}

const fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|fragment| lower.contains(fragment))
}

/// Pass 2: redact the value of every `<sensitive key> [quote] [space] (= | :) [space] value`.
fn redact_key_values(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < len {
        if !is_key_char(chars[i]) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < len && is_key_char(chars[i]) {
            i += 1;
        }
        out.extend(&chars[start..i]);
        // A path component such as `/home/author:` is never a key.
        let after_path_sep = start > 0 && matches!(chars[start - 1], '/' | '\\');
        let key: String = chars[start..i].iter().collect();
        if after_path_sep || !is_sensitive_key(&key) {
            continue;
        }
        let mut sep = i;
        if sep < len && matches!(chars[sep], '"' | '\'') {
            sep += 1;
        }
        while sep < len && matches!(chars[sep], ' ' | '\t') {
            sep += 1;
        }
        if sep >= len || !matches!(chars[sep], '=' | ':') {
            continue;
        }
        let next = chars.get(sep + 1).copied();
        // `scheme://` and `path::item` are not key/value separators.
        if chars[sep] == ':' && matches!(next, Some('/' | ':')) {
            continue;
        }
        out.extend(&chars[i..=sep]);
        i = redact_value(&chars, sep + 1, &mut out);
    }
    out
}

/// Emit `chars[start..]` up to the end of one value with the value redacted; return the new index.
fn redact_value(chars: &[char], start: usize, out: &mut String) -> usize {
    let len = chars.len();
    // A value may start on the next line (`password:\n  value`).
    let mut k = start;
    while k < len && chars[k].is_whitespace() {
        k += 1;
    }
    out.extend(&chars[start..k]);
    if k >= len {
        return k;
    }
    match chars[k] {
        // Nested structures: their own keys are scanned on the next iterations.
        '{' | '[' => return k,
        quote @ ('"' | '\'') => {
            let mut m = k + 1;
            while m < len && chars[m] != quote && chars[m] != '\n' {
                if chars[m] == '\\' {
                    m += 1;
                }
                m += 1;
            }
            out.push_str(REDACTED);
            // Unterminated quotes redact to the end of the line.
            return if m < len && chars[m] == quote {
                m + 1
            } else {
                m.min(len)
            };
        }
        _ => {}
    }
    // `Authorization: Bearer <x>` / `Basic <x>` / `token <x>`: keep the scheme word.
    let mut word_end = k;
    while word_end < len && chars[word_end].is_ascii_alphabetic() {
        word_end += 1;
    }
    let word: String = chars[k..word_end].iter().collect();
    if SENSITIVE_SCHEME_WORDS.contains(&word.to_ascii_lowercase().as_str())
        && word_end < len
        && matches!(chars[word_end], ' ' | '\t')
    {
        let mut m = word_end;
        while m < len && matches!(chars[m], ' ' | '\t') {
            m += 1;
        }
        out.extend(&chars[k..m]);
        // The credential itself may be quoted or unquoted.
        return redact_value(chars, m, out);
    }
    let mut m = k;
    while m < len
        && !chars[m].is_whitespace()
        && !matches!(chars[m], ',' | ';' | '}' | ']' | ')' | '"' | '\'')
    {
        m += 1;
    }
    if m > k {
        out.push_str(REDACTED);
    }
    m
}

/// Redact URL userinfo and every query string inside one whitespace-free token.
fn redact_url_parts(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    // Userinfo: `scheme://user:pass@host` -> `scheme://<redacted>@host`.
    while let Some(idx) = rest.find("://") {
        let authority_start = idx + 3;
        out.push_str(&rest[..authority_start]);
        let after = &rest[authority_start..];
        let authority_len = after
            .find(['/', '?', '#', '"', '\'', '<', '>'])
            .unwrap_or(after.len());
        let authority = &after[..authority_len];
        if let Some(at) = authority.rfind('@') {
            out.push_str(REDACTED);
            out.push_str(&authority[at..]);
        } else {
            out.push_str(authority);
        }
        rest = &after[authority_len..];
    }
    out.push_str(rest);

    // Query strings: `?anything` up to a quote -> `?<redacted>`.
    let mut redacted = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(idx) = rest.find('?') {
        redacted.push_str(&rest[..=idx]);
        let after = &rest[idx + 1..];
        let query_len = after.find(['"', '\'']).unwrap_or(after.len());
        if query_len > 0 {
            redacted.push_str(REDACTED);
        }
        rest = &after[query_len..];
    }
    redacted.push_str(rest);
    redacted
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Run `<apm> --version` with a minimal environment and return the first non-empty line.
fn probe_version(binary: &Path, env: &dyn EnvLookup) -> Option<String> {
    let mut command = Command::new(binary);
    command.arg("--version").env_clear().stdin(Stdio::null());
    for key in PROBE_ENV_ALLOWLIST {
        if let Some(value) = env.get_os(key) {
            command.env(key, value);
        }
    }
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    first_line(&output.stdout).or_else(|| first_line(&output.stderr))
}

fn first_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;
    use walkdir::WalkDir;

    use super::*;
    use crate::paths::{BrewPrefixSource, MapEnv};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[derive(Debug, PartialEq, Eq)]
    struct Call {
        cwd: PathBuf,
        home: PathBuf,
        xdg_config: PathBuf,
        args: Vec<String>,
    }

    struct Fixture {
        _tmp: TempDir,
        root: PathBuf,
        paths: AppPaths,
        log: PathBuf,
        backend: ApmBackend,
    }

    fn fixture_with_exit(exit_code: i32) -> Result<Fixture, Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let home = root.join("home");
        let project = root.join("project");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&project)?;
        let log = root.join("apm-calls.log");
        let stub = write_stub(&root.join("bin"), &recording_script(&log, exit_code))?;
        let paths = AppPaths {
            home: home.clone(),
            xdg_config_home: home.join(".config"),
            xdg_state_home: home.join(".local/state"),
            xdg_cache_home: home.join(".cache"),
            xdg_data_home: home.join(".local/share"),
            custom_xdg_config_home: false,
            opencode_skills_dir_override: None,
            brew_prefix: root.join("brew"),
            brew_prefix_source: BrewPrefixSource::CliFlag,
            project_dir: project,
        };
        Ok(Fixture {
            _tmp: tmp,
            root,
            paths,
            log,
            backend: ApmBackend {
                binary_path: Some(stub),
                offline: false,
            },
        })
    }

    fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
        fixture_with_exit(0)
    }

    fn recording_script(log: &Path, exit_code: i32) -> String {
        format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo 'apm 9.9.9-test'; exit 0; fi\n\
             {{\n\
             printf 'cwd=%s\\n' \"$(pwd -P)\"\n\
             printf 'home=%s\\n' \"$HOME\"\n\
             printf 'xdg_config=%s\\n' \"$XDG_CONFIG_HOME\"\n\
             for a in \"$@\"; do printf 'arg=%s\\n' \"$a\"; done\n\
             echo '---'\n\
             }} >> '{}'\n\
             if [ {exit_code} -ne 0 ]; then echo 'boom: stub failure' >&2; fi\n\
             exit {exit_code}\n",
            log.display()
        )
    }

    fn write_stub(dir: &Path, script: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        fs::create_dir_all(dir)?;
        let path = dir.join("apm");
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        Ok(path)
    }

    fn calls(log: &Path) -> Result<Vec<Call>, Box<dyn std::error::Error>> {
        let raw = match fs::read_to_string(log) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let mut out = Vec::new();
        for record in raw.split("---\n").filter(|r| !r.trim().is_empty()) {
            let mut call = Call {
                cwd: PathBuf::new(),
                home: PathBuf::new(),
                xdg_config: PathBuf::new(),
                args: Vec::new(),
            };
            for line in record.lines() {
                if let Some(v) = line.strip_prefix("cwd=") {
                    call.cwd = PathBuf::from(v);
                } else if let Some(v) = line.strip_prefix("home=") {
                    call.home = PathBuf::from(v);
                } else if let Some(v) = line.strip_prefix("xdg_config=") {
                    call.xdg_config = PathBuf::from(v);
                } else if let Some(v) = line.strip_prefix("arg=") {
                    call.args.push(v.to_owned());
                }
            }
            out.push(call);
        }
        Ok(out)
    }

    fn strs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn prune(path: &Path, scope: Scope) -> SyncAction {
        SyncAction::PruneApmPackage {
            phase: ActionPhase::PruneApm,
            formula: "demo-skills".to_owned(),
            source_path: path.to_path_buf(),
            scope,
            reason: "uninstalled".to_owned(),
        }
    }

    fn reconcile(manifest: &Path, desired: &[&str], trigger: bool, scope: Scope) -> SyncAction {
        SyncAction::ReconcileApmManifest {
            phase: ActionPhase::ReconcileApmTargets,
            manifest_path: manifest.to_path_buf(),
            previous_targets: Vec::new(),
            desired_targets: strs(desired),
            scope,
            trigger_target_narrowing_install: trigger,
        }
    }

    fn install(packages: &[PathBuf], targets: &[&str], scope: Scope, initial: bool) -> SyncAction {
        SyncAction::InstallApmPackages {
            phase: ActionPhase::InstallApm,
            formulae: vec!["demo-skills".to_owned()],
            package_paths: packages.to_vec(),
            targets: strs(targets),
            scope,
            initial_manifest_creation: initial,
        }
    }

    fn snapshot(root: &Path) -> Result<Vec<(PathBuf, u64)>, Box<dyn std::error::Error>> {
        let mut entries = Vec::new();
        for entry in WalkDir::new(root).sort_by_file_name() {
            let entry = entry?;
            entries.push((entry.path().to_path_buf(), entry.metadata()?.len()));
        }
        Ok(entries)
    }

    const USER_MANIFEST: &str = "\
# user manifest
name: user-skills
targets:
  - claude   # primary
  - codex
  - gemini
dependencies:
  apm:
    - ./local-skill
";

    fn write_user_manifest(
        fx: &Fixture,
        body: &str,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let manifest = fx.paths.user_apm_manifest();
        fs::create_dir_all(fx.paths.user_apm_dir())?;
        fs::write(&manifest, body)?;
        Ok(manifest)
    }

    #[test]
    fn probe_detects_first_executable_and_shadowed_apm() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let non_exec = root.join("non-exec");
        fs::create_dir_all(&non_exec)?;
        fs::write(non_exec.join("apm"), "not executable")?;
        let dir_named_apm = root.join("dir-named");
        fs::create_dir_all(dir_named_apm.join("apm"))?;
        let script = "#!/bin/sh\necho 'apm 9.9.9-test'\n";
        let primary = write_stub(&root.join("microsoft-apm"), script)?;
        let shadowed = write_stub(&root.join("homebrew-core-apm"), script)?;
        let alias_dir = root.join("alias");
        fs::create_dir_all(&alias_dir)?;
        std::os::unix::fs::symlink(&primary, alias_dir.join("apm"))?;

        let path_var = std::env::join_paths([
            PathBuf::from("relative-dir"),
            non_exec,
            dir_named_apm,
            root.join("microsoft-apm"),
            alias_dir,
            root.join("homebrew-core-apm"),
            root.join("microsoft-apm"),
        ])?;
        let env = MapEnv::new()
            .with("PATH", path_var)
            .with("HOME", root.join("home"));
        let info = ApmBackend::probe(&env)?;
        assert!(info.available);
        assert_eq!(info.path, Some(primary));
        assert_eq!(info.version.as_deref(), Some("apm 9.9.9-test"));
        assert_eq!(info.shadowed_paths, vec![shadowed]);

        let none = ApmBackend::probe(&MapEnv::new().with("PATH", root.join("missing")))?;
        assert_eq!(none, ApmProbeInfo::default());
        assert_eq!(ApmBackend::probe(&MapEnv::new())?, ApmProbeInfo::default());
        Ok(())
    }

    #[test]
    fn dry_run_never_invokes_apm_and_writes_nothing() -> TestResult {
        let fx = fixture()?;
        let manifest = write_user_manifest(&fx, USER_MANIFEST)?;
        let pkg = fx
            .paths
            .brew_prefix
            .join("opt/demo-skills/share/demo-skills");
        let actions = vec![
            prune(&pkg, Scope::User),
            reconcile(&manifest, &["claude"], true, Scope::User),
            install(std::slice::from_ref(&pkg), &["claude"], Scope::User, true),
            install(&[], &["claude"], Scope::User, false),
        ];
        let before = snapshot(&fx.root)?;
        for phase in [
            ActionPhase::PruneApm,
            ActionPhase::ReconcileApmTargets,
            ActionPhase::InstallApm,
        ] {
            let results = fx.backend.apply_phase(&fx.paths, phase, &actions, true)?;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.status == ActionStatus::Planned));
        }
        assert!(!fx.log.exists(), "dry-run must never spawn apm");
        assert_eq!(fs::read_to_string(&manifest)?, USER_MANIFEST);
        assert_eq!(snapshot(&fx.root)?, before);
        Ok(())
    }

    fn declare_pkg_in_both_scopes(fx: &Fixture, pkg: &Path) -> TestResult {
        let body = format!(
            "targets: [claude]\ndependencies:\n  apm:\n    - {}\n",
            pkg.display()
        );
        write_user_manifest(fx, &body)?;
        fs::write(fx.paths.project_apm_manifest(), body)?;
        Ok(())
    }

    #[test]
    fn prune_runs_uninstall_with_isolated_env_per_scope() -> TestResult {
        let fx = fixture()?;
        let pkg = fx
            .paths
            .brew_prefix
            .join("opt/demo-skills/share/demo-skills");
        declare_pkg_in_both_scopes(&fx, &pkg)?;
        let results = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::PruneApm,
            &[prune(&pkg, Scope::User), prune(&pkg, Scope::Project)],
            false,
        )?;
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|r| r.status == ActionStatus::Applied));

        let recorded = calls(&fx.log)?;
        let pkg_arg = pkg.to_string_lossy().into_owned();
        assert_eq!(
            recorded,
            vec![
                Call {
                    cwd: fx.paths.home.clone(),
                    home: fx.paths.home.clone(),
                    xdg_config: fx.paths.xdg_config_home.clone(),
                    args: vec!["uninstall".to_owned(), "-g".to_owned(), pkg_arg.clone()],
                },
                Call {
                    cwd: fx.paths.project_dir.clone(),
                    home: fx.paths.home.clone(),
                    xdg_config: fx.paths.xdg_config_home.clone(),
                    args: vec!["uninstall".to_owned(), pkg_arg],
                },
            ]
        );
        assert!(
            recorded
                .iter()
                .flat_map(|c| &c.args)
                .all(|a| a != LEGACY_SKILL_PATHS_FLAG)
        );
        Ok(())
    }

    #[test]
    fn reconcile_updates_manifest_and_runs_bare_narrowing_install() -> TestResult {
        let fx = fixture()?;
        let manifest = write_user_manifest(&fx, USER_MANIFEST)?;
        let results = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(
                &manifest,
                &["claude", "codex"],
                true,
                Scope::User,
            )],
            false,
        )?;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, ActionStatus::Applied);
        assert_eq!(
            fs::read_to_string(&manifest)?,
            USER_MANIFEST.replace("  - gemini\n", "")
        );
        let recorded = calls(&fx.log)?;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].args, strs(&["install", "-g"]));
        assert_eq!(recorded[0].cwd, fx.paths.home);

        // Already reconciled and no narrowing requested: no write, no apm call.
        let results = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(
                &manifest,
                &["codex", "claude"],
                false,
                Scope::User,
            )],
            false,
        )?;
        assert_eq!(results[0].status, ActionStatus::Skipped);
        assert_eq!(calls(&fx.log)?.len(), 1);

        // APM-01: zero targets remain: remove `targets:` (never `targets: []`) and never run
        // `apm install`.
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(&manifest, &[], true, Scope::User)],
            false,
        )?;
        let rendered = fs::read_to_string(&manifest)?;
        assert!(!rendered.contains("targets"), "got {rendered:?}");
        assert!(rendered.starts_with("# user manifest\nname: user-skills\ndependencies:\n"));
        assert_eq!(calls(&fx.log)?.len(), 1);
        Ok(())
    }

    #[test]
    fn reconcile_migrates_legacy_singular_target_key() -> TestResult {
        let fx = fixture()?;
        let manifest = write_user_manifest(&fx, "name: legacy\ntarget: claude\n")?;
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(
                &manifest,
                &["claude", "codex"],
                false,
                Scope::User,
            )],
            false,
        )?;
        assert_eq!(
            fs::read_to_string(&manifest)?,
            "name: legacy\ntargets: [claude, codex]\n"
        );

        // Both keys present: OpenAPM rejects this, so fail closed without writing.
        let both = "target: claude\ntargets: [codex]\n";
        write_user_manifest(&fx, both)?;
        let err = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(&manifest, &["claude"], false, Scope::User)],
            false,
        );
        assert!(matches!(err, Err(AppError::YamlEdit(_))), "got {err:?}");
        assert_eq!(fs::read_to_string(&manifest)?, both);

        // Unknown target names never reach the manifest or `apm`.
        assert!(matches!(
            fx.backend.apply_phase(
                &fx.paths,
                ActionPhase::ReconcileApmTargets,
                &[reconcile(&manifest, &["claud"], false, Scope::User)],
                false,
            ),
            Err(AppError::Apm(_))
        ));
        assert!(calls(&fx.log)?.is_empty());
        Ok(())
    }

    #[test]
    fn reconcile_writes_through_symlinked_manifest_snapshot() -> TestResult {
        let fx = fixture()?;
        let real = fx.root.join("dotfiles-apm.yml");
        fs::write(&real, "targets: [claude, codex]\n")?;
        fs::create_dir_all(fx.paths.user_apm_dir())?;
        let link = fx.paths.user_apm_manifest();
        std::os::unix::fs::symlink(&real, &link)?;
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(&link, &["codex"], false, Scope::User)],
            false,
        )?;
        assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
        assert_eq!(fs::read_to_string(&real)?, "targets: [codex]\n");
        Ok(())
    }

    #[test]
    fn prune_skips_when_package_already_absent_from_manifest() -> TestResult {
        let fx = fixture_with_exit(1)?;
        let pkg = fx
            .paths
            .brew_prefix
            .join("opt/demo-skills/share/demo-skills");

        // No manifest at all: skip cleanly.
        let results = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::PruneApm,
            &[prune(&pkg, Scope::User)],
            false,
        )?;
        assert_eq!(results[0].status, ActionStatus::Skipped);
        assert!(
            results[0]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("already absent from apm.yml"))
        );

        // Manifest exists but no longer declares the package (retry after a failed migration).
        write_user_manifest(
            &fx,
            "targets: [claude]\ndependencies:\n  apm:\n    - ./other\n",
        )?;
        let results = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::PruneApm,
            &[prune(&pkg, Scope::User)],
            false,
        )?;
        assert_eq!(results[0].status, ActionStatus::Skipped);
        assert_eq!(
            results[0].detail.as_deref(),
            Some("already absent from apm.yml")
        );
        assert!(
            calls(&fx.log)?.is_empty(),
            "absent package must not spawn apm"
        );

        // Still declared (non-normalized spelling): the genuine uninstall failure propagates.
        let spelled = format!(
            "dependencies:\n  apm:\n    - {}/./share/../share/demo-skills/\n",
            pkg.parent()
                .and_then(Path::parent)
                .ok_or("missing parent")?
                .display()
        );
        write_user_manifest(&fx, &spelled)?;
        assert!(matches!(
            fx.backend.apply_phase(
                &fx.paths,
                ActionPhase::PruneApm,
                &[prune(&pkg, Scope::User)],
                false,
            ),
            Err(AppError::Apm(_))
        ));
        assert_eq!(calls(&fx.log)?.len(), 1);
        Ok(())
    }

    #[test]
    fn offline_guard_sees_dev_dependencies_and_never_echoes_secrets() -> TestResult {
        let mut fx = fixture()?;
        fx.backend.offline = true;
        let manifest = write_user_manifest(
            &fx,
            "targets: [claude]\n\
             dependencies:\n  apm:\n    - ./local\n\
             devDependencies:\n  apm:\n    - https://user:s3cr3t@git.example.com/org/repo.git?token=abc123\n    - git: https://ci:hunter2@host.example/x.git\n",
        )?;
        let pkg = fx.paths.brew_prefix.join("opt/a-skills/share/a-skills");
        for (phase, action) in [
            (
                ActionPhase::InstallApm,
                install(std::slice::from_ref(&pkg), &["claude"], Scope::User, false),
            ),
            (
                ActionPhase::ReconcileApmTargets,
                reconcile(&manifest, &["claude", "codex"], true, Scope::User),
            ),
        ] {
            match fx.backend.apply_phase(&fx.paths, phase, &[action], false) {
                Err(err @ AppError::Operational { .. }) => {
                    let rendered = format!("{err} {:?}", err.diagnostics());
                    assert_eq!(err.diagnostics()[0].code, DiagnosticCode::OfflineRemoteDeps);
                    assert!(rendered.contains("2 remote APM dependencies"), "{rendered}");
                    assert!(rendered.contains("devDependencies.apm[0]"), "{rendered}");
                    assert!(rendered.contains("devDependencies.apm[1]"), "{rendered}");
                    for secret in ["s3cr3t", "abc123", "hunter2", "user:", "org/repo"] {
                        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
                    }
                }
                other => return Err(format!("expected offline failure, got {other:?}").into()),
            }
        }
        assert!(calls(&fx.log)?.is_empty());
        Ok(())
    }

    #[test]
    fn redact_sensitive_text_scrubs_credentials() {
        let cases = [
            (
                "fatal: could not read https://user:ghp_abc@github.com/org/repo.git?x=1&token=t",
                "fatal: could not read https://<redacted>@github.com/org/repo.git?<redacted>",
            ),
            (
                "Authorization: Bearer abc.def.ghi next",
                "Authorization: Bearer <redacted> next",
            ),
            (
                "header Authorization: token xyz",
                "header Authorization: token <redacted>",
            ),
            ("--password=hunter2 ok", "--password=<redacted> ok"),
            ("api_key: \"k-123\"", "api_key: <redacted>"),
            ("leaked ghp_0123456789abcdef here", "leaked <redacted> here"),
            (
                "plain error: file not found?",
                "plain error: file not found?",
            ),
            (
                "ssh://git@host.example:22/x",
                "ssh://<redacted>@host.example:22/x",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(redact_sensitive_text(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn redact_sensitive_text_scrubs_compact_json_and_multiline_values() {
        // R8-04: every value below is an inert marker; none may survive redaction.
        let cases = [
            (r#"{"token":"inert-marker"}"#, r#"{"token":<redacted>}"#),
            (
                r#"{"api_key": "inert-marker"}"#,
                r#"{"api_key": <redacted>}"#,
            ),
            ("{'secret':'inert-marker'}", "{'secret':<redacted>}"),
            (
                r#"[{"password":inert-marker}]"#,
                r#"[{"password":<redacted>}]"#,
            ),
            ("API_KEY = inert-marker ok", "API_KEY = <redacted> ok"),
            ("(auth=inert-marker)", "(auth=<redacted>)"),
            ("x leaked:ghp_inertmarker1234", "x leaked:<redacted>"),
            (
                r#"{"Authorization":"Bearer inert-marker"}"#,
                r#"{"Authorization":<redacted>}"#,
            ),
            (
                "Authorization: Basic \"inert-marker\"",
                "Authorization: Basic <redacted>",
            ),
            ("see /home/author: done", "see /home/author: done"),
            ("token expired; retry", "token expired; retry"),
            ("crate::token::parse failed", "crate::token::parse failed"),
        ];
        for (input, expected) in cases {
            assert_eq!(redact_sensitive_text(input), expected, "input {input:?}");
        }

        let multiline = "{\n  \"token\":\n    \"inert-marker-1\",\n  \"nested\": {\"client_secret\":\"inert-marker-2\"}\n}\npassword:\n  inert-marker-3\nAuthorization: Bearer inert-marker-4\napi-key=inert-marker-5\n";
        let redacted = redact_sensitive_text(multiline);
        assert!(!redacted.contains("inert-marker"), "leaked: {redacted}");
        assert_eq!(redacted.matches(REDACTED).count(), 5, "{redacted}");
        assert_eq!(redacted.lines().count(), multiline.lines().count());
    }

    #[test]
    fn probe_path_only_never_spawns_apm() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let log = root.join("spawned.log");
        let script = format!(
            "#!/bin/sh\necho spawned >> '{}'\necho 'apm 1.0'\n",
            log.display()
        );
        let primary = write_stub(&root.join("a"), &script)?;
        let shadowed = write_stub(&root.join("b"), &script)?;
        let env = MapEnv::new().with(
            "PATH",
            std::env::join_paths([root.join("a"), root.join("b")])?,
        );
        let info = ApmBackend::probe_path_only(&env);
        assert!(info.available);
        assert_eq!(info.path, Some(primary));
        assert_eq!(info.version, None);
        assert_eq!(info.shadowed_paths, vec![shadowed]);
        assert!(!log.exists(), "path-only probe must never spawn `apm`");
        assert_eq!(ApmBackend::probe(&env)?.version.as_deref(), Some("apm 1.0"));
        assert!(log.exists());
        Ok(())
    }

    #[test]
    fn prune_fails_closed_when_lock_or_modules_still_record_undeclared_package() -> TestResult {
        // R8-07: `apm.yml` lost the declaration, but the lockfile or `_local` module remains.
        let fx = fixture()?;
        let pkg = fx
            .paths
            .brew_prefix
            .join("opt/demo-skills/share/demo-skills");
        let apm_dir = fx.paths.user_apm_dir();
        let other = "targets: [claude]\ndependencies:\n  apm:\n    - ./other\n";
        let run_prune = |fx: &Fixture| {
            fx.backend.apply_phase(
                &fx.paths,
                ActionPhase::PruneApm,
                &[prune(&pkg, Scope::User)],
                false,
            )
        };

        // A deployed `_local/<basename>` module keeps ownership (manifest present or missing).
        write_user_manifest(&fx, other)?;
        let module = apm_dir.join("apm_modules/_local/demo-skills");
        fs::create_dir_all(&module)?;
        match run_prune(&fx) {
            Err(AppError::Apm(message)) => {
                assert!(message.contains("inconsistent APM state"), "{message}");
                assert!(
                    message.contains("apm_modules/_local/demo-skills"),
                    "{message}"
                );
            }
            other => return Err(format!("expected AppError::Apm, got {other:?}").into()),
        }
        fs::remove_file(fx.paths.user_apm_manifest())?;
        assert!(matches!(run_prune(&fx), Err(AppError::Apm(_))));
        fs::remove_dir_all(apm_dir.join("apm_modules"))?;

        // A lockfile entry keeps ownership too.
        write_user_manifest(&fx, other)?;
        let lock = apm_dir.join("apm.lock.yaml");
        fs::write(
            &lock,
            "dependencies:\n  - path: apm_modules/_local/demo-skills\n",
        )?;
        match run_prune(&fx) {
            Err(AppError::Apm(message)) => assert!(message.contains("apm.lock.yaml"), "{message}"),
            other => return Err(format!("expected AppError::Apm, got {other:?}").into()),
        }
        fs::write(
            &lock,
            format!("dependencies:\n  - source: {}\n", pkg.display()),
        )?;
        assert!(matches!(run_prune(&fx), Err(AppError::Apm(_))));

        // A lockfile that only names a longer sibling confirms absence: skip.
        fs::write(
            &lock,
            "dependencies:\n  - path: apm_modules/_local/demo-skills-extra\n",
        )?;
        let results = run_prune(&fx)?;
        assert_eq!(results[0].status, ActionStatus::Skipped);
        assert!(
            calls(&fx.log)?.is_empty(),
            "inconsistent state must not spawn apm"
        );
        Ok(())
    }

    #[test]
    fn non_zero_exit_stderr_is_redacted() -> TestResult {
        let tmp = TempDir::new()?;
        let root = fs::canonicalize(tmp.path())?;
        let stub = write_stub(
            &root.join("bin"),
            "#!/bin/sh\necho 'clone failed for https://bot:s3cr3t@git.example.com/p.git?sig=zz' >&2\nexit 1\n",
        )?;
        let mut fx = fixture()?;
        fx.backend.binary_path = Some(stub);
        let pkg = fx.paths.brew_prefix.join("opt/a-skills/share/a-skills");
        match fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::InstallApm,
            &[install(
                std::slice::from_ref(&pkg),
                &["claude"],
                Scope::User,
                false,
            )],
            false,
        ) {
            Err(AppError::Apm(message)) => {
                assert!(message.contains("https://<redacted>@git.example.com/p.git?<redacted>"));
                assert!(!message.contains("s3cr3t") && !message.contains("sig=zz"));
            }
            other => return Err(format!("expected AppError::Apm, got {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn force_is_never_forwarded_to_apm() {
        for forbidden in ["--force", "--force=true", "-f"] {
            assert!(
                matches!(
                    guard_argv(&["install".into(), "-g".into(), forbidden.into()]),
                    Err(AppError::Apm(_))
                ),
                "{forbidden} must be rejected"
            );
        }
        assert!(guard_argv(&["install".into(), "-g".into(), "/opt/x".into()]).is_ok());
        assert!(validate_positional(Path::new("--force")).is_err());
    }

    #[test]
    fn project_reconcile_install_runs_in_project_dir() -> TestResult {
        let fx = fixture()?;
        let manifest = fx.paths.project_apm_manifest();
        fs::write(&manifest, "name: proj\ntargets: [claude, codex]\n")?;
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(&manifest, &["codex"], true, Scope::Project)],
            false,
        )?;
        assert_eq!(
            fs::read_to_string(&manifest)?,
            "name: proj\ntargets: [codex]\n"
        );
        let recorded = calls(&fx.log)?;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].args, strs(&["install"]));
        assert_eq!(recorded[0].cwd, fx.paths.project_dir);
        Ok(())
    }

    #[test]
    fn install_is_single_call_with_target_only_on_initial_creation() -> TestResult {
        let fx = fixture()?;
        let p1 = fx.paths.brew_prefix.join("opt/a-skills/share/a-skills");
        let p2 = fx.paths.brew_prefix.join("opt/b-skills/share/b-skills");
        let packages = vec![p1.clone(), p2.clone()];
        let (a1, a2) = (
            p1.to_string_lossy().into_owned(),
            p2.to_string_lossy().into_owned(),
        );

        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::InstallApm,
            &[install(
                &packages,
                &["codex", "claude", "codex"],
                Scope::User,
                true,
            )],
            false,
        )?;
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::InstallApm,
            &[install(&packages, &["codex", "claude"], Scope::User, false)],
            false,
        )?;
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::InstallApm,
            &[install(&packages, &["claude"], Scope::Project, false)],
            false,
        )?;

        let recorded = calls(&fx.log)?;
        assert_eq!(recorded.len(), 3);
        assert_eq!(
            recorded[0].args,
            vec![
                "install".to_owned(),
                "-g".to_owned(),
                a1.clone(),
                a2.clone(),
                "--target".to_owned(),
                "claude,codex".to_owned(),
            ]
        );
        assert_eq!(
            recorded[1].args,
            vec![
                "install".to_owned(),
                "-g".to_owned(),
                a1.clone(),
                a2.clone()
            ]
        );
        assert_eq!(recorded[2].args, vec!["install".to_owned(), a1, a2]);
        assert_eq!(recorded[2].cwd, fx.paths.project_dir);
        for call in &recorded {
            assert!(
                call.args
                    .iter()
                    .all(|a| a != LEGACY_SKILL_PATHS_FLAG && a != "all")
            );
            assert_eq!(call.home, fx.paths.home);
        }
        Ok(())
    }

    #[test]
    fn zero_workload_and_bare_all_never_call_apm() -> TestResult {
        let fx = fixture()?;
        let pkg = fx.paths.brew_prefix.join("opt/a-skills/share/a-skills");
        let results = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::InstallApm,
            &[
                install(&[], &["claude"], Scope::User, true),
                install(std::slice::from_ref(&pkg), &[], Scope::User, true),
            ],
            false,
        )?;
        assert!(results.iter().all(|r| r.status == ActionStatus::Skipped));

        let err = fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::InstallApm,
            &[install(
                std::slice::from_ref(&pkg),
                &["claude", "all"],
                Scope::User,
                true,
            )],
            false,
        );
        assert!(matches!(err, Err(AppError::Apm(_))));
        assert!(guard_argv(&["install".into(), "--target".into(), "all".into()]).is_err());
        assert!(guard_argv(&["install".into(), "--target=claude,ALL".into()]).is_err());
        assert!(guard_argv(&["install".into(), LEGACY_SKILL_PATHS_FLAG.into()]).is_err());
        assert!(calls(&fx.log)?.is_empty());
        Ok(())
    }

    #[test]
    fn offline_with_remote_deps_fails_closed() -> TestResult {
        let mut fx = fixture()?;
        fx.backend.offline = true;
        let manifest = write_user_manifest(
            &fx,
            "targets: [claude]\ndependencies:\n  apm:\n    - microsoft/apm-sample-package\n",
        )?;
        let pkg = fx.paths.brew_prefix.join("opt/a-skills/share/a-skills");
        for (phase, action) in [
            (
                ActionPhase::InstallApm,
                install(std::slice::from_ref(&pkg), &["claude"], Scope::User, false),
            ),
            (
                ActionPhase::ReconcileApmTargets,
                reconcile(&manifest, &["claude", "codex"], true, Scope::User),
            ),
        ] {
            match fx.backend.apply_phase(&fx.paths, phase, &[action], false) {
                Err(err @ AppError::Operational { .. }) => {
                    assert_eq!(err.diagnostics().len(), 1);
                    assert_eq!(err.diagnostics()[0].code, DiagnosticCode::OfflineRemoteDeps);
                    assert!(
                        err.diagnostics()[0]
                            .hint
                            .as_deref()
                            .is_some_and(|h| h.contains("--backend symlink"))
                    );
                }
                other => return Err(format!("expected offline failure, got {other:?}").into()),
            }
        }
        assert!(calls(&fx.log)?.is_empty());
        assert!(fs::read_to_string(&manifest)?.starts_with("targets: [claude]\n"));

        // Local-only dependencies stay allowed offline.
        write_user_manifest(
            &fx,
            "targets: [claude]\ndependencies:\n  apm:\n    - ./local\n",
        )?;
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::InstallApm,
            &[install(
                std::slice::from_ref(&pkg),
                &["claude"],
                Scope::User,
                false,
            )],
            false,
        )?;
        assert_eq!(calls(&fx.log)?.len(), 1);
        Ok(())
    }

    #[test]
    fn run_audit_ci_uses_exact_working_dir() -> TestResult {
        let fx = fixture()?;
        let user_apm = fx.paths.user_apm_dir();
        fs::create_dir_all(&user_apm)?;
        let project = fx.backend.run_audit_ci(&fx.paths.project_dir)?;
        let user = fx.backend.run_audit_ci(&user_apm)?;
        assert_eq!(project.exit_code, 0);
        assert_eq!(project.working_dir, fx.paths.project_dir);
        assert_eq!(user.working_dir, user_apm);
        let recorded = calls(&fx.log)?;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].cwd, fx.paths.project_dir);
        assert_eq!(recorded[1].cwd, user_apm);
        assert!(recorded.iter().all(|c| c.args == strs(&["audit", "--ci"])));

        let failing = fixture_with_exit(3)?;
        let audit = failing.backend.run_audit_ci(&failing.paths.project_dir)?;
        assert_eq!(audit.exit_code, 3);
        assert!(audit.stderr.contains("boom"));
        assert!(
            fx.backend
                .run_audit_ci(&fx.root.join("does-not-exist"))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn non_zero_apm_exit_propagates_stderr_and_missing_binary_is_typed() -> TestResult {
        let fx = fixture_with_exit(5)?;
        let pkg = fx.paths.brew_prefix.join("opt/a-skills/share/a-skills");
        declare_pkg_in_both_scopes(&fx, &pkg)?;
        match fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::PruneApm,
            &[prune(&pkg, Scope::User)],
            false,
        ) {
            Err(AppError::Apm(message)) => {
                assert!(message.contains("exited with 5"));
                assert!(message.contains("boom: stub failure"));
            }
            other => return Err(format!("expected AppError::Apm, got {other:?}").into()),
        }

        let missing = ApmBackend {
            binary_path: Some(fx.root.join("no-such-apm")),
            offline: false,
        };
        let err = missing.apply_phase(
            &fx.paths,
            ActionPhase::PruneApm,
            &[prune(&pkg, Scope::User)],
            false,
        );
        match err {
            Err(err @ AppError::Operational { .. }) => {
                assert_eq!(err.diagnostics()[0].code, DiagnosticCode::ApmUnavailable);
            }
            other => return Err(format!("expected ApmUnavailable, got {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn phase_filtering_ignores_symlink_actions_and_rejects_misrouted_apm_actions() -> TestResult {
        let fx = fixture()?;
        let symlink_action = SyncAction::PruneSymlink {
            phase: ActionPhase::PruneApm,
            formula: "demo".to_owned(),
            skill: "s".to_owned(),
            target: crate::targets::HarnessId::Claude,
            path: fx.root.join("link"),
            expected_identity: None,
        };
        let results =
            fx.backend
                .apply_phase(&fx.paths, ActionPhase::PruneApm, &[symlink_action], false)?;
        assert!(results.is_empty());

        let misrouted = SyncAction::PruneApmPackage {
            phase: ActionPhase::InstallApm,
            formula: "demo".to_owned(),
            source_path: fx.root.join("pkg"),
            scope: Scope::User,
            reason: "test".to_owned(),
        };
        assert!(matches!(
            fx.backend
                .apply_phase(&fx.paths, ActionPhase::InstallApm, &[misrouted], false),
            Err(AppError::Apm(_))
        ));
        assert!(
            fx.backend
                .apply_phase(
                    &fx.paths,
                    ActionPhase::PruneApm,
                    &[prune(Path::new("--legacy-skill-paths"), Scope::User)],
                    false,
                )
                .is_err()
        );
        assert!(calls(&fx.log)?.is_empty());
        Ok(())
    }
}
