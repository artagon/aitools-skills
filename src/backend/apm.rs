use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde::{Deserialize, Serialize};

use crate::backend::{ActionPhase, ActionResult, ActionStatus, SkillBackend, SyncAction};
use crate::error::{AppError, Diagnostic, DiagnosticCode};
use crate::ledger::BackendKind;
use crate::paths::{AppPaths, EnvLookup};
use crate::targets::Scope;
use crate::yaml_edit::{
    ApmManifestState, TargetUpdateMode, inspect_apm_manifest, reconcile_apm_manifest,
    write_apm_manifest_atomic,
};

const APM_PROGRAM: &str = "apm";
const LEGACY_SKILL_PATHS_FLAG: &str = "--legacy-skill-paths";
const TARGET_FLAG: &str = "--target";
const BARE_ALL_TARGET: &str = "all";
const STDERR_SNIPPET_CHARS: usize = 800;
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
        let Some(path_var) = env.get_os("PATH") else {
            return Ok(ApmProbeInfo::default());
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
            return Ok(ApmProbeInfo::default());
        };
        let version = probe_version(&first, env);
        Ok(ApmProbeInfo {
            available: true,
            path: Some(first),
            version,
            shadowed_paths: found.collect(),
        })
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
        if !self.offline || state.remote_apm_deps.is_empty() {
            return Ok(());
        }
        let message = format!(
            "--offline forbids remote `dependencies.apm` entries in `{}`: {}",
            state.path.display(),
            state.remote_apm_deps.join(", ")
        );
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
                let manifest = match scope {
                    Scope::User => paths.user_apm_manifest(),
                    Scope::Project => paths.project_apm_manifest(),
                };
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
        let state = inspect_apm_manifest(manifest_path)?;
        self.ensure_offline_safe(&state, "apm install")?;
        if !state.exists {
            return Ok(result(
                action,
                ActionStatus::Skipped,
                format!(
                    "`{}` does not exist; no APM targets to reconcile",
                    manifest_path.display()
                ),
            ));
        }

        let raw = fs::read_to_string(manifest_path).map_err(|e| AppError::io(manifest_path, e))?;
        let reconciled =
            reconcile_apm_manifest(&raw, &TargetUpdateMode::Replace(desired_targets.to_vec()))?;
        if reconciled.changed {
            write_apm_manifest_atomic(manifest_path, &reconciled.rendered_yaml)?;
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

/// Final fail-closed check: no `--legacy-skill-paths`, no bare `all` target in any form.
fn guard_argv(args: &[OsString]) -> Result<(), AppError> {
    let mut expect_target_value = false;
    for arg in args {
        let text = arg.to_string_lossy();
        if text == LEGACY_SKILL_PATHS_FLAG || text.starts_with("--legacy-skill-paths=") {
            return Err(AppError::Apm(
                "refusing to pass `--legacy-skill-paths` to `apm`".to_owned(),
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

fn stderr_snippet(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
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

    #[test]
    fn prune_runs_uninstall_with_isolated_env_per_scope() -> TestResult {
        let fx = fixture()?;
        let pkg = fx
            .paths
            .brew_prefix
            .join("opt/demo-skills/share/demo-skills");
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

        // Zero targets remain: write `targets: []` but never run `apm install`.
        fx.backend.apply_phase(
            &fx.paths,
            ActionPhase::ReconcileApmTargets,
            &[reconcile(&manifest, &[], true, Scope::User)],
            false,
        )?;
        assert!(fs::read_to_string(&manifest)?.contains("targets: []\n"));
        assert_eq!(calls(&fx.log)?.len(), 1);
        Ok(())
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
