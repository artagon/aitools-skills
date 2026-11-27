use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Diagnostic, DiagnosticCode};
use crate::paths::{AppPaths, EnvLookup};

/// Installation scope for skills and ownership ledger.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    ValueEnum,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    User,
    Project,
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User => f.write_str("user"),
            Self::Project => f.write_str("project"),
        }
    }
}

/// User-selected backend strategy.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    ValueEnum,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum BackendChoice {
    #[default]
    Auto,
    Apm,
    Symlink,
}

impl fmt::Display for BackendChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Apm => f.write_str("apm"),
            Self::Symlink => f.write_str("symlink"),
        }
    }
}

/// Canonical identifier for every supported agent harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessId {
    AgentSkills,
    Claude,
    Codex,
    Copilot,
    Cursor,
    Gemini,
    Windsurf,
    Vscode,
    Opencode,
    Antigravity,
    AntigravityIde,
    Kiro,
    GrokBuild,
    Hermes,
    Kimi,
    Qwen,
}

impl HarnessId {
    /// Complete canonical inventory of all 16 supported harnesses.
    pub const ALL: [Self; 16] = [
        Self::AgentSkills,
        Self::Claude,
        Self::Codex,
        Self::Copilot,
        Self::Cursor,
        Self::Gemini,
        Self::Windsurf,
        Self::Vscode,
        Self::Opencode,
        Self::Antigravity,
        Self::AntigravityIde,
        Self::Kiro,
        Self::GrokBuild,
        Self::Hermes,
        Self::Kimi,
        Self::Qwen,
    ];

    /// Stable kebab-case canonical identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentSkills => "agent-skills",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Copilot => "copilot",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
            Self::Windsurf => "windsurf",
            Self::Vscode => "vscode",
            Self::Opencode => "opencode",
            Self::Antigravity => "antigravity",
            Self::AntigravityIde => "antigravity-ide",
            Self::Kiro => "kiro",
            Self::GrokBuild => "grok-build",
            Self::Hermes => "hermes",
            Self::Kimi => "kimi",
            Self::Qwen => "qwen",
        }
    }

    /// Corresponding OpenAPM target identifier, or `None` for symlink-only harnesses.
    #[must_use]
    pub const fn apm_target_name(self) -> Option<&'static str> {
        match self {
            Self::AgentSkills => Some("agent-skills"),
            Self::Claude => Some("claude"),
            Self::Codex => Some("codex"),
            Self::Copilot => Some("copilot"),
            Self::Cursor => Some("cursor"),
            Self::Gemini => Some("gemini"),
            Self::Windsurf => Some("windsurf"),
            Self::Vscode => Some("vscode"),
            Self::Opencode => Some("opencode"),
            Self::Kiro => Some("kiro"),
            Self::GrokBuild => Some("grok-build"),
            Self::Hermes => Some("hermes"),
            Self::Antigravity | Self::AntigravityIde | Self::Kimi | Self::Qwen => None,
        }
    }

    /// Returns true if this harness is routed through native symlinks (and excluded from `apm.yml`
    /// `targets:`) whenever `--legacy-skill-paths` is active (`#14`, `#25` #6b).
    #[must_use]
    pub const fn uses_legacy_symlink_bypass(self) -> bool {
        matches!(
            self,
            Self::Codex | Self::Copilot | Self::Cursor | Self::Gemini | Self::Windsurf
        )
    }
}

impl fmt::Display for HarnessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static specification of an agent harness, its paths, aliases, and CLI detection rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSpec {
    pub id: HarnessId,
    pub display_name: String,
    pub aliases: Vec<String>,
    /// OpenAPM target name (`None` for symlink-only harnesses such as `antigravity`,
    /// `antigravity-ide`, `kimi`, `qwen`).
    pub apm_target: Option<String>,
    /// True if `apm --target all` omits this target (e.g. `hermes`, `agent-skills`).
    pub apm_explicit_only: bool,
    /// True if canonical APM paths deploy into shared `~/.agents/skills/`.
    pub uses_shared_agents_dir: bool,
    /// Canonical user-scope skills path relative to `$HOME` (opencode honors `XDG_CONFIG_HOME`).
    pub user_skills_rel: PathBuf,
    /// Per-client legacy user-scope skills path relative to `$HOME` (`--legacy-skill-paths`).
    pub legacy_user_skills_rel: Option<PathBuf>,
    /// Project-scope skills path relative to `<project_dir>`.
    pub project_skills_rel: PathBuf,
    /// CLI executable names probed on `$PATH`.
    pub cli_binaries: Vec<String>,
    /// Dedicated per-client config roots relative to `$HOME` (NEVER `~/.agents`).
    pub config_roots_rel: Vec<PathBuf>,
}

/// Effective backend chosen for a single target harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingBackend {
    Apm,
    Symlink,
    Skipped,
}

/// Concrete routing decision for a selected target harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingDecision {
    pub harness: HarnessId,
    pub backend: RoutingBackend,
    pub apm_target: Option<String>,
    pub destination_dir: PathBuf,
    pub reason: String,
}

/// Input parameters for target detection, alias normalization, and backend routing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetResolveRequest {
    pub scope: Scope,
    pub backend: BackendChoice,
    pub requested_targets: Vec<String>,
    pub all_detected: bool,
    pub legacy_skill_paths: bool,
    pub antigravity_ide: bool,
    pub allow_symlink_fallback: bool,
    pub apm_available: bool,
}

/// Fully resolved target selection and per-harness backend routing plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTargets {
    pub detected: BTreeSet<HarnessId>,
    pub selected: BTreeSet<HarnessId>,
    pub decisions: BTreeMap<HarnessId, RoutingDecision>,
    /// Explicit APM target list (NEVER bare `"all"`, excludes legacy-routed targets).
    pub apm_targets: Vec<String>,
    /// Harnesses routed through the native `opt_pkgshare` symlink backend.
    pub symlink_targets: Vec<HarnessId>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Registry of built-in agent harnesses supporting alias resolution, detection, and routing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarnessRegistry {
    specs: BTreeMap<HarnessId, HarnessSpec>,
}

impl HarnessRegistry {
    /// Construct the built-in harness registry with all 16 canonical harness specifications.
    #[must_use]
    pub fn builtin() -> Self {
        let mut specs = BTreeMap::new();
        for spec in builtin_specs() {
            specs.insert(spec.id, spec);
        }
        Self { specs }
    }

    /// Return all registered harness specifications keyed by canonical `HarnessId`.
    #[must_use]
    pub fn specs(&self) -> &BTreeMap<HarnessId, HarnessSpec> {
        &self.specs
    }

    /// Look up a harness specification by canonical ID.
    #[must_use]
    pub fn get(&self, id: HarnessId) -> Option<&HarnessSpec> {
        self.specs.get(&id)
    }

    /// Returns true if `opencode` is configured with `OPENCODE_SKILLS_DIR` or a non-default
    /// `XDG_CONFIG_HOME` (`!= $HOME/.config`), requiring native symlink routing because OpenAPM
    /// hardcodes `~/.config/opencode/skills`.
    #[must_use]
    pub fn opencode_uses_custom_path(paths: &AppPaths, env: &dyn EnvLookup) -> bool {
        paths.opencode_skills_dir_override.is_some()
            || non_empty_env_path(env, "OPENCODE_SKILLS_DIR").is_some()
            || paths.custom_xdg_config_home
            || paths.xdg_config_home != paths.home.join(".config")
    }

    /// Compute the effective destination skills directory for `id` in `scope`.
    #[must_use]
    pub fn destination_dir(
        &self,
        id: HarnessId,
        paths: &AppPaths,
        env: &dyn EnvLookup,
        scope: Scope,
        legacy_skill_paths: bool,
    ) -> Option<PathBuf> {
        let spec = self.specs.get(&id)?;
        Some(resolve_destination_dir(
            spec,
            paths,
            env,
            scope,
            legacy_skill_paths,
        ))
    }

    /// Normalize a user-supplied target name or alias (e.g. `claude-code` -> `HarnessId::Claude`).
    ///
    /// Returns `AppError::Usage` (exit code `2`) with a sorted list of known canonical targets
    /// when the input is empty or unrecognized.
    pub fn resolve_alias(&self, raw: &str) -> Result<HarnessId, AppError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AppError::Usage(format!(
                "empty target name; known targets: {}",
                self.known_target_names().join(", ")
            )));
        }

        let lower = trimmed.to_ascii_lowercase();
        let normalized = lower.replace('_', "-");

        for spec in self.specs.values() {
            if spec.id.as_str() == lower || spec.id.as_str() == normalized {
                return Ok(spec.id);
            }
            if spec.aliases.iter().any(|alias| {
                let alias_lower = alias.to_ascii_lowercase();
                alias_lower == lower || alias_lower.replace('_', "-") == normalized
            }) {
                return Ok(spec.id);
            }
        }

        Err(AppError::Usage(format!(
            "unknown target `{trimmed}`; known targets: {}",
            self.known_target_names().join(", ")
        )))
    }

    /// Detect installed agent CLIs via executables on `$PATH` or dedicated config roots
    /// (NEVER inferring CLI presence from shared `~/.agents/`).
    pub fn detect_installed(
        &self,
        paths: &AppPaths,
        env: &dyn EnvLookup,
    ) -> Result<BTreeSet<HarnessId>, AppError> {
        let path_dirs: Vec<PathBuf> = env
            .get_os("PATH")
            .map(|raw| {
                env::split_paths(&raw)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut detected = BTreeSet::new();
        for spec in self.specs.values() {
            let binary_found = spec
                .cli_binaries
                .iter()
                .any(|bin| find_executable_on_path(bin, &path_dirs));
            if binary_found || has_dedicated_config_root(spec, paths, env) {
                detected.insert(spec.id);
            }
        }
        Ok(detected)
    }

    /// Resolve selected harnesses and route each to `Apm`, `Symlink`, or `Skipped`.
    pub fn resolve_targets(
        &self,
        paths: &AppPaths,
        env: &dyn EnvLookup,
        request: &TargetResolveRequest,
    ) -> Result<ResolvedTargets, AppError> {
        let detected = self.detect_installed(paths, env)?;
        let selected = self.select_harnesses(&detected, request)?;

        if request.backend == BackendChoice::Apm && !request.apm_available {
            let diagnostic = Diagnostic::error(
                DiagnosticCode::ApmUnavailable,
                "OpenAPM (`apm`) executable was not found on PATH (required by `--backend apm`)",
            )
            .with_hint(
                "Install OpenAPM via `brew install apm`, or retry with `--backend auto` or `--backend symlink`",
            );
            return Err(AppError::Operational {
                command: "target-resolution".to_owned(),
                message: "OpenAPM (`apm`) is unavailable while `--backend apm` was requested"
                    .to_owned(),
                diagnostics: vec![diagnostic],
            });
        }

        let mut decisions = BTreeMap::new();
        let mut apm_target_set = BTreeSet::new();
        let mut symlink_targets = Vec::new();
        let mut diagnostics = BTreeSet::new();

        if request.backend == BackendChoice::Auto && !request.apm_available && !selected.is_empty()
        {
            diagnostics.insert(
                Diagnostic::info(
                    DiagnosticCode::ApmUnavailable,
                    "OpenAPM (`apm`) was not found on PATH; routing all selected targets via native opt_pkgshare symlinks",
                )
                .with_hint(
                    "Install OpenAPM via `brew install apm` for lockfiles and SHA-256 content auditing",
                ),
            );
        }

        for &id in &selected {
            let spec = self.specs.get(&id).ok_or_else(|| {
                AppError::Target(format!(
                    "harness `{id}` is not registered in HarnessRegistry"
                ))
            })?;

            let decision = self.route_single_harness(spec, paths, env, request, &mut diagnostics);

            match decision.backend {
                RoutingBackend::Apm => {
                    if let Some(target_name) = &decision.apm_target
                        && target_name != "all"
                    {
                        apm_target_set.insert(target_name.clone());
                    }
                }
                RoutingBackend::Symlink => {
                    symlink_targets.push(id);
                }
                RoutingBackend::Skipped => {}
            }

            decisions.insert(id, decision);
        }

        Ok(ResolvedTargets {
            detected,
            selected,
            decisions,
            apm_targets: apm_target_set.into_iter().collect(),
            symlink_targets,
            diagnostics: diagnostics.into_iter().collect(),
        })
    }

    fn known_target_names(&self) -> Vec<&'static str> {
        self.specs.keys().map(|id| id.as_str()).collect()
    }

    fn select_harnesses(
        &self,
        detected: &BTreeSet<HarnessId>,
        request: &TargetResolveRequest,
    ) -> Result<BTreeSet<HarnessId>, AppError> {
        let mut selected = BTreeSet::new();

        if !request.requested_targets.is_empty() {
            for entry in &request.requested_targets {
                let parts: Vec<&str> = entry.split(',').collect();
                for part in parts {
                    let token = part.trim();
                    if token.is_empty() {
                        return Err(AppError::Usage(format!(
                            "empty target entry in `{entry}`; known targets: {}",
                            self.known_target_names().join(", ")
                        )));
                    }
                    let lower = token.to_ascii_lowercase();
                    if lower == "all" {
                        return Err(AppError::Usage(
                            "bare target `all` is not allowed (it omits explicit-only targets such as `hermes` and creates unused agent dotdirs); use `--all-detected` or pass explicit target names".to_owned(),
                        ));
                    }
                    if lower == "detected" {
                        insert_auto_detected(&mut selected, detected, request.antigravity_ide);
                        continue;
                    }
                    let id = self.resolve_alias(token)?;
                    selected.insert(id);
                }
            }

            if request.all_detected {
                insert_auto_detected(&mut selected, detected, request.antigravity_ide);
            }
            if request.antigravity_ide {
                selected.insert(HarnessId::AntigravityIde);
            }
            if selected.is_empty() {
                selected.insert(HarnessId::AgentSkills);
            }
            return Ok(selected);
        }

        // Empty `requested_targets`: default auto-detection (and `--all-detected`).
        insert_auto_detected(&mut selected, detected, request.antigravity_ide);
        if request.antigravity_ide {
            selected.insert(HarnessId::AntigravityIde);
        }
        if selected.is_empty() {
            selected.insert(HarnessId::AgentSkills);
        }
        Ok(selected)
    }

    fn route_single_harness(
        &self,
        spec: &HarnessSpec,
        paths: &AppPaths,
        env: &dyn EnvLookup,
        request: &TargetResolveRequest,
        diagnostics: &mut BTreeSet<Diagnostic>,
    ) -> RoutingDecision {
        let id = spec.id;
        let destination_dir =
            resolve_destination_dir(spec, paths, env, request.scope, request.legacy_skill_paths);
        let legacy_bypass = request.legacy_skill_paths && id.uses_legacy_symlink_bypass();
        let opencode_custom_path = id == HarnessId::Opencode
            && request.scope == Scope::User
            && Self::opencode_uses_custom_path(paths, env);

        match request.backend {
            BackendChoice::Symlink => {
                let reason = if legacy_bypass {
                    format!(
                        "routed `{id}` via native symlink backend (--backend symlink with --legacy-skill-paths)"
                    )
                } else if opencode_custom_path {
                    "routed `opencode` via native symlink backend (--backend symlink; honoring OPENCODE_SKILLS_DIR / XDG_CONFIG_HOME)".to_owned()
                } else {
                    format!("routed `{id}` via native symlink backend (--backend symlink)")
                };
                RoutingDecision {
                    harness: id,
                    backend: RoutingBackend::Symlink,
                    apm_target: None,
                    destination_dir,
                    reason,
                }
            }
            BackendChoice::Apm => {
                if legacy_bypass {
                    diagnostics.insert(legacy_bypass_diagnostic(id, &destination_dir));
                    return RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Symlink,
                        apm_target: None,
                        destination_dir,
                        reason: legacy_bypass_reason(id),
                    };
                }

                if opencode_custom_path {
                    diagnostics.insert(opencode_custom_path_diagnostic(
                        paths,
                        env,
                        &destination_dir,
                    ));
                    return RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Symlink,
                        apm_target: None,
                        destination_dir,
                        reason: opencode_custom_path_reason(paths, env),
                    };
                }

                match &spec.apm_target {
                    Some(target_name) => RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Apm,
                        apm_target: Some(target_name.clone()),
                        destination_dir,
                        reason: format!("routed `{id}` via OpenAPM target `{target_name}`"),
                    },
                    None if request.allow_symlink_fallback => {
                        diagnostics.insert(
                            Diagnostic::info(
                                DiagnosticCode::ApmTargetDrift,
                                format!(
                                    "OpenAPM has no native target for `{id}`; using native symlink backend (--allow-symlink-fallback)"
                                ),
                            )
                            .with_target(id.as_str())
                            .with_path(destination_dir.clone()),
                        );
                        RoutingDecision {
                            harness: id,
                            backend: RoutingBackend::Symlink,
                            apm_target: None,
                            destination_dir,
                            reason: format!(
                                "OpenAPM has no native target for `{id}`; routed via native symlink backend (--allow-symlink-fallback)"
                            ),
                        }
                    }
                    None => {
                        diagnostics.insert(
                            Diagnostic::warning(
                                DiagnosticCode::ApmTargetDrift,
                                format!(
                                    "skipped `{id}` under `--backend apm`: OpenAPM has no native target for this harness"
                                ),
                            )
                            .with_target(id.as_str())
                            .with_path(destination_dir.clone())
                            .with_hint(
                                "Pass --allow-symlink-fallback or --backend auto to manage this harness via native symlinks",
                            ),
                        );
                        RoutingDecision {
                            harness: id,
                            backend: RoutingBackend::Skipped,
                            apm_target: None,
                            destination_dir,
                            reason: format!(
                                "skipped `{id}` under `--backend apm` (OpenAPM has no native target; pass --allow-symlink-fallback to route via symlinks)"
                            ),
                        }
                    }
                }
            }
            BackendChoice::Auto => {
                if !request.apm_available {
                    let reason = if spec.apm_target.is_none() {
                        format!("routed symlink-only harness `{id}` via native symlink backend")
                    } else if legacy_bypass {
                        format!(
                            "routed `{id}` via native symlink backend (--legacy-skill-paths; OpenAPM unavailable)"
                        )
                    } else if opencode_custom_path {
                        "routed `opencode` via native symlink backend (custom OpenCode path; OpenAPM unavailable)".to_owned()
                    } else {
                        format!("routed `{id}` via native symlink backend (OpenAPM unavailable)")
                    };
                    return RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Symlink,
                        apm_target: None,
                        destination_dir,
                        reason,
                    };
                }

                if legacy_bypass {
                    diagnostics.insert(legacy_bypass_diagnostic(id, &destination_dir));
                    return RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Symlink,
                        apm_target: None,
                        destination_dir,
                        reason: legacy_bypass_reason(id),
                    };
                }

                if opencode_custom_path {
                    diagnostics.insert(opencode_custom_path_diagnostic(
                        paths,
                        env,
                        &destination_dir,
                    ));
                    return RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Symlink,
                        apm_target: None,
                        destination_dir,
                        reason: opencode_custom_path_reason(paths, env),
                    };
                }

                match &spec.apm_target {
                    Some(target_name) => RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Apm,
                        apm_target: Some(target_name.clone()),
                        destination_dir,
                        reason: format!("routed `{id}` via OpenAPM target `{target_name}`"),
                    },
                    None => RoutingDecision {
                        harness: id,
                        backend: RoutingBackend::Symlink,
                        apm_target: None,
                        destination_dir,
                        reason: format!(
                            "routed symlink-only harness `{id}` via native symlink backend (OpenAPM has no native target)"
                        ),
                    },
                }
            }
        }
    }
}

fn insert_auto_detected(
    selected: &mut BTreeSet<HarnessId>,
    detected: &BTreeSet<HarnessId>,
    include_antigravity_ide: bool,
) {
    for &id in detected {
        if id == HarnessId::AntigravityIde && !include_antigravity_ide {
            continue;
        }
        selected.insert(id);
    }
}

fn legacy_bypass_reason(id: HarnessId) -> String {
    format!(
        "bypassed OpenAPM for `{id}` under --legacy-skill-paths (OpenAPM rejects --legacy-skill-paths on uninstall and fails `apm audit --ci`); routed via native symlink backend"
    )
}

fn legacy_bypass_diagnostic(id: HarnessId, destination_dir: &Path) -> Diagnostic {
    Diagnostic::info(
        DiagnosticCode::LegacyPathBypass,
        format!(
            "routed `{id}` via native symlink backend instead of OpenAPM for --legacy-skill-paths"
        ),
    )
    .with_target(id.as_str())
    .with_path(destination_dir.to_path_buf())
    .with_hint(
        "Excluded from apm.yml `targets:` so `apm uninstall` and `apm audit --ci` remain clean",
    )
}

fn opencode_custom_path_reason(paths: &AppPaths, env: &dyn EnvLookup) -> String {
    let has_override = paths.opencode_skills_dir_override.is_some()
        || non_empty_env_path(env, "OPENCODE_SKILLS_DIR").is_some();
    if has_override {
        "bypassed OpenAPM for `opencode` because OPENCODE_SKILLS_DIR is set (OpenAPM hardcodes ~/.config/opencode/skills); routed via native symlink backend".to_owned()
    } else {
        "bypassed OpenAPM for `opencode` because XDG_CONFIG_HOME differs from $HOME/.config (OpenAPM hardcodes ~/.config/opencode/skills); routed via native symlink backend".to_owned()
    }
}

fn opencode_custom_path_diagnostic(
    paths: &AppPaths,
    env: &dyn EnvLookup,
    destination_dir: &Path,
) -> Diagnostic {
    Diagnostic::info(
        DiagnosticCode::ApmTargetDrift,
        opencode_custom_path_reason(paths, env),
    )
    .with_target(HarnessId::Opencode.as_str())
    .with_path(destination_dir.to_path_buf())
    .with_hint(
        "OpenAPM hardcodes ~/.config/opencode/skills; managing `opencode` via native symlinks honors OPENCODE_SKILLS_DIR and XDG_CONFIG_HOME",
    )
}

fn resolve_destination_dir(
    spec: &HarnessSpec,
    paths: &AppPaths,
    env: &dyn EnvLookup,
    scope: Scope,
    legacy_skill_paths: bool,
) -> PathBuf {
    match scope {
        Scope::User => match spec.id {
            HarnessId::Opencode => {
                if let Some(dir) = &paths.opencode_skills_dir_override {
                    dir.clone()
                } else if let Some(dir) = non_empty_env_path(env, "OPENCODE_SKILLS_DIR") {
                    dir
                } else {
                    paths.xdg_config_home.join("opencode").join("skills")
                }
            }
            HarnessId::Kimi => {
                if let Some(dir) = non_empty_env_path(env, "KIMI_CODE_HOME") {
                    dir.join("skills")
                } else {
                    paths.home.join(&spec.user_skills_rel)
                }
            }
            HarnessId::Qwen => {
                if let Some(dir) = non_empty_env_path(env, "QWEN_HOME") {
                    dir.join("skills")
                } else {
                    paths.home.join(&spec.user_skills_rel)
                }
            }
            _ => {
                if legacy_skill_paths && let Some(legacy_rel) = &spec.legacy_user_skills_rel {
                    paths.home.join(legacy_rel)
                } else {
                    paths.home.join(&spec.user_skills_rel)
                }
            }
        },
        Scope::Project => {
            if spec.id == HarnessId::Codex && legacy_skill_paths {
                paths.project_dir.join(".codex/skills")
            } else {
                paths.project_dir.join(&spec.project_skills_rel)
            }
        }
    }
}

fn non_empty_env_path(env: &dyn EnvLookup, key: &str) -> Option<PathBuf> {
    env.get_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn find_executable_on_path(binary: &str, path_dirs: &[PathBuf]) -> bool {
    path_dirs
        .iter()
        .any(|dir| is_executable_file(&dir.join(binary)))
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
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn has_dedicated_config_root(spec: &HarnessSpec, paths: &AppPaths, env: &dyn EnvLookup) -> bool {
    match spec.id {
        HarnessId::AgentSkills => {
            // NEVER infer any harness from shared `~/.agents/`.
            false
        }
        HarnessId::Codex => {
            let root =
                non_empty_env_path(env, "CODEX_HOME").unwrap_or_else(|| paths.home.join(".codex"));
            root.exists()
        }
        HarnessId::Copilot => {
            let root = non_empty_env_path(env, "COPILOT_HOME")
                .unwrap_or_else(|| paths.home.join(".copilot"));
            root.exists()
        }
        HarnessId::Gemini => {
            // Do NOT mistake bare `~/.gemini` or `~/.gemini/antigravity-cli` / `~/.gemini/config`
            // for Gemini CLI; require Gemini CLI-specific markers matching install-agent-skills.sh.
            if non_empty_env_path(env, "GEMINI_SKILLS_DIR").is_some_and(|dir| dir.is_dir()) {
                return true;
            }
            let gemini_home = non_empty_env_path(env, "GEMINI_HOME")
                .unwrap_or_else(|| paths.home.join(".gemini"));
            gemini_home.join("settings.json").is_file()
                || gemini_home.join("extensions").is_dir()
                || gemini_home.join("skills").is_dir()
        }
        HarnessId::Opencode => {
            if paths
                .opencode_skills_dir_override
                .as_ref()
                .is_some_and(|dir| dir.exists())
                || non_empty_env_path(env, "OPENCODE_SKILLS_DIR").is_some_and(|dir| dir.exists())
            {
                return true;
            }
            paths.xdg_config_home.join("opencode").exists()
        }
        HarnessId::Antigravity => {
            if non_empty_env_path(env, "AGY_SKILLS_DIR").is_some_and(|dir| dir.exists()) {
                return true;
            }
            spec.config_roots_rel
                .iter()
                .any(|rel| paths.home.join(rel).exists())
        }
        HarnessId::GrokBuild => {
            let root =
                non_empty_env_path(env, "GROK_HOME").unwrap_or_else(|| paths.home.join(".grok"));
            root.exists()
        }
        HarnessId::Kimi => {
            if let Some(root) = non_empty_env_path(env, "KIMI_CODE_HOME") {
                return root.exists();
            }
            spec.config_roots_rel
                .iter()
                .any(|rel| paths.home.join(rel).exists())
        }
        HarnessId::Qwen => {
            let root =
                non_empty_env_path(env, "QWEN_HOME").unwrap_or_else(|| paths.home.join(".qwen"));
            root.exists()
        }
        _ => spec
            .config_roots_rel
            .iter()
            .any(|rel| paths.home.join(rel).exists()),
    }
}

fn builtin_specs() -> [HarnessSpec; 16] {
    [
        HarnessSpec {
            id: HarnessId::AgentSkills,
            display_name: "Agent Skills (shared)".to_owned(),
            aliases: vec![
                "agents".to_owned(),
                "shared".to_owned(),
                "universal".to_owned(),
            ],
            apm_target: Some("agent-skills".to_owned()),
            apm_explicit_only: true,
            uses_shared_agents_dir: true,
            user_skills_rel: PathBuf::from(".agents/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".agents/skills"),
            cli_binaries: Vec::new(),
            config_roots_rel: Vec::new(),
        },
        HarnessSpec {
            id: HarnessId::Claude,
            display_name: "Claude Code".to_owned(),
            aliases: vec![
                "claude-code".to_owned(),
                "claude_code".to_owned(),
                "cc".to_owned(),
            ],
            apm_target: Some("claude".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".claude/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".claude/skills"),
            cli_binaries: vec!["claude".to_owned()],
            config_roots_rel: vec![PathBuf::from(".claude")],
        },
        HarnessSpec {
            id: HarnessId::Codex,
            display_name: "OpenAI Codex".to_owned(),
            aliases: vec![
                "openai-codex".to_owned(),
                "codex-cli".to_owned(),
                "cod".to_owned(),
            ],
            apm_target: Some("codex".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: true,
            user_skills_rel: PathBuf::from(".agents/skills"),
            legacy_user_skills_rel: Some(PathBuf::from(".codex/skills")),
            project_skills_rel: PathBuf::from(".agents/skills"),
            cli_binaries: vec!["codex".to_owned()],
            config_roots_rel: vec![PathBuf::from(".codex")],
        },
        HarnessSpec {
            id: HarnessId::Copilot,
            display_name: "GitHub Copilot".to_owned(),
            aliases: vec![
                "github-copilot".to_owned(),
                "gh-copilot".to_owned(),
                "cop".to_owned(),
            ],
            apm_target: Some("copilot".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: true,
            user_skills_rel: PathBuf::from(".agents/skills"),
            legacy_user_skills_rel: Some(PathBuf::from(".copilot/skills")),
            project_skills_rel: PathBuf::from(".github/skills"),
            cli_binaries: vec!["copilot".to_owned()],
            config_roots_rel: vec![PathBuf::from(".copilot")],
        },
        HarnessSpec {
            id: HarnessId::Cursor,
            display_name: "Cursor".to_owned(),
            aliases: vec!["cursor-cli".to_owned()],
            apm_target: Some("cursor".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: true,
            user_skills_rel: PathBuf::from(".agents/skills"),
            legacy_user_skills_rel: Some(PathBuf::from(".cursor/skills")),
            project_skills_rel: PathBuf::from(".cursor/skills"),
            cli_binaries: vec!["cursor".to_owned(), "cursor-agent".to_owned()],
            config_roots_rel: vec![PathBuf::from(".cursor")],
        },
        HarnessSpec {
            id: HarnessId::Gemini,
            display_name: "Gemini CLI".to_owned(),
            aliases: vec!["gemini-cli".to_owned()],
            apm_target: Some("gemini".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: true,
            user_skills_rel: PathBuf::from(".agents/skills"),
            legacy_user_skills_rel: Some(PathBuf::from(".gemini/skills")),
            project_skills_rel: PathBuf::from(".gemini/skills"),
            cli_binaries: vec!["gemini".to_owned()],
            config_roots_rel: vec![
                PathBuf::from(".gemini/settings.json"),
                PathBuf::from(".gemini/extensions"),
                PathBuf::from(".gemini/skills"),
            ],
        },
        HarnessSpec {
            id: HarnessId::Windsurf,
            display_name: "Windsurf".to_owned(),
            aliases: vec!["codeium".to_owned()],
            apm_target: Some("windsurf".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: true,
            user_skills_rel: PathBuf::from(".agents/skills"),
            legacy_user_skills_rel: Some(PathBuf::from(".codeium/windsurf/skills")),
            project_skills_rel: PathBuf::from(".windsurf/skills"),
            cli_binaries: vec!["windsurf".to_owned()],
            config_roots_rel: vec![PathBuf::from(".codeium/windsurf")],
        },
        HarnessSpec {
            id: HarnessId::Vscode,
            display_name: "VS Code".to_owned(),
            aliases: vec!["vs-code".to_owned(), "code".to_owned()],
            apm_target: Some("vscode".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: true,
            user_skills_rel: PathBuf::from(".agents/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".github/skills"),
            cli_binaries: vec!["code".to_owned()],
            config_roots_rel: vec![PathBuf::from(".vscode")],
        },
        HarnessSpec {
            id: HarnessId::Opencode,
            display_name: "OpenCode".to_owned(),
            aliases: vec!["open-code".to_owned()],
            apm_target: Some("opencode".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".config/opencode/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".opencode/skills"),
            cli_binaries: vec!["opencode".to_owned()],
            config_roots_rel: vec![PathBuf::from(".config/opencode")],
        },
        HarnessSpec {
            id: HarnessId::Antigravity,
            display_name: "Google Antigravity CLI".to_owned(),
            aliases: vec!["agy".to_owned(), "antigravity-cli".to_owned()],
            apm_target: None,
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".gemini/antigravity-cli/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".agents/skills"),
            cli_binaries: vec!["agy".to_owned()],
            config_roots_rel: vec![PathBuf::from(".gemini/antigravity-cli")],
        },
        HarnessSpec {
            id: HarnessId::AntigravityIde,
            display_name: "Google Antigravity IDE".to_owned(),
            aliases: vec!["agy-ide".to_owned()],
            apm_target: None,
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".gemini/config/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".agents/skills"),
            cli_binaries: Vec::new(),
            config_roots_rel: vec![PathBuf::from(".gemini/config")],
        },
        HarnessSpec {
            id: HarnessId::Kiro,
            display_name: "Kiro".to_owned(),
            aliases: vec!["kiro-cli".to_owned()],
            apm_target: Some("kiro".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".kiro/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".kiro/skills"),
            cli_binaries: vec!["kiro".to_owned(), "kiro-cli".to_owned()],
            config_roots_rel: vec![PathBuf::from(".kiro")],
        },
        HarnessSpec {
            id: HarnessId::GrokBuild,
            display_name: "Grok CLI".to_owned(),
            aliases: vec!["grok".to_owned()],
            apm_target: Some("grok-build".to_owned()),
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".grok/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".grok/skills"),
            cli_binaries: vec!["grok".to_owned()],
            config_roots_rel: vec![PathBuf::from(".grok")],
        },
        HarnessSpec {
            id: HarnessId::Hermes,
            display_name: "Hermes".to_owned(),
            aliases: vec!["hermes-cli".to_owned()],
            apm_target: Some("hermes".to_owned()),
            apm_explicit_only: true,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".hermes/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".hermes/skills"),
            cli_binaries: vec!["hermes".to_owned()],
            config_roots_rel: vec![PathBuf::from(".hermes")],
        },
        HarnessSpec {
            id: HarnessId::Kimi,
            display_name: "Moonshot Kimi Code".to_owned(),
            aliases: vec!["kimi-cli".to_owned(), "kimi-code".to_owned()],
            apm_target: None,
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".kimi-code/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".agents/skills"),
            cli_binaries: vec!["kimi".to_owned()],
            config_roots_rel: vec![PathBuf::from(".kimi-code"), PathBuf::from(".kimi")],
        },
        HarnessSpec {
            id: HarnessId::Qwen,
            display_name: "Qwen Code".to_owned(),
            aliases: vec!["qwen-code".to_owned()],
            apm_target: None,
            apm_explicit_only: false,
            uses_shared_agents_dir: false,
            user_skills_rel: PathBuf::from(".qwen/skills"),
            legacy_user_skills_rel: None,
            project_skills_rel: PathBuf::from(".qwen/skills"),
            cli_binaries: vec!["qwen".to_owned()],
            config_roots_rel: vec![PathBuf::from(".qwen")],
        },
    ]
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::TempDir;

    use crate::error::{ExitCode, Severity};
    use crate::paths::MapEnv;

    use super::*;

    fn test_paths(
        tmp: &TempDir,
        env: &MapEnv,
        project_dir: Option<&Path>,
    ) -> Result<AppPaths, Box<dyn std::error::Error>> {
        let brew = tmp.path().join("brew");
        let resolved = AppPaths::resolve_with(
            Some(&brew),
            project_dir,
            tmp.path(),
            None,
            env,
            || None,
            &[],
        )?;
        Ok(resolved)
    }

    fn make_executable(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, b"#!/bin/sh\nexit 0\n")?;
        #[cfg(unix)]
        {
            let mut perms = fs::metadata(path)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms)?;
        }
        Ok(())
    }

    #[test]
    fn builtin_registry_contains_all_16_harnesses_with_disjoint_aliases_and_valid_apm_metadata()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = HarnessRegistry::builtin();
        assert_eq!(registry.specs().len(), 16);
        assert_eq!(HarnessId::ALL.len(), 16);

        let mut seen_tokens = BTreeSet::new();
        for id in HarnessId::ALL {
            let spec = registry
                .get(id)
                .ok_or_else(|| format!("missing spec for {id}"))?;
            assert_eq!(spec.id, id);
            assert_eq!(spec.apm_target.as_deref(), id.apm_target_name());
            assert_ne!(spec.apm_target.as_deref(), Some("all"));
            assert!(
                seen_tokens.insert(id.as_str().to_owned()),
                "duplicate canonical token {}",
                id.as_str()
            );

            assert_eq!(registry.resolve_alias(id.as_str())?, id);
            assert_eq!(
                registry.resolve_alias(&format!("  {}  ", id.as_str().to_ascii_uppercase()))?,
                id
            );

            for alias in &spec.aliases {
                let norm = alias.to_ascii_lowercase().replace('_', "-");
                // Allow `claude_code` and `claude-code` to map to the same harness.
                if alias == "claude_code" {
                    assert_eq!(registry.resolve_alias(alias)?, HarnessId::Claude);
                    continue;
                }
                assert!(
                    seen_tokens.insert(norm.clone()),
                    "duplicate alias `{alias}` (normalized `{norm}`) across harnesses"
                );
                assert_eq!(registry.resolve_alias(alias)?, id);
                assert_eq!(
                    registry.resolve_alias(&format!("  {} ", alias.to_ascii_uppercase()))?,
                    id
                );
            }
        }

        // Verify explicit-only and symlink-only metadata invariants.
        let hermes = registry.get(HarnessId::Hermes).ok_or("missing hermes")?;
        assert!(hermes.apm_explicit_only);
        assert_eq!(hermes.apm_target.as_deref(), Some("hermes"));

        let agy = registry
            .get(HarnessId::Antigravity)
            .ok_or("missing antigravity")?;
        assert!(!agy.apm_explicit_only);
        assert_eq!(agy.apm_target, None);
        assert_eq!(
            agy.user_skills_rel,
            PathBuf::from(".gemini/antigravity-cli/skills")
        );

        let agy_ide = registry
            .get(HarnessId::AntigravityIde)
            .ok_or("missing antigravity-ide")?;
        assert_eq!(agy_ide.apm_target, None);
        assert_eq!(
            agy_ide.user_skills_rel,
            PathBuf::from(".gemini/config/skills")
        );

        let kimi = registry.get(HarnessId::Kimi).ok_or("missing kimi")?;
        assert_eq!(kimi.apm_target, None);
        assert_eq!(kimi.user_skills_rel, PathBuf::from(".kimi-code/skills"));

        let qwen = registry.get(HarnessId::Qwen).ok_or("missing qwen")?;
        assert_eq!(qwen.apm_target, None);
        assert_eq!(qwen.user_skills_rel, PathBuf::from(".qwen/skills"));

        let vscode = registry.get(HarnessId::Vscode).ok_or("missing vscode")?;
        assert!(vscode.uses_shared_agents_dir);
        assert_eq!(vscode.user_skills_rel, PathBuf::from(".agents/skills"));
        assert_eq!(vscode.project_skills_rel, PathBuf::from(".github/skills"));

        Ok(())
    }

    #[test]
    fn alias_normalization_handles_variants_and_rejects_unknown_with_exit_two()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = HarnessRegistry::builtin();

        assert_eq!(registry.resolve_alias("claude-code")?, HarnessId::Claude);
        assert_eq!(registry.resolve_alias("  CC \n")?, HarnessId::Claude);
        assert_eq!(registry.resolve_alias("claude_code")?, HarnessId::Claude);
        assert_eq!(registry.resolve_alias("openai-codex")?, HarnessId::Codex);
        assert_eq!(registry.resolve_alias("gh-copilot")?, HarnessId::Copilot);
        assert_eq!(registry.resolve_alias("AGY")?, HarnessId::Antigravity);
        assert_eq!(
            registry.resolve_alias("agy-ide")?,
            HarnessId::AntigravityIde
        );
        assert_eq!(registry.resolve_alias("grok")?, HarnessId::GrokBuild);
        assert_eq!(registry.resolve_alias("kimi-code")?, HarnessId::Kimi);
        assert_eq!(registry.resolve_alias("qwen-code")?, HarnessId::Qwen);
        assert_eq!(registry.resolve_alias("universal")?, HarnessId::AgentSkills);

        for invalid in ["unknown-agent", "", "   ", "all"] {
            let err = match registry.resolve_alias(invalid) {
                Ok(id) => return Err(format!("expected error for `{invalid}`, got {id}").into()),
                Err(err) => err,
            };
            assert!(matches!(err, AppError::Usage(_)));
            assert_eq!(err.exit_code(), ExitCode::UsageOrBlocked);
            assert_eq!(err.exit_code().code(), 2);
            assert!(err.to_string().contains("claude"));
            assert!(err.to_string().contains("grok-build"));
        }

        Ok(())
    }

    #[test]
    fn shared_agents_dir_alone_never_detects_any_harness() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join(".agents/skills/demo-skill"))?;
        fs::write(home.join(".agents/skills/demo-skill/SKILL.md"), "# Demo\n")?;

        let env = MapEnv::new().with("HOME", &home).with("PATH", "");
        let paths = test_paths(&tmp, &env, None)?;
        let registry = HarnessRegistry::builtin();

        let detected = registry.detect_installed(&paths, &env)?;
        assert!(
            detected.is_empty(),
            "shared ~/.agents/skills must detect nothing, got {detected:?}"
        );

        // With 0 detected harnesses and no explicit targets, auto-selection falls back to AgentSkills.
        let resolved = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert!(resolved.detected.is_empty());
        assert_eq!(resolved.selected, BTreeSet::from([HarnessId::AgentSkills]));
        assert_eq!(resolved.apm_targets, vec!["agent-skills".to_owned()]);
        Ok(())
    }

    #[test]
    fn detect_installed_probes_executable_files_on_path_and_ignores_dirs_and_non_execs()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let bin_dir = tmp.path().join("bin");
        let extra_bin_dir = tmp.path().join("extra-bin");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&bin_dir)?;
        fs::create_dir_all(&extra_bin_dir)?;

        // Real executable binary.
        make_executable(&bin_dir.join("claude"))?;
        // Symlinked executable binary (Homebrew pattern).
        let cellar_bin = tmp.path().join("cellar/agy");
        make_executable(&cellar_bin)?;
        #[cfg(unix)]
        symlink(&cellar_bin, bin_dir.join("agy"))?;
        #[cfg(not(unix))]
        make_executable(&bin_dir.join("agy"))?;
        // Second PATH directory binary (`cursor-agent` alias binary).
        make_executable(&extra_bin_dir.join("cursor-agent"))?;

        // Directory with matching name -> MUST NOT be detected as executable!
        fs::create_dir_all(bin_dir.join("codex"))?;

        // Non-executable regular file -> MUST NOT be detected on Unix!
        let non_exec = bin_dir.join("gemini");
        fs::write(&non_exec, b"not executable")?;
        #[cfg(unix)]
        {
            let mut perms = fs::metadata(&non_exec)?.permissions();
            perms.set_mode(0o644);
            fs::set_permissions(&non_exec, perms)?;
        }

        // Dangling symlink -> MUST NOT be detected!
        #[cfg(unix)]
        symlink(tmp.path().join("does-not-exist"), bin_dir.join("grok"))?;

        let joined_path = env::join_paths([&bin_dir, &extra_bin_dir])?;
        let env = MapEnv::new().with("HOME", &home).with("PATH", joined_path);
        let paths = test_paths(&tmp, &env, None)?;
        let registry = HarnessRegistry::builtin();

        let detected = registry.detect_installed(&paths, &env)?;
        let expected =
            BTreeSet::from([HarnessId::Claude, HarnessId::Cursor, HarnessId::Antigravity]);
        assert_eq!(detected, expected);
        assert!(!detected.contains(&HarnessId::Codex));
        assert!(!detected.contains(&HarnessId::GrokBuild));
        #[cfg(unix)]
        assert!(!detected.contains(&HarnessId::Gemini));

        Ok(())
    }

    #[test]
    fn gemini_and_antigravity_config_roots_do_not_cross_contaminate()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join(".gemini/antigravity-cli"))?;

        let env = MapEnv::new().with("HOME", &home).with("PATH", "");
        let paths = test_paths(&tmp, &env, None)?;
        let registry = HarnessRegistry::builtin();

        // Only `~/.gemini/antigravity-cli` exists -> Antigravity ONLY, NOT Gemini or AntigravityIde.
        let d1 = registry.detect_installed(&paths, &env)?;
        assert_eq!(d1, BTreeSet::from([HarnessId::Antigravity]));

        // Adding `~/.gemini/config` detects AntigravityIde too, still NOT Gemini CLI.
        fs::create_dir_all(home.join(".gemini/config"))?;
        let d2 = registry.detect_installed(&paths, &env)?;
        assert_eq!(
            d2,
            BTreeSet::from([HarnessId::Antigravity, HarnessId::AntigravityIde])
        );

        // Without `--antigravity-ide`, auto-selection selects only Antigravity (routed via symlink).
        let r_without_flag = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                apm_available: true,
                antigravity_ide: false,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(
            r_without_flag.selected,
            BTreeSet::from([HarnessId::Antigravity])
        );
        assert!(r_without_flag.apm_targets.is_empty());
        assert_eq!(r_without_flag.symlink_targets, vec![HarnessId::Antigravity]);
        let cli_decision = r_without_flag
            .decisions
            .get(&HarnessId::Antigravity)
            .ok_or("missing antigravity decision")?;
        assert_eq!(cli_decision.backend, RoutingBackend::Symlink);
        assert_eq!(
            cli_decision.destination_dir,
            home.join(".gemini/antigravity-cli/skills")
        );

        // With `--antigravity-ide`, both Antigravity CLI and IDE are routed via symlink backend to distinct dirs.
        let r_with_flag = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                apm_available: true,
                antigravity_ide: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(
            r_with_flag.selected,
            BTreeSet::from([HarnessId::Antigravity, HarnessId::AntigravityIde])
        );
        assert!(r_with_flag.apm_targets.is_empty());
        assert_eq!(
            r_with_flag.symlink_targets,
            vec![HarnessId::Antigravity, HarnessId::AntigravityIde]
        );
        let ide_decision = r_with_flag
            .decisions
            .get(&HarnessId::AntigravityIde)
            .ok_or("missing antigravity-ide decision")?;
        assert_eq!(ide_decision.backend, RoutingBackend::Symlink);
        assert_eq!(
            ide_decision.destination_dir,
            home.join(".gemini/config/skills")
        );

        // Adding `~/.gemini/settings.json` detects Gemini CLI cleanly.
        fs::write(home.join(".gemini/settings.json"), "{}\n")?;
        let d3 = registry.detect_installed(&paths, &env)?;
        assert!(d3.contains(&HarnessId::Gemini));
        assert!(d3.contains(&HarnessId::Antigravity));
        assert!(d3.contains(&HarnessId::AntigravityIde));

        Ok(())
    }

    #[test]
    fn legacy_skill_paths_routes_five_legacy_harnesses_to_symlink_and_excludes_from_apm()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        fs::create_dir_all(&home)?;
        let env = MapEnv::new().with("HOME", &home).with("PATH", "");
        let paths = test_paths(&tmp, &env, None)?;
        let registry = HarnessRegistry::builtin();

        let request = TargetResolveRequest {
            scope: Scope::User,
            backend: BackendChoice::Auto,
            requested_targets: vec![
                "claude,codex,copilot,cursor,gemini,windsurf,hermes,vscode".to_owned(),
            ],
            legacy_skill_paths: true,
            apm_available: true,
            ..TargetResolveRequest::default()
        };

        let resolved = registry.resolve_targets(&paths, &env, &request)?;

        // Only non-legacy-bypass APM targets remain in `apm_targets` (sorted, never "all").
        assert_eq!(
            resolved.apm_targets,
            vec![
                "claude".to_owned(),
                "hermes".to_owned(),
                "vscode".to_owned(),
            ]
        );
        assert!(!resolved.apm_targets.iter().any(|t| t == "all"));

        let expected_legacy = [
            (HarnessId::Codex, ".codex/skills"),
            (HarnessId::Copilot, ".copilot/skills"),
            (HarnessId::Cursor, ".cursor/skills"),
            (HarnessId::Gemini, ".gemini/skills"),
            (HarnessId::Windsurf, ".codeium/windsurf/skills"),
        ];

        assert_eq!(
            resolved.symlink_targets,
            vec![
                HarnessId::Codex,
                HarnessId::Copilot,
                HarnessId::Cursor,
                HarnessId::Gemini,
                HarnessId::Windsurf,
            ]
        );

        for (id, rel) in expected_legacy {
            let decision = resolved
                .decisions
                .get(&id)
                .ok_or_else(|| format!("missing decision for {id}"))?;
            assert_eq!(decision.backend, RoutingBackend::Symlink);
            assert_eq!(decision.apm_target, None);
            assert_eq!(decision.destination_dir, home.join(rel));
            assert!(
                resolved
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagnosticCode::LegacyPathBypass
                        && d.target.as_deref() == Some(id.as_str())),
                "missing LegacyPathBypass diagnostic for {id}"
            );
        }

        // Under `--backend apm`, legacy bypass STILL routes the 5 harnesses via symlinks and excludes them from APM.
        let apm_req = TargetResolveRequest {
            backend: BackendChoice::Apm,
            ..request
        };
        let apm_resolved = registry.resolve_targets(&paths, &env, &apm_req)?;
        assert_eq!(
            apm_resolved.apm_targets,
            vec![
                "claude".to_owned(),
                "hermes".to_owned(),
                "vscode".to_owned(),
            ]
        );
        assert_eq!(apm_resolved.symlink_targets.len(), 5);

        Ok(())
    }

    #[test]
    fn opencode_custom_xdg_and_skills_dir_override_bypass_apm_to_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let custom_xdg = tmp.path().join("xdg-config");
        let custom_skills = tmp.path().join("custom-opencode-skills");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(custom_xdg.join("opencode"))?;

        let registry = HarnessRegistry::builtin();

        // 1. Default XDG (`$HOME/.config`) -> routes through APM.
        let default_env = MapEnv::new().with("HOME", &home).with("PATH", "");
        let default_paths = test_paths(&tmp, &default_env, None)?;
        let default_res = registry.resolve_targets(
            &default_paths,
            &default_env,
            &TargetResolveRequest {
                requested_targets: vec!["opencode".to_owned()],
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(default_res.apm_targets, vec!["opencode".to_owned()]);
        assert!(default_res.symlink_targets.is_empty());
        let default_dec = default_res
            .decisions
            .get(&HarnessId::Opencode)
            .ok_or("missing default opencode decision")?;
        assert_eq!(default_dec.backend, RoutingBackend::Apm);
        assert_eq!(
            default_dec.destination_dir,
            home.join(".config/opencode/skills")
        );

        // 2. Custom `XDG_CONFIG_HOME` != `$HOME/.config` -> bypasses APM, routes to Symlink.
        let xdg_env = MapEnv::new()
            .with("HOME", &home)
            .with("XDG_CONFIG_HOME", &custom_xdg)
            .with("PATH", "");
        let xdg_paths = test_paths(&tmp, &xdg_env, None)?;
        assert!(
            registry
                .detect_installed(&xdg_paths, &xdg_env)?
                .contains(&HarnessId::Opencode)
        );
        let xdg_res = registry.resolve_targets(
            &xdg_paths,
            &xdg_env,
            &TargetResolveRequest {
                requested_targets: vec!["opencode".to_owned()],
                backend: BackendChoice::Auto,
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert!(xdg_res.apm_targets.is_empty());
        assert_eq!(xdg_res.symlink_targets, vec![HarnessId::Opencode]);
        let xdg_dec = xdg_res
            .decisions
            .get(&HarnessId::Opencode)
            .ok_or("missing xdg opencode decision")?;
        assert_eq!(xdg_dec.backend, RoutingBackend::Symlink);
        assert_eq!(xdg_dec.apm_target, None);
        assert_eq!(xdg_dec.destination_dir, custom_xdg.join("opencode/skills"));
        assert!(xdg_dec.reason.contains("XDG_CONFIG_HOME"));
        assert!(
            xdg_res
                .diagnostics
                .iter()
                .any(|d| d.target.as_deref() == Some("opencode"))
        );

        // 3. Explicit `OPENCODE_SKILLS_DIR` (even with default XDG) -> bypasses APM even under `--backend apm`.
        let override_env = MapEnv::new()
            .with("HOME", &home)
            .with("OPENCODE_SKILLS_DIR", &custom_skills)
            .with("PATH", "");
        let override_paths = test_paths(&tmp, &override_env, None)?;
        let override_res = registry.resolve_targets(
            &override_paths,
            &override_env,
            &TargetResolveRequest {
                requested_targets: vec!["opencode".to_owned()],
                backend: BackendChoice::Apm,
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert!(override_res.apm_targets.is_empty());
        assert_eq!(override_res.symlink_targets, vec![HarnessId::Opencode]);
        let override_dec = override_res
            .decisions
            .get(&HarnessId::Opencode)
            .ok_or("missing override opencode decision")?;
        assert_eq!(override_dec.backend, RoutingBackend::Symlink);
        assert_eq!(override_dec.destination_dir, custom_skills);
        assert!(override_dec.reason.contains("OPENCODE_SKILLS_DIR"));

        Ok(())
    }

    #[test]
    fn symlink_only_harnesses_including_antigravity_route_correctly()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let kimi_home = tmp.path().join("custom-kimi");
        fs::create_dir_all(&home)?;

        let env = MapEnv::new()
            .with("HOME", &home)
            .with("KIMI_CODE_HOME", &kimi_home)
            .with("PATH", "");
        let paths = test_paths(&tmp, &env, None)?;
        let registry = HarnessRegistry::builtin();

        // Auto mode with APM available: hermes/grok-build -> APM; antigravity/antigravity-ide/kimi/qwen -> Symlink.
        let auto_res = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                backend: BackendChoice::Auto,
                requested_targets: vec!["agy,kimi,qwen,agy-ide,grok,hermes".to_owned()],
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(
            auto_res.apm_targets,
            vec!["grok-build".to_owned(), "hermes".to_owned()]
        );
        assert!(!auto_res.apm_targets.iter().any(|t| t == "all"));
        assert_eq!(
            auto_res.symlink_targets,
            vec![
                HarnessId::Antigravity,
                HarnessId::AntigravityIde,
                HarnessId::Kimi,
                HarnessId::Qwen,
            ]
        );
        assert_eq!(
            auto_res
                .decisions
                .get(&HarnessId::Antigravity)
                .ok_or("missing antigravity")?
                .destination_dir,
            home.join(".gemini/antigravity-cli/skills")
        );
        assert_eq!(
            auto_res
                .decisions
                .get(&HarnessId::Kimi)
                .ok_or("missing kimi")?
                .destination_dir,
            kimi_home.join("skills")
        );
        assert_eq!(
            auto_res
                .decisions
                .get(&HarnessId::Qwen)
                .ok_or("missing qwen")?
                .destination_dir,
            home.join(".qwen/skills")
        );

        // BackendChoice::Apm without allow_symlink_fallback -> symlink-only harnesses are Skipped with Warning.
        let apm_strict_res = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                backend: BackendChoice::Apm,
                requested_targets: vec!["hermes,agy,kimi,qwen,agy-ide".to_owned()],
                allow_symlink_fallback: false,
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(apm_strict_res.apm_targets, vec!["hermes".to_owned()]);
        assert!(apm_strict_res.symlink_targets.is_empty());
        for sym_id in [
            HarnessId::Antigravity,
            HarnessId::AntigravityIde,
            HarnessId::Kimi,
            HarnessId::Qwen,
        ] {
            let dec = apm_strict_res
                .decisions
                .get(&sym_id)
                .ok_or_else(|| format!("missing decision for {sym_id}"))?;
            assert_eq!(dec.backend, RoutingBackend::Skipped);
            assert!(apm_strict_res.diagnostics.iter().any(|d| {
                d.severity == Severity::Warning
                    && d.code == DiagnosticCode::ApmTargetDrift
                    && d.target.as_deref() == Some(sym_id.as_str())
            }));
        }

        // BackendChoice::Apm WITH allow_symlink_fallback -> symlink-only harnesses route to Symlink.
        let apm_fallback_res = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                backend: BackendChoice::Apm,
                requested_targets: vec!["hermes,agy,kimi,qwen,agy-ide".to_owned()],
                allow_symlink_fallback: true,
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(apm_fallback_res.apm_targets, vec!["hermes".to_owned()]);
        assert_eq!(
            apm_fallback_res.symlink_targets,
            vec![
                HarnessId::Antigravity,
                HarnessId::AntigravityIde,
                HarnessId::Kimi,
                HarnessId::Qwen,
            ]
        );

        Ok(())
    }

    #[test]
    fn auto_falls_back_to_symlink_when_apm_unavailable_while_apm_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        fs::create_dir_all(&home)?;
        let env = MapEnv::new().with("HOME", &home).with("PATH", "");
        let paths = test_paths(&tmp, &env, None)?;
        let registry = HarnessRegistry::builtin();

        // Auto + !apm_available -> falls back to Symlink and emits ApmUnavailable Info diagnostic.
        let auto_res = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                backend: BackendChoice::Auto,
                requested_targets: vec!["claude".to_owned(), "codex".to_owned()],
                apm_available: false,
                ..TargetResolveRequest::default()
            },
        )?;
        assert!(auto_res.apm_targets.is_empty());
        assert_eq!(
            auto_res.symlink_targets,
            vec![HarnessId::Claude, HarnessId::Codex]
        );
        assert!(
            auto_res.diagnostics.iter().any(|d| {
                d.code == DiagnosticCode::ApmUnavailable && d.severity == Severity::Info
            })
        );

        // Symlink + !apm_available -> succeeds with zero ApmUnavailable diagnostics.
        let sym_res = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                backend: BackendChoice::Symlink,
                requested_targets: vec!["claude".to_owned()],
                apm_available: false,
                ..TargetResolveRequest::default()
            },
        )?;
        assert!(sym_res.diagnostics.is_empty());
        assert_eq!(sym_res.symlink_targets, vec![HarnessId::Claude]);

        // Apm + !apm_available -> fails closed with OperationalError + ApmUnavailable Error diagnostic.
        let apm_err = match registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                backend: BackendChoice::Apm,
                requested_targets: vec!["claude".to_owned()],
                apm_available: false,
                ..TargetResolveRequest::default()
            },
        ) {
            Ok(res) => return Err(format!("expected fail-closed error, got {res:?}").into()),
            Err(err) => err,
        };
        assert_eq!(apm_err.exit_code(), ExitCode::OperationalError);
        assert_eq!(apm_err.exit_code().code(), 1);
        assert!(apm_err.diagnostics().iter().any(|d| {
            d.code == DiagnosticCode::ApmUnavailable && d.severity == Severity::Error
        }));

        // Bare `"all"` in requested_targets is rejected with Usage (exit 2).
        let all_err = match registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                requested_targets: vec!["all".to_owned()],
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        ) {
            Ok(res) => return Err(format!("expected bare all error, got {res:?}").into()),
            Err(err) => err,
        };
        assert_eq!(all_err.exit_code(), ExitCode::UsageOrBlocked);
        assert_eq!(all_err.exit_code().code(), 2);

        Ok(())
    }

    #[test]
    fn project_scope_destination_dirs_honor_project_dir_and_legacy_codex()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let project = tmp.path().join("my-repo");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&project)?;

        let env = MapEnv::new()
            .with("HOME", &home)
            .with("XDG_CONFIG_HOME", tmp.path().join("custom-xdg"))
            .with("PATH", "");
        let paths = test_paths(&tmp, &env, Some(&project))?;
        let registry = HarnessRegistry::builtin();

        // Standard project scope (custom user XDG_CONFIG_HOME does NOT bypass project opencode).
        let res = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                scope: Scope::Project,
                backend: BackendChoice::Auto,
                requested_targets: vec!["claude,codex,copilot,opencode,qwen".to_owned()],
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(
            res.decisions
                .get(&HarnessId::Claude)
                .ok_or("missing claude")?
                .destination_dir,
            project.join(".claude/skills")
        );
        assert_eq!(
            res.decisions
                .get(&HarnessId::Codex)
                .ok_or("missing codex")?
                .destination_dir,
            project.join(".agents/skills")
        );
        assert_eq!(
            res.decisions
                .get(&HarnessId::Copilot)
                .ok_or("missing copilot")?
                .destination_dir,
            project.join(".github/skills")
        );
        let opencode_proj = res
            .decisions
            .get(&HarnessId::Opencode)
            .ok_or("missing opencode")?;
        assert_eq!(opencode_proj.backend, RoutingBackend::Apm);
        assert_eq!(
            opencode_proj.destination_dir,
            project.join(".opencode/skills")
        );
        assert_eq!(
            res.decisions
                .get(&HarnessId::Qwen)
                .ok_or("missing qwen")?
                .destination_dir,
            project.join(".qwen/skills")
        );

        // Legacy project scope moves codex to `.codex/skills` via Symlink.
        let legacy_res = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                scope: Scope::Project,
                backend: BackendChoice::Auto,
                requested_targets: vec!["codex".to_owned()],
                legacy_skill_paths: true,
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        let codex_legacy = legacy_res
            .decisions
            .get(&HarnessId::Codex)
            .ok_or("missing legacy codex")?;
        assert_eq!(codex_legacy.backend, RoutingBackend::Symlink);
        assert_eq!(codex_legacy.destination_dir, project.join(".codex/skills"));
        assert!(legacy_res.apm_targets.is_empty());

        Ok(())
    }

    #[test]
    fn detected_token_and_dedicated_config_roots_work_across_env_overrides()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let codex_home = tmp.path().join("codex-custom");
        let kimi_home = tmp.path().join("kimi-custom");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&codex_home)?;
        fs::create_dir_all(&kimi_home)?;
        fs::create_dir_all(home.join(".codeium/windsurf"))?;
        fs::create_dir_all(home.join(".kiro"))?;
        fs::create_dir_all(home.join(".hermes"))?;
        fs::create_dir_all(home.join(".qwen"))?;

        let env = MapEnv::new()
            .with("HOME", &home)
            .with("CODEX_HOME", &codex_home)
            .with("KIMI_CODE_HOME", &kimi_home)
            .with("PATH", "");
        let paths = test_paths(&tmp, &env, None)?;
        let registry = HarnessRegistry::builtin();

        let resolved = registry.resolve_targets(
            &paths,
            &env,
            &TargetResolveRequest {
                requested_targets: vec!["detected".to_owned()],
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert_eq!(
            resolved.detected,
            BTreeSet::from([
                HarnessId::Codex,
                HarnessId::Windsurf,
                HarnessId::Kiro,
                HarnessId::Hermes,
                HarnessId::Kimi,
                HarnessId::Qwen,
            ])
        );
        assert_eq!(resolved.selected, resolved.detected);
        assert_eq!(
            resolved.apm_targets,
            vec![
                "codex".to_owned(),
                "hermes".to_owned(),
                "kiro".to_owned(),
                "windsurf".to_owned(),
            ]
        );
        assert_eq!(
            resolved.symlink_targets,
            vec![HarnessId::Kimi, HarnessId::Qwen]
        );

        // `"detected"` on a clean empty host falls back to AgentSkills.
        let empty_home = tmp.path().join("empty-home");
        fs::create_dir_all(&empty_home)?;
        let empty_env = MapEnv::new().with("HOME", &empty_home).with("PATH", "");
        let empty_paths = test_paths(&tmp, &empty_env, None)?;
        let fallback_res = registry.resolve_targets(
            &empty_paths,
            &empty_env,
            &TargetResolveRequest {
                requested_targets: vec!["detected".to_owned()],
                apm_available: true,
                ..TargetResolveRequest::default()
            },
        )?;
        assert!(fallback_res.detected.is_empty());
        assert_eq!(
            fallback_res.selected,
            BTreeSet::from([HarnessId::AgentSkills])
        );

        Ok(())
    }
}
