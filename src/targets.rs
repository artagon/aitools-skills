use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Diagnostic};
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
            Self::Antigravity => Some("antigravity"),
            Self::Kiro => Some("kiro"),
            Self::GrokBuild => Some("grok-build"),
            Self::Hermes => Some("hermes"),
            Self::AntigravityIde | Self::Kimi | Self::Qwen => None,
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
    /// OpenAPM target name (`None` for symlink-only harnesses such as `kimi`, `qwen`, `antigravity-ide`).
    pub apm_target: Option<String>,
    /// True if `apm --target all` omits this target (e.g. `antigravity`).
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
    /// Construct the built-in harness registry (populated by Wave 1 `T3`).
    #[must_use]
    pub fn builtin() -> Self {
        Self::default()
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

    /// Normalize a user-supplied target name or alias (e.g. `claude-code` -> `HarnessId::Claude`).
    pub fn resolve_alias(&self, _raw: &str) -> Result<HarnessId, AppError> {
        Err(AppError::NotImplemented("targets::resolve_alias"))
    }

    /// Detect installed agent CLIs via executables on `$PATH` or dedicated config roots
    /// (NEVER inferring CLI presence from shared `~/.agents/`).
    pub fn detect_installed(
        &self,
        _paths: &AppPaths,
        _env: &dyn EnvLookup,
    ) -> Result<BTreeSet<HarnessId>, AppError> {
        Err(AppError::NotImplemented("targets::detect_installed"))
    }

    /// Resolve selected harnesses and route each to `Apm`, `Symlink`, or `Skipped`.
    pub fn resolve_targets(
        &self,
        _paths: &AppPaths,
        _env: &dyn EnvLookup,
        _request: &TargetResolveRequest,
    ) -> Result<ResolvedTargets, AppError> {
        Err(AppError::NotImplemented("targets::resolve_targets"))
    }
}
