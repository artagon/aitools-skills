use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{AppError, Diagnostic};
use crate::paths::AppPaths;

/// Classification of a discovered skill bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BundleKind {
    /// Standard user-facing agent skill bundle (`SKILL.md`).
    Skill,
    /// Generic skill name (e.g. `setup`, `status`, `stats`, `slack`) gated unless `--include-generic`.
    GenericSkill,
    /// Contributor-audience skill (`audience: contributor`), excluded unless `--contributor`.
    ContributorSkill,
}

/// Packaging layout discovered inside a Homebrew formula's `opt/<formula>/share/<formula>/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageFormat {
    /// Native Phase 2 package at `pkgshare/apm/<formula>/apm.yml` + symlink-free `skills/`.
    NativeApm,
    /// Phase 1 `pkgshare/skills/*/SKILL.md` (direct symlink or synthesized cache for `apm`).
    PkgshareSkills,
    /// Legacy pre-migration `pkgshare/apm/apm.yml` without `<formula>` basename subdirectory.
    LegacyApmDir,
}

/// Kind of passive non-skill asset staged alongside skills (read-only discovery only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PassiveAssetKind {
    Hook,
    Plugin,
    Mcp,
    Agent,
    Command,
    Prompt,
    Config,
    Example,
}

/// Passive non-skill asset reported by `list --assets` (never auto-activated).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PassiveAsset {
    pub kind: PassiveAssetKind,
    pub name: String,
    pub path: PathBuf,
    pub opt_in_hint: Option<String>,
}

/// Single skill bundle discovered within an installed tap formula.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SkillBundle {
    pub formula: String,
    pub name: String,
    pub kind: BundleKind,
    /// Stable `opt/`-rooted skill directory (NEVER dereferenced to `Cellar/<version>/`).
    pub source_dir: PathBuf,
    pub skill_md_path: PathBuf,
    pub description: Option<String>,
    /// Optional deterministic SHA-256 digest of the skill tree (lowercase hex).
    pub tree_sha256: Option<String>,
}

/// Installed Homebrew tap formula exposing agent skills and/or passive assets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredFormula {
    pub name: String,
    pub tap: String,
    pub version: String,
    /// Stable `<brew_prefix>/opt/<name>` path (never canonicalized to `Cellar/`).
    pub opt_prefix: PathBuf,
    /// Stable `<brew_prefix>/opt/<name>/share/<name>` path.
    pub pkgshare: PathBuf,
    pub package_format: PackageFormat,
    /// Path to native `pkgshare/apm/<name>` when `package_format == PackageFormat::NativeApm`.
    pub apm_package_dir: Option<PathBuf>,
    pub skills: Vec<SkillBundle>,
    pub passive_assets: Vec<PassiveAsset>,
}

/// Options governing formula and skill discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryOptions {
    pub tap: String,
    pub include_generic: bool,
    pub include_contributor: bool,
    pub include_passive_assets: bool,
    pub compute_hashes: bool,
    pub only_formulae: Vec<String>,
    pub exclude_formulae: Vec<String>,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            tap: crate::config::DEFAULT_TAP.to_owned(),
            include_generic: false,
            include_contributor: false,
            include_passive_assets: false,
            compute_hashes: false,
            only_formulae: Vec::new(),
            exclude_formulae: Vec::new(),
        }
    }
}

/// Complete output of scanning `<brew_prefix>/opt/*/INSTALL_RECEIPT.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub brew_prefix: PathBuf,
    pub tap: String,
    pub formulae: BTreeMap<String, DiscoveredFormula>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Scan `<brew_prefix>/opt/*/INSTALL_RECEIPT.json` for installed formulae from `options.tap`.
///
/// Preserves stable `opt/` paths (never dereferencing to `Cellar/`), validates native
/// `pkgshare/apm/<formula>/` invariants, and collects optional passive assets.
pub fn discover_tap_formulae(
    _paths: &AppPaths,
    _options: &DiscoveryOptions,
) -> Result<DiscoveryResult, AppError> {
    Err(AppError::NotImplemented("discovery::discover_tap_formulae"))
}

/// Validate a native `pkgshare/apm/<formula>/` directory (no `targets:`, no `apm.lock.yaml`,
/// no symlinks, no hooks/plugin manifests).
pub fn validate_apm_package_dir(
    _formula: &str,
    _package_dir: &Path,
) -> Result<Vec<Diagnostic>, AppError> {
    Err(AppError::NotImplemented(
        "discovery::validate_apm_package_dir",
    ))
}

/// Synthesize a clean, symlink-free, skills-only Phase 1 APM package under `cache_root/<formula>/`.
pub fn synthesize_phase1_cache(
    _formula: &DiscoveredFormula,
    _cache_root: &Path,
    _options: &DiscoveryOptions,
) -> Result<PathBuf, AppError> {
    Err(AppError::NotImplemented(
        "discovery::synthesize_phase1_cache",
    ))
}

/// Compute a deterministic SHA-256 hex digest of all files in a skill directory tree.
pub fn hash_skill_tree(_skill_dir: &Path) -> Result<String, AppError> {
    Err(AppError::NotImplemented("discovery::hash_skill_tree"))
}
