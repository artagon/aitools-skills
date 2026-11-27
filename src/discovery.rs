use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::error::{AppError, Diagnostic, DiagnosticCode, Severity};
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

/// Generic skill names that collide across tools and are gated unless `--include-generic`.
const GENERIC_SKILL_NAMES: &[&str] = &[
    "setup", "status", "stats", "slack", "config", "doctor", "help", "init", "test", "build",
    "lint", "debug", "review",
];

/// Passive asset directories under `pkgshare/`, in deterministic kind order.
const PASSIVE_ASSET_DIRS: &[(&str, PassiveAssetKind)] = &[
    ("hooks", PassiveAssetKind::Hook),
    ("plugins", PassiveAssetKind::Plugin),
    ("mcp", PassiveAssetKind::Mcp),
    ("agents", PassiveAssetKind::Agent),
    ("commands", PassiveAssetKind::Command),
    ("prompts", PassiveAssetKind::Prompt),
    ("config", PassiveAssetKind::Config),
    ("examples", PassiveAssetKind::Example),
];

/// Lock files that a package directory must never ship.
const PACKAGE_LOCK_FILES: &[&str] = &["apm.lock.yaml", "apm.lock.yml", "apm.lock"];

/// Top-level package entries that are hook or plugin surfaces, not skills.
const PROHIBITED_TOP_LEVEL: &[&str] = &["hooks", "plugins"];

/// Entries prohibited at any depth inside a package directory.
const PROHIBITED_ANY_DEPTH: &[&str] = &[".claude-plugin", "mcp.json", ".mcp.json"];

/// Scan `<brew_prefix>/opt/*/INSTALL_RECEIPT.json` for installed formulae from `options.tap`.
///
/// Preserves stable `opt/` paths (never dereferencing to `Cellar/`), validates native
/// `pkgshare/apm/<formula>/` invariants, and collects optional passive assets.
///
/// Generic skills (for example `setup` or `status`) stay in `DiscoveredFormula::skills` with
/// `BundleKind::GenericSkill` regardless of `options.include_generic`, so `list` and
/// `preflight` can report or gate them (`GenericBundleSkipped`). Contributor skills are
/// dropped here unless `options.include_contributor` is set.
pub fn discover_tap_formulae(
    paths: &AppPaths,
    options: &DiscoveryOptions,
) -> Result<DiscoveryResult, AppError> {
    let mut result = DiscoveryResult {
        brew_prefix: paths.brew_prefix.clone(),
        tap: options.tap.clone(),
        formulae: BTreeMap::new(),
        diagnostics: Vec::new(),
    };

    let opt_dir = paths.brew_opt_dir();
    for name in sorted_child_names(&opt_dir)? {
        if !options.only_formulae.is_empty() && !options.only_formulae.iter().any(|f| f == &name) {
            continue;
        }
        if options.exclude_formulae.iter().any(|f| f == &name) {
            continue;
        }
        if !is_safe_component(&name) {
            continue;
        }

        let opt_prefix = opt_dir.join(&name);
        let receipt_path = opt_prefix.join("INSTALL_RECEIPT.json");
        let receipt = match read_install_receipt(&receipt_path) {
            Ok(Some(receipt)) => receipt,
            Ok(None) => continue,
            Err(message) => {
                result.diagnostics.push(
                    Diagnostic::error(DiagnosticCode::InvalidPackageManifest, message)
                        .with_formula(&name)
                        .with_path(&receipt_path),
                );
                continue;
            }
        };
        let tap = match receipt_tap(&receipt) {
            ReceiptTap::Tap(tap) => tap,
            ReceiptTap::NoTap => continue,
            ReceiptTap::Invalid(message) => {
                result.diagnostics.push(
                    Diagnostic::error(DiagnosticCode::InvalidPackageManifest, message)
                        .with_formula(&name)
                        .with_path(&receipt_path),
                );
                continue;
            }
        };
        if !tap.eq_ignore_ascii_case(&options.tap) {
            continue;
        }
        let version = receipt_version(&receipt, &opt_prefix);

        if let Some(formula) =
            discover_formula(&name, tap, version, opt_prefix, options, &mut result)?
        {
            result.formulae.insert(name, formula);
        }
    }

    result.diagnostics.sort();
    Ok(result)
}

/// Validate a native `pkgshare/apm/<formula>/` directory (no `targets:`, no `apm.lock.yaml`,
/// no symlinks, no hooks/plugin manifests).
///
/// Content violations are returned as error-severity diagnostics. `Err` is reserved for
/// filesystem failures that prevent the check from running.
pub fn validate_apm_package_dir(
    formula: &str,
    package_dir: &Path,
) -> Result<Vec<Diagnostic>, AppError> {
    let mut diags = Vec::new();
    let invalid = |message: String, path: &Path| {
        Diagnostic::error(DiagnosticCode::InvalidPackageManifest, message)
            .with_formula(formula)
            .with_path(path)
    };

    let root_meta = match fs::symlink_metadata(package_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            diags.push(invalid(
                format!("package directory for `{formula}` does not exist"),
                package_dir,
            ));
            return Ok(diags);
        }
        Err(err) => return Err(AppError::io(package_dir, err)),
    };
    if root_meta.file_type().is_symlink() {
        diags.push(
            Diagnostic::error(
                DiagnosticCode::SymlinkInPackage,
                format!("package directory for `{formula}` is a symlink"),
            )
            .with_formula(formula)
            .with_path(package_dir),
        );
        return Ok(diags);
    }
    if !root_meta.is_dir() {
        diags.push(invalid(
            format!("package path for `{formula}` is not a directory"),
            package_dir,
        ));
        return Ok(diags);
    }

    let basename = package_dir.file_name().and_then(|n| n.to_str());
    if basename != Some(formula) {
        diags.push(
            invalid(
                format!(
                    "package directory basename `{}` does not match formula `{formula}`",
                    basename.unwrap_or("<non-utf8>")
                ),
                package_dir,
            )
            .with_hint(format!("stage the package at `pkgshare/apm/{formula}/`")),
        );
    }

    check_package_manifest(formula, package_dir, &mut diags)?;

    for lock in PACKAGE_LOCK_FILES {
        let lock_path = package_dir.join(lock);
        if path_exists_no_follow(&lock_path)? {
            diags.push(
                invalid(
                    format!("package `{formula}` must not ship lock file `{lock}`"),
                    &lock_path,
                )
                .with_hint("lock files belong to the consuming project, not the package"),
            );
        }
    }

    for entry in WalkDir::new(package_dir)
        .follow_links(false)
        .sort_by_file_name()
        .min_depth(1)
    {
        let entry = entry.map_err(walk_error)?;
        let path = entry.path();
        if entry.path_is_symlink() {
            diags.push(
                Diagnostic::error(
                    DiagnosticCode::SymlinkInPackage,
                    format!("package `{formula}` contains a symlink"),
                )
                .with_formula(formula)
                .with_path(path)
                .with_hint("native APM packages must contain only regular files and directories"),
            );
            continue;
        }
        let Some(file_name) = entry.file_name().to_str() else {
            continue;
        };
        let prohibited_top = entry.depth() == 1 && PROHIBITED_TOP_LEVEL.contains(&file_name);
        let prohibited_any = PROHIBITED_ANY_DEPTH.contains(&file_name);
        let github_hooks = file_name == "hooks"
            && path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|p| p == ".github");
        if prohibited_top || prohibited_any || github_hooks {
            diags.push(
                invalid(
                    format!(
                        "package `{formula}` contains prohibited non-skill entry `{file_name}`"
                    ),
                    path,
                )
                .with_hint("ship hooks, plugins, and MCP manifests as passive pkgshare assets"),
            );
        }
    }

    diags.sort();
    Ok(diags)
}

/// Synthesize a clean, symlink-free, skills-only Phase 1 APM package under `cache_root/<formula>/`.
///
/// The package is staged in a temporary directory inside `cache_root`, validated with
/// [`validate_apm_package_dir`], and then swapped into place, so a failure never leaves a
/// partially written package at the destination.
pub fn synthesize_phase1_cache(
    formula: &DiscoveredFormula,
    cache_root: &Path,
    options: &DiscoveryOptions,
) -> Result<PathBuf, AppError> {
    if !is_safe_component(&formula.name) {
        return Err(AppError::Discovery(format!(
            "refusing to synthesize cache for unsafe formula name `{}`",
            formula.name
        )));
    }
    fs::create_dir_all(cache_root).map_err(|err| AppError::io(cache_root, err))?;

    let stage = tempfile::Builder::new()
        .prefix(&format!(".stage-{}-", formula.name))
        .tempdir_in(cache_root)
        .map_err(|err| AppError::io(cache_root, err))?;
    let staged_pkg = stage.path().join(&formula.name);
    let staged_skills = staged_pkg.join("skills");
    fs::create_dir_all(&staged_skills).map_err(|err| AppError::io(&staged_skills, err))?;

    let manifest = phase1_manifest(formula)?;
    let manifest_path = staged_pkg.join("apm.yml");
    fs::write(&manifest_path, manifest).map_err(|err| AppError::io(&manifest_path, err))?;

    for skill in &formula.skills {
        let include = match skill.kind {
            BundleKind::Skill => true,
            BundleKind::GenericSkill => options.include_generic,
            BundleKind::ContributorSkill => options.include_contributor,
        };
        if !include {
            continue;
        }
        if !is_safe_component(&skill.name) {
            return Err(AppError::Discovery(format!(
                "refusing to synthesize unsafe skill name `{}` for formula `{}`",
                skill.name, formula.name
            )));
        }
        copy_skill_tree(&skill.source_dir, &staged_skills.join(&skill.name))?;
    }

    let errors: Vec<Diagnostic> = validate_apm_package_dir(&formula.name, &staged_pkg)?
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    if !errors.is_empty() {
        let detail: Vec<String> = errors
            .iter()
            .map(|d| match &d.path {
                Some(p) => format!("{} ({}): {}", d.code, p.display(), d.message),
                None => format!("{}: {}", d.code, d.message),
            })
            .collect();
        return Err(AppError::Discovery(format!(
            "synthesized package for `{}` failed validation: {}",
            formula.name,
            detail.join("; ")
        )));
    }

    let dest = cache_root.join(&formula.name);
    commit_staged_dir(&staged_pkg, &dest, stage.path())?;
    stage.close().map_err(|err| AppError::io(cache_root, err))?;
    Ok(dest)
}

/// Compute a deterministic SHA-256 hex digest of all files in a skill directory tree.
///
/// Records are hashed in lexicographic order of `/`-joined relative paths. Each directory
/// contributes `d\0<path>\0`; each file contributes `f\0<path>\0<len:u64-le><bytes>`.
/// Symlinks anywhere in the tree (including the root) are rejected.
pub fn hash_skill_tree(skill_dir: &Path) -> Result<String, AppError> {
    let root_meta = fs::symlink_metadata(skill_dir).map_err(|err| AppError::io(skill_dir, err))?;
    if root_meta.file_type().is_symlink() {
        return Err(AppError::Discovery(format!(
            "skill directory `{}` is a symlink; refusing to hash",
            skill_dir.display()
        )));
    }
    if !root_meta.is_dir() {
        return Err(AppError::Discovery(format!(
            "skill path `{}` is not a directory",
            skill_dir.display()
        )));
    }

    let mut records: Vec<(String, bool, PathBuf)> = Vec::new();
    for entry in WalkDir::new(skill_dir).follow_links(false).min_depth(1) {
        let entry = entry.map_err(walk_error)?;
        if entry.path_is_symlink() {
            return Err(AppError::Discovery(format!(
                "skill tree contains symlink `{}`; refusing to hash",
                entry.path().display()
            )));
        }
        let rel = relative_slash_path(skill_dir, entry.path())?;
        let file_type = entry.file_type();
        if file_type.is_dir() {
            records.push((rel, true, entry.into_path()));
        } else if file_type.is_file() {
            records.push((rel, false, entry.into_path()));
        } else {
            return Err(AppError::Discovery(format!(
                "skill tree contains unsupported file type at `{}`",
                entry.path().display()
            )));
        }
    }
    records.sort();

    let mut hasher = Sha256::new();
    for (rel, is_dir, path) in &records {
        if *is_dir {
            hasher.update(b"d\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
        } else {
            let bytes = fs::read(path).map_err(|err| AppError::io(path, err))?;
            hasher.update(b"f\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Discover one formula already filtered by tap. Returns `None` when it exposes nothing.
fn discover_formula(
    name: &str,
    tap: String,
    version: String,
    opt_prefix: PathBuf,
    options: &DiscoveryOptions,
    result: &mut DiscoveryResult,
) -> Result<Option<DiscoveredFormula>, AppError> {
    let pkgshare = opt_prefix.join("share").join(name);
    let native_dir = pkgshare.join("apm").join(name);
    let pkgshare_skills = pkgshare.join("skills");
    let legacy_dir = pkgshare.join("apm");

    let (package_format, apm_package_dir, skills_root) = if native_dir.join("apm.yml").is_file() {
        result
            .diagnostics
            .extend(validate_apm_package_dir(name, &native_dir)?);
        (
            PackageFormat::NativeApm,
            Some(native_dir.clone()),
            Some(native_dir.join("skills")),
        )
    } else if has_skill_bundles(&pkgshare_skills)? {
        (PackageFormat::PkgshareSkills, None, Some(pkgshare_skills))
    } else if legacy_dir.join("apm.yml").is_file() {
        result.diagnostics.push(
            Diagnostic::warning(
                DiagnosticCode::InvalidPackageManifest,
                format!(
                    "legacy package layout `pkgshare/apm/apm.yml` lacks the unique `{name}` subdirectory"
                ),
            )
            .with_formula(name)
            .with_path(&legacy_dir)
            .with_hint(format!(
                "move the package to `pkgshare/apm/{name}/apm.yml` so each formula has a unique package directory"
            )),
        );
        (
            PackageFormat::LegacyApmDir,
            None,
            Some(legacy_dir.join("skills")),
        )
    } else {
        (PackageFormat::PkgshareSkills, None, None)
    };

    let skills = match skills_root {
        Some(root) => discover_skills(name, &root, options)?,
        None => Vec::new(),
    };

    let passive_assets = if options.include_passive_assets {
        discover_passive_assets(&pkgshare)?
    } else {
        Vec::new()
    };

    if skills.is_empty() && passive_assets.is_empty() {
        return Ok(None);
    }

    Ok(Some(DiscoveredFormula {
        name: name.to_owned(),
        tap,
        version,
        opt_prefix,
        pkgshare,
        package_format,
        apm_package_dir,
        skills,
        passive_assets,
    }))
}

/// Discover `<skills_root>/<skill>/SKILL.md` bundles in deterministic name order.
fn discover_skills(
    formula: &str,
    skills_root: &Path,
    options: &DiscoveryOptions,
) -> Result<Vec<SkillBundle>, AppError> {
    let mut skills = Vec::new();
    if !skills_root.is_dir() {
        return Ok(skills);
    }
    for skill_name in sorted_child_names(skills_root)? {
        let source_dir = skills_root.join(&skill_name);
        let skill_md_path = source_dir.join("SKILL.md");
        if !source_dir.is_dir() || !skill_md_path.is_file() {
            continue;
        }
        let raw = fs::read(&skill_md_path).map_err(|err| AppError::io(&skill_md_path, err))?;
        let front = parse_frontmatter(&String::from_utf8_lossy(&raw));

        let kind = if front.contributor {
            BundleKind::ContributorSkill
        } else if is_generic_skill_name(&skill_name) {
            BundleKind::GenericSkill
        } else {
            BundleKind::Skill
        };
        if kind == BundleKind::ContributorSkill && !options.include_contributor {
            continue;
        }

        let tree_sha256 = if options.compute_hashes {
            Some(hash_skill_tree(&source_dir)?)
        } else {
            None
        };

        skills.push(SkillBundle {
            formula: formula.to_owned(),
            name: skill_name,
            kind,
            source_dir,
            skill_md_path,
            description: front.description,
            tree_sha256,
        });
    }
    Ok(skills)
}

/// Read-only discovery of passive non-skill assets under `pkgshare/`.
fn discover_passive_assets(pkgshare: &Path) -> Result<Vec<PassiveAsset>, AppError> {
    let mut assets = Vec::new();
    for (dir_name, kind) in PASSIVE_ASSET_DIRS {
        let dir = pkgshare.join(dir_name);
        if !dir.is_dir() {
            continue;
        }
        for child in sorted_child_names(&dir)? {
            let path = dir.join(&child);
            let hint = format!(
                "passive {dir_name} asset; never auto-activated. Review `{}` and wire it into your agent manually to opt in",
                path.display()
            );
            assets.push(PassiveAsset {
                kind: *kind,
                name: child,
                path,
                opt_in_hint: Some(hint),
            });
        }
    }
    assets.sort();
    Ok(assets)
}

/// True when `skills_root` holds at least one `<skill>/SKILL.md` bundle.
fn has_skill_bundles(skills_root: &Path) -> Result<bool, AppError> {
    if !skills_root.is_dir() {
        return Ok(false);
    }
    Ok(sorted_child_names(skills_root)?
        .iter()
        .any(|n| skills_root.join(n).join("SKILL.md").is_file()))
}

/// Sorted UTF-8 child names of `dir`. A missing directory yields an empty list.
fn sorted_child_names(dir: &Path) -> Result<Vec<String>, AppError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(AppError::io(dir, err)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| AppError::io(dir, err))?;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

pub(crate) fn read_install_receipt(path: &Path) -> Result<Option<serde_json::Value>, &'static str> {
    use std::io::ErrorKind;

    let unreadable = "Cannot read Homebrew installation receipt";
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        Err(_) => return Err("Cannot inspect Homebrew installation receipt"),
    };
    let metadata = if metadata.is_symlink() {
        fs::metadata(path).map_err(|_| unreadable)?
    } else {
        metadata
    };
    if !metadata.is_file() {
        return Err("Homebrew installation receipt is not a regular file");
    }
    let raw = fs::read_to_string(path).map_err(|_| unreadable)?;
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|_| "Malformed JSON in Homebrew installation receipt")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReceiptTap {
    /// Formula installed from a named Homebrew tap (`"source": { "tap": "org/tap", ... }`).
    Tap(String),
    /// Valid Homebrew receipt for a formula installed outside any tap (local `.rb` file or URL),
    /// where `"source"` is a JSON object and `"tap"` is explicit JSON `null`.
    NoTap,
    /// Malformed or incomplete receipt metadata that must fail closed.
    Invalid(&'static str),
}

pub(crate) fn receipt_tap(receipt: &serde_json::Value) -> ReceiptTap {
    let Some(root) = receipt.as_object() else {
        return ReceiptTap::Invalid("Homebrew installation receipt root is not a JSON object");
    };
    let Some(source) = root.get("source").and_then(serde_json::Value::as_object) else {
        return ReceiptTap::Invalid("Homebrew installation receipt is missing `source` object");
    };
    let Some(tap) = source.get("tap") else {
        return ReceiptTap::Invalid("Homebrew installation receipt is missing `source.tap`");
    };
    match tap {
        serde_json::Value::String(tap) if !tap.trim().is_empty() => ReceiptTap::Tap(tap.clone()),
        serde_json::Value::String(_) => {
            ReceiptTap::Invalid("Homebrew installation receipt has an empty `source.tap`")
        }
        serde_json::Value::Null => ReceiptTap::NoTap,
        _ => ReceiptTap::Invalid(
            "Homebrew installation receipt `source.tap` must be a string or null",
        ),
    }
}

/// Installed version from `source.versions[source.spec]`, then `source.versions.stable`,
/// then the basename of the `opt/<formula>` link target. `opt_prefix` itself is never replaced.
fn receipt_version(receipt: &serde_json::Value, opt_prefix: &Path) -> String {
    let source = receipt.get("source");
    let versions = source.and_then(|s| s.get("versions"));
    let spec = source
        .and_then(|s| s.get("spec"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("stable");
    let from_receipt = versions
        .and_then(|v| v.get(spec).or_else(|| v.get("stable")))
        .and_then(serde_json::Value::as_str)
        .filter(|v| !v.is_empty());
    if let Some(version) = from_receipt {
        return version.to_owned();
    }
    fs::read_link(opt_prefix)
        .ok()
        .and_then(|target| {
            target
                .file_name()
                .and_then(|n| n.to_str())
                .map(ToOwned::to_owned)
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Frontmatter {
    description: Option<String>,
    contributor: bool,
}

/// Parse optional YAML frontmatter delimited by `---` lines. Malformed YAML degrades to defaults.
fn parse_frontmatter(content: &str) -> Frontmatter {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut lines = content.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return Frontmatter::default();
    }
    let mut yaml = String::new();
    let mut closed = false;
    for line in lines {
        let trimmed = line.trim_end();
        if trimmed == "---" || trimmed == "..." {
            closed = true;
            break;
        }
        yaml.push_str(line);
        yaml.push('\n');
    }
    if !closed {
        return Frontmatter::default();
    }
    let Ok(value) = yaml_serde::from_str::<yaml_serde::Value>(&yaml) else {
        return Frontmatter::default();
    };
    let Some(map) = value.as_mapping() else {
        return Frontmatter::default();
    };
    let description = map
        .get("description")
        .and_then(yaml_serde::Value::as_str)
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(ToOwned::to_owned);
    let contributor = map
        .get("audience")
        .and_then(yaml_serde::Value::as_str)
        .is_some_and(|a| a.trim().eq_ignore_ascii_case("contributor"));
    Frontmatter {
        description,
        contributor,
    }
}

fn is_generic_skill_name(name: &str) -> bool {
    GENERIC_SKILL_NAMES
        .iter()
        .any(|g| g.eq_ignore_ascii_case(name))
}

/// True when `name` is a single normal path component (no separators, `.`, or `..`).
fn is_safe_component(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(components.next(), Some(Component::Normal(c)) if c == name)
        && components.next().is_none()
}

fn path_exists_no_follow(path: &Path) -> Result<bool, AppError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(AppError::io(path, err)),
    }
}

/// Validate `package_dir/apm.yml`: present, a regular file, a YAML mapping, and no `targets:`.
fn check_package_manifest(
    formula: &str,
    package_dir: &Path,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), AppError> {
    let manifest = package_dir.join("apm.yml");
    let invalid = |message: String| {
        Diagnostic::error(DiagnosticCode::InvalidPackageManifest, message)
            .with_formula(formula)
            .with_path(&manifest)
    };
    let meta = match fs::symlink_metadata(&manifest) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            diags.push(invalid(format!("package `{formula}` is missing `apm.yml`")));
            return Ok(());
        }
        Err(err) => return Err(AppError::io(&manifest, err)),
    };
    if !meta.is_file() {
        // Symlinked manifests are reported by the tree walk; other types are invalid here.
        if !meta.file_type().is_symlink() {
            diags.push(invalid(format!(
                "package `{formula}` `apm.yml` is not a regular file"
            )));
        }
        return Ok(());
    }
    let raw = fs::read_to_string(&manifest).map_err(|err| AppError::io(&manifest, err))?;
    match yaml_serde::from_str::<yaml_serde::Value>(&raw) {
        Ok(yaml_serde::Value::Mapping(map)) => {
            if map.contains_key("targets") {
                diags.push(
                    invalid(format!(
                        "package `{formula}` `apm.yml` must not pin `targets:`"
                    ))
                    .with_hint("targets are chosen by the consuming manifest, not the package"),
                );
            }
        }
        Ok(_) => diags.push(invalid(format!(
            "package `{formula}` `apm.yml` is not a YAML mapping"
        ))),
        Err(err) => diags.push(invalid(format!(
            "package `{formula}` `apm.yml` is not valid YAML: {err}"
        ))),
    }
    Ok(())
}

fn phase1_manifest(formula: &DiscoveredFormula) -> Result<String, AppError> {
    let mut map = yaml_serde::Mapping::new();
    map.insert("name".into(), formula.name.clone().into());
    map.insert("version".into(), formula.version.clone().into());
    map.insert(
        "description".into(),
        format!(
            "Skills synthesized from Homebrew formula {} ({})",
            formula.name, formula.tap
        )
        .into(),
    );
    Ok(yaml_serde::to_string(&yaml_serde::Value::Mapping(map))?)
}

/// Copy a skill tree as regular files and directories only.
///
/// Symlinked regular files that resolve inside the skill tree are dereferenced. Symlinks
/// that escape the tree, point at directories, or dangle are rejected.
fn copy_skill_tree(src: &Path, dest: &Path) -> Result<(), AppError> {
    let root_canon = fs::canonicalize(src).map_err(|err| AppError::io(src, err))?;
    if !root_canon.is_dir() {
        return Err(AppError::Discovery(format!(
            "skill source `{}` is not a directory",
            src.display()
        )));
    }
    fs::create_dir_all(dest).map_err(|err| AppError::io(dest, err))?;

    for entry in WalkDir::new(&root_canon)
        .follow_links(false)
        .sort_by_file_name()
        .min_depth(1)
    {
        let entry = entry.map_err(walk_error)?;
        let rel = entry.path().strip_prefix(&root_canon).map_err(|_| {
            AppError::Discovery(format!(
                "skill entry `{}` escaped its root",
                entry.path().display()
            ))
        })?;
        let target = dest.join(rel);
        let file_type = entry.file_type();
        if entry.path_is_symlink() {
            let resolved = fs::canonicalize(entry.path()).map_err(|err| {
                AppError::Discovery(format!(
                    "skill `{}` contains a dangling symlink `{}`: {err}",
                    src.display(),
                    entry.path().display()
                ))
            })?;
            if !resolved.starts_with(&root_canon) {
                return Err(AppError::Discovery(format!(
                    "skill `{}` contains symlink `{}` escaping the skill directory",
                    src.display(),
                    entry.path().display()
                )));
            }
            if !resolved.is_file() {
                return Err(AppError::Discovery(format!(
                    "skill `{}` contains symlink `{}` to a non-file",
                    src.display(),
                    entry.path().display()
                )));
            }
            copy_regular_file(&resolved, &target)?;
        } else if file_type.is_dir() {
            fs::create_dir_all(&target).map_err(|err| AppError::io(&target, err))?;
        } else if file_type.is_file() {
            copy_regular_file(entry.path(), &target)?;
        } else {
            return Err(AppError::Discovery(format!(
                "skill `{}` contains unsupported file type at `{}`",
                src.display(),
                entry.path().display()
            )));
        }
    }
    Ok(())
}

fn copy_regular_file(from: &Path, to: &Path) -> Result<(), AppError> {
    let bytes = fs::read(from).map_err(|err| AppError::io(from, err))?;
    fs::write(to, bytes).map_err(|err| AppError::io(to, err))
}

/// Swap `staged` into `dest`. Any prior `dest` is moved into `trash_dir` first and restored
/// if the final rename fails.
fn commit_staged_dir(staged: &Path, dest: &Path, trash_dir: &Path) -> Result<(), AppError> {
    let previous = trash_dir.join(".previous");
    let had_previous = path_exists_no_follow(dest)?;
    if had_previous {
        fs::rename(dest, &previous).map_err(|err| AppError::io(dest, err))?;
    }
    if let Err(err) = fs::rename(staged, dest) {
        if had_previous {
            let _ = fs::rename(&previous, dest);
        }
        return Err(AppError::io(dest, err));
    }
    Ok(())
}

fn relative_slash_path(root: &Path, path: &Path) -> Result<String, AppError> {
    let rel = path.strip_prefix(root).map_err(|_| {
        AppError::Discovery(format!(
            "path `{}` is outside `{}`",
            path.display(),
            root.display()
        ))
    })?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}

fn walk_error(err: walkdir::Error) -> AppError {
    let path = err.path().map(Path::to_path_buf).unwrap_or_default();
    match err.into_io_error() {
        Some(io) => AppError::io(path, io),
        None => AppError::Discovery(format!("filesystem loop detected at `{}`", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::*;
    use crate::paths::MapEnv;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TAP: &str = "artagon/aitools";

    fn write(path: &Path, contents: &str) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, contents)?;
        Ok(())
    }

    fn skill_md(description: &str, audience: Option<&str>) -> String {
        let mut s = format!("---\nname: x\ndescription: {description}\n");
        if let Some(a) = audience {
            s.push_str(&format!("audience: {a}\n"));
        }
        s.push_str("---\n# Body\n");
        s
    }

    fn paths_for(tmp: &TempDir, brew: &Path) -> Result<AppPaths, AppError> {
        let env = MapEnv::new().with("HOME", tmp.path().join("home"));
        AppPaths::resolve_with(Some(brew), None, tmp.path(), None, &env, || None, &[])
    }

    /// Install `<brew>/Cellar/<name>/1.2.3` and link `<brew>/opt/<name>` to it.
    /// Returns the Cellar keg (pkgshare = keg/share/<name>).
    #[cfg(unix)]
    fn install_formula(
        brew: &Path,
        name: &str,
        tap: &str,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let keg = brew.join("Cellar").join(name).join("1.2.3");
        fs::create_dir_all(&keg)?;
        let receipt = format!(
            r#"{{"source":{{"tap":"{tap}","spec":"stable","versions":{{"stable":"1.2.3"}}}}}}"#
        );
        write(&keg.join("INSTALL_RECEIPT.json"), &receipt)?;
        fs::create_dir_all(brew.join("opt"))?;
        std::os::unix::fs::symlink(
            Path::new("../Cellar").join(name).join("1.2.3"),
            brew.join("opt").join(name),
        )?;
        Ok(keg.join("share").join(name))
    }

    #[cfg(unix)]
    #[test]
    fn discovers_formats_filters_tap_and_preserves_opt_paths() -> TestResult {
        let tmp = TempDir::new()?;
        let brew = tmp.path().join("brew");

        // NativeApm
        let native = install_formula(&brew, "alpha", TAP)?;
        let apm = native.join("apm").join("alpha");
        write(&apm.join("apm.yml"), "name: alpha\nversion: 1.2.3\n")?;
        write(
            &apm.join("skills/alpha-skill/SKILL.md"),
            &skill_md("Alpha skill", None),
        )?;
        write(
            &apm.join("skills/contrib/SKILL.md"),
            &skill_md("Contributor", Some("contributor")),
        )?;

        // PkgshareSkills with a generic name, malformed frontmatter, and passive assets
        let phase1 = install_formula(&brew, "beta", TAP)?;
        write(
            &phase1.join("skills/setup/SKILL.md"),
            &skill_md("Setup", None),
        )?;
        write(
            &phase1.join("skills/broken/SKILL.md"),
            "---\n: [unclosed\n---\nbody\n",
        )?;
        write(
            &phase1.join("skills/nofront/SKILL.md"),
            "# no frontmatter\n",
        )?;
        write(&phase1.join("hooks/pre.sh"), "#!/bin/sh\n")?;
        write(&phase1.join("mcp/server.json"), "{}")?;

        // LegacyApmDir
        let legacy = install_formula(&brew, "gamma", TAP)?;
        write(&legacy.join("apm/apm.yml"), "name: gamma\n")?;
        write(
            &legacy.join("apm/skills/g1/SKILL.md"),
            &skill_md("G1", None),
        )?;

        // Other tap, and a formula with nothing to expose
        let other = install_formula(&brew, "delta", "someone/else")?;
        write(&other.join("skills/d1/SKILL.md"), &skill_md("D1", None))?;
        install_formula(&brew, "empty", TAP)?;
        // No receipt at all
        fs::create_dir_all(brew.join("opt/noreceipt"))?;

        let paths = paths_for(&tmp, &brew)?;
        let opts = DiscoveryOptions {
            include_passive_assets: true,
            ..DiscoveryOptions::default()
        };
        let result = discover_tap_formulae(&paths, &opts)?;

        let names: Vec<&str> = result.formulae.keys().map(String::as_str).collect();
        assert_eq!(names, vec!["alpha", "beta", "gamma"]);

        let alpha = &result.formulae["alpha"];
        assert_eq!(alpha.package_format, PackageFormat::NativeApm);
        assert_eq!(alpha.version, "1.2.3");
        assert_eq!(alpha.tap, TAP);
        assert_eq!(alpha.opt_prefix, brew.join("opt/alpha"));
        assert_eq!(alpha.pkgshare, brew.join("opt/alpha/share/alpha"));
        assert_eq!(
            alpha.apm_package_dir.as_deref(),
            Some(brew.join("opt/alpha/share/alpha/apm/alpha").as_path())
        );
        assert_eq!(
            alpha.skills.len(),
            1,
            "contributor skill filtered by default"
        );
        assert_eq!(alpha.skills[0].name, "alpha-skill");
        assert_eq!(alpha.skills[0].description.as_deref(), Some("Alpha skill"));
        for f in result.formulae.values() {
            assert!(f.opt_prefix.starts_with(brew.join("opt")));
            for s in &f.skills {
                assert!(s.source_dir.starts_with(brew.join("opt")));
                assert!(!s.source_dir.to_string_lossy().contains("Cellar"));
                assert!(s.tree_sha256.is_none());
            }
        }

        let beta = &result.formulae["beta"];
        assert_eq!(beta.package_format, PackageFormat::PkgshareSkills);
        let kinds: Vec<(&str, BundleKind)> = beta
            .skills
            .iter()
            .map(|s| (s.name.as_str(), s.kind))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("broken", BundleKind::Skill),
                ("nofront", BundleKind::Skill),
                ("setup", BundleKind::GenericSkill),
            ]
        );
        assert_eq!(beta.skills[0].description, None);
        let assets: Vec<(PassiveAssetKind, &str)> = beta
            .passive_assets
            .iter()
            .map(|a| (a.kind, a.name.as_str()))
            .collect();
        assert_eq!(
            assets,
            vec![
                (PassiveAssetKind::Hook, "pre.sh"),
                (PassiveAssetKind::Mcp, "server.json")
            ]
        );
        assert!(beta.passive_assets.iter().all(|a| a.opt_in_hint.is_some()));

        let gamma = &result.formulae["gamma"];
        assert_eq!(gamma.package_format, PackageFormat::LegacyApmDir);
        assert_eq!(gamma.skills.len(), 1);
        assert!(result.diagnostics.iter().any(|d| {
            d.severity == Severity::Warning
                && d.code == DiagnosticCode::InvalidPackageManifest
                && d.formula.as_deref() == Some("gamma")
        }));
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
        );

        // Contributor + hashes + only/exclude filters.
        let opts = DiscoveryOptions {
            include_contributor: true,
            compute_hashes: true,
            only_formulae: vec!["alpha".to_owned(), "beta".to_owned()],
            exclude_formulae: vec!["beta".to_owned()],
            ..DiscoveryOptions::default()
        };
        let result = discover_tap_formulae(&paths, &opts)?;
        let names: Vec<&str> = result.formulae.keys().map(String::as_str).collect();
        assert_eq!(names, vec!["alpha"]);
        let alpha = &result.formulae["alpha"];
        let contrib = alpha
            .skills
            .iter()
            .find(|s| s.name == "contrib")
            .ok_or("missing contributor skill")?;
        assert_eq!(contrib.kind, BundleKind::ContributorSkill);
        assert!(alpha.skills.iter().all(|s| s.tree_sha256.is_some()));
        Ok(())
    }

    #[test]
    fn missing_opt_dir_yields_empty_result() -> TestResult {
        let tmp = TempDir::new()?;
        let paths = paths_for(&tmp, &tmp.path().join("nobrew"))?;
        let result = discover_tap_formulae(&paths, &DiscoveryOptions::default())?;
        assert!(result.formulae.is_empty());
        assert_eq!(result.tap, TAP);
        Ok(())
    }

    #[test]
    fn diagnoses_malformed_and_unreadable_receipts_and_skips_missing_receipts() -> TestResult {
        let tmp = TempDir::new()?;
        let paths = paths_for(&tmp, &tmp.path().join("brew"))?;
        let opt = paths.brew_opt_dir();
        let malformed = opt.join("malformed/INSTALL_RECEIPT.json");
        write(&malformed, "{")?;
        let unreadable = opt.join("unreadable/INSTALL_RECEIPT.json");
        fs::create_dir_all(opt.join("unreadable"))?;
        fs::write(&unreadable, [0xff])?;
        fs::create_dir(opt.join("missing"))?;
        fs::write(opt.join("not-a-directory"), b"non-Homebrew entry")?;

        let result = discover_tap_formulae(&paths, &DiscoveryOptions::default())?;
        assert!(result.formulae.is_empty());
        assert_eq!(result.diagnostics.len(), 2);
        for (name, receipt) in [("malformed", malformed), ("unreadable", unreadable)] {
            assert!(result.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == DiagnosticCode::InvalidPackageManifest
                    && diagnostic.severity == Severity::Error
                    && diagnostic.formula.as_deref() == Some(name)
                    && diagnostic.path.as_deref() == Some(receipt.as_path())
            }));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn skips_local_non_tap_formula_receipt_with_null_tap() -> TestResult {
        let tmp = TempDir::new()?;
        let brew = tmp.path().join("brew");
        let alpha = install_formula(&brew, "alpha", TAP)?;
        write(
            &alpha.join("skills/alpha-skill/SKILL.md"),
            &skill_md("Alpha", None),
        )?;

        let local_keg = brew.join("Cellar/protobuf241/2.4.1");
        fs::create_dir_all(&local_keg)?;
        write(
            &local_keg.join("INSTALL_RECEIPT.json"),
            r#"{"homebrew_version":"4.4.26","source":{"tap":null,"tap_git_head":null,"spec":"stable","path":"/Users/example/local/protobuf241.rb","versions":{"stable":"2.4.1","head":null,"version_scheme":0}}}"#,
        )?;
        write(
            &local_keg.join("share/protobuf241/skills/local-skill/SKILL.md"),
            &skill_md("Local", None),
        )?;
        std::os::unix::fs::symlink(
            Path::new("../Cellar/protobuf241/2.4.1"),
            brew.join("opt/protobuf241"),
        )?;

        let paths = paths_for(&tmp, &brew)?;
        let result = discover_tap_formulae(&paths, &DiscoveryOptions::default())?;
        let names: Vec<&str> = result.formulae.keys().map(String::as_str).collect();
        assert_eq!(names, vec!["alpha"]);
        assert!(result.diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn diagnoses_receipts_with_missing_empty_or_invalid_tap() -> TestResult {
        let tmp = TempDir::new()?;
        let paths = paths_for(&tmp, &tmp.path().join("brew"))?;
        let cases = [
            ("non-object-root", "[]"),
            ("missing-source", "{}"),
            ("null-source", r#"{"source":null}"#),
            ("non-object-source", r#"{"source":"artagon/aitools"}"#),
            ("missing-tap-key", r#"{"source":{"spec":"stable"}}"#),
            ("empty-tap", r#"{"source":{"tap":""}}"#),
            ("blank-tap", r#"{"source":{"tap":"  "}}"#),
            ("numeric-tap", r#"{"source":{"tap":123}}"#),
            ("bool-tap", r#"{"source":{"tap":true}}"#),
            ("array-tap", r#"{"source":{"tap":["artagon/aitools"]}}"#),
            (
                "object-tap",
                r#"{"source":{"tap":{"name":"artagon/aitools"}}}"#,
            ),
        ];
        for (name, contents) in cases {
            let receipt = paths.brew_opt_dir().join(name).join("INSTALL_RECEIPT.json");
            write(&receipt, contents)?;
        }

        let result = discover_tap_formulae(&paths, &DiscoveryOptions::default())?;
        assert!(result.formulae.is_empty());
        assert_eq!(result.diagnostics.len(), cases.len());
        for (name, _) in cases {
            let receipt = paths.brew_opt_dir().join(name).join("INSTALL_RECEIPT.json");
            assert!(
                result.diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == DiagnosticCode::InvalidPackageManifest
                        && diagnostic.severity == Severity::Error
                        && diagnostic.formula.as_deref() == Some(name)
                        && diagnostic.path.as_deref() == Some(receipt.as_path())
                }),
                "missing InvalidPackageManifest error for `{name}`"
            );
        }
        Ok(())
    }

    #[test]
    fn receipt_tap_classifies_tap_null_and_invalid_shapes() -> TestResult {
        assert_eq!(
            receipt_tap(&serde_json::json!({"source": {"tap": "artagon/aitools"}})),
            ReceiptTap::Tap("artagon/aitools".to_owned())
        );
        assert_eq!(
            receipt_tap(&serde_json::json!({
                "source": {"tap": null, "path": "/tmp/protobuf241.rb", "spec": "stable"}
            })),
            ReceiptTap::NoTap
        );
        for invalid in [
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::json!({"source": null}),
            serde_json::json!({"source": {}}),
            serde_json::json!({"source": {"tap": ""}}),
            serde_json::json!({"source": {"tap": "   "}}),
            serde_json::json!({"source": {"tap": 123}}),
            serde_json::json!({"source": {"tap": false}}),
        ] {
            assert!(
                matches!(receipt_tap(&invalid), ReceiptTap::Invalid(_)),
                "expected Invalid for {invalid}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn diagnoses_dangling_receipt_symlinks() -> TestResult {
        let tmp = TempDir::new()?;
        let paths = paths_for(&tmp, &tmp.path().join("brew"))?;
        let opt_prefix = paths.brew_opt_dir().join("formula");
        fs::create_dir_all(&opt_prefix)?;
        let receipt = opt_prefix.join("INSTALL_RECEIPT.json");
        std::os::unix::fs::symlink("missing.json", &receipt)?;

        let result = discover_tap_formulae(&paths, &DiscoveryOptions::default())?;
        assert!(result.formulae.is_empty());
        assert_eq!(result.diagnostics.len(), 1);
        let diagnostic = &result.diagnostics[0];
        assert_eq!(diagnostic.code, DiagnosticCode::InvalidPackageManifest);
        assert_eq!(diagnostic.severity, Severity::Error);
        assert_eq!(diagnostic.formula.as_deref(), Some("formula"));
        assert_eq!(diagnostic.path.as_deref(), Some(receipt.as_path()));
        Ok(())
    }

    fn clean_package(root: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let pkg = root.join(name);
        write(
            &pkg.join("apm.yml"),
            &format!("name: {name}\nversion: 1.0.0\n"),
        )?;
        write(&pkg.join("skills/one/SKILL.md"), &skill_md("One", None))?;
        Ok(pkg)
    }

    fn has_code(diags: &[Diagnostic], code: DiagnosticCode) -> bool {
        diags
            .iter()
            .any(|d| d.code == code && d.severity == Severity::Error)
    }

    #[test]
    fn validate_accepts_clean_package() -> TestResult {
        let tmp = TempDir::new()?;
        let pkg = clean_package(tmp.path(), "alpha")?;
        assert!(validate_apm_package_dir("alpha", &pkg)?.is_empty());
        Ok(())
    }

    #[test]
    fn validate_rejects_basename_mismatch_and_missing_manifest() -> TestResult {
        let tmp = TempDir::new()?;
        let pkg = clean_package(tmp.path(), "alpha")?;
        let diags = validate_apm_package_dir("other", &pkg)?;
        assert!(has_code(&diags, DiagnosticCode::InvalidPackageManifest));

        fs::remove_file(pkg.join("apm.yml"))?;
        let diags = validate_apm_package_dir("alpha", &pkg)?;
        assert!(has_code(&diags, DiagnosticCode::InvalidPackageManifest));

        write(&pkg.join("apm.yml"), "- just\n- a list\n")?;
        let diags = validate_apm_package_dir("alpha", &pkg)?;
        assert!(has_code(&diags, DiagnosticCode::InvalidPackageManifest));
        Ok(())
    }

    #[test]
    fn validate_rejects_targets_key() -> TestResult {
        let tmp = TempDir::new()?;
        let pkg = clean_package(tmp.path(), "alpha")?;
        write(&pkg.join("apm.yml"), "name: alpha\ntargets: [claude]\n")?;
        let diags = validate_apm_package_dir("alpha", &pkg)?;
        assert!(diags.iter().any(|d| d.message.contains("targets")));
        assert!(has_code(&diags, DiagnosticCode::InvalidPackageManifest));
        Ok(())
    }

    #[test]
    fn validate_rejects_lock_files() -> TestResult {
        let tmp = TempDir::new()?;
        let pkg = clean_package(tmp.path(), "alpha")?;
        write(&pkg.join("apm.lock.yaml"), "lock: true\n")?;
        let diags = validate_apm_package_dir("alpha", &pkg)?;
        assert!(has_code(&diags, DiagnosticCode::InvalidPackageManifest));
        assert!(
            diags
                .iter()
                .any(|d| d.path.as_deref() == Some(pkg.join("apm.lock.yaml").as_path()))
        );
        Ok(())
    }

    #[test]
    fn validate_rejects_hooks_plugins_and_mcp() -> TestResult {
        for entry in [
            "hooks/pre.sh",
            "plugins/p.json",
            ".claude-plugin/plugin.json",
            ".github/hooks/h.json",
            "mcp.json",
            "skills/one/.mcp.json",
        ] {
            let tmp = TempDir::new()?;
            let pkg = clean_package(tmp.path(), "alpha")?;
            write(&pkg.join(entry), "x")?;
            let diags = validate_apm_package_dir("alpha", &pkg)?;
            assert!(
                has_code(&diags, DiagnosticCode::InvalidPackageManifest),
                "expected rejection for {entry}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn validate_rejects_symlinks_with_exact_path() -> TestResult {
        let tmp = TempDir::new()?;
        let pkg = clean_package(tmp.path(), "alpha")?;
        let link = pkg.join("skills/one/linked.md");
        std::os::unix::fs::symlink(pkg.join("skills/one/SKILL.md"), &link)?;
        let diags = validate_apm_package_dir("alpha", &pkg)?;
        assert!(diags.iter().any(|d| {
            d.code == DiagnosticCode::SymlinkInPackage && d.path.as_deref() == Some(link.as_path())
        }));
        Ok(())
    }

    fn formula_with_skills(tmp: &TempDir) -> Result<DiscoveredFormula, Box<dyn std::error::Error>> {
        let pkgshare = tmp.path().join("opt/beta/share/beta");
        let skills_root = pkgshare.join("skills");
        let mut skills = Vec::new();
        for (name, kind) in [
            ("real", BundleKind::Skill),
            ("setup", BundleKind::GenericSkill),
            ("contrib", BundleKind::ContributorSkill),
        ] {
            let dir = skills_root.join(name);
            write(&dir.join("SKILL.md"), &skill_md(name, None))?;
            write(&dir.join("refs/notes.txt"), "notes")?;
            skills.push(SkillBundle {
                formula: "beta".to_owned(),
                name: name.to_owned(),
                kind,
                skill_md_path: dir.join("SKILL.md"),
                source_dir: dir,
                description: None,
                tree_sha256: None,
            });
        }
        Ok(DiscoveredFormula {
            name: "beta".to_owned(),
            tap: TAP.to_owned(),
            version: "1.2.3".to_owned(),
            opt_prefix: tmp.path().join("opt/beta"),
            pkgshare,
            package_format: PackageFormat::PkgshareSkills,
            apm_package_dir: None,
            skills,
            passive_assets: Vec::new(),
        })
    }

    fn contains_symlink(dir: &Path) -> bool {
        WalkDir::new(dir)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
            .any(|e| e.path_is_symlink())
    }

    #[test]
    fn synthesize_produces_valid_package_respecting_generic() -> TestResult {
        let tmp = TempDir::new()?;
        let formula = formula_with_skills(&tmp)?;
        let cache = tmp.path().join("cache");

        let dest = synthesize_phase1_cache(&formula, &cache, &DiscoveryOptions::default())?;
        assert_eq!(dest, cache.join("beta"));
        assert!(validate_apm_package_dir("beta", &dest)?.is_empty());
        assert!(dest.join("skills/real/SKILL.md").is_file());
        assert!(dest.join("skills/real/refs/notes.txt").is_file());
        assert!(!dest.join("skills/setup").exists());
        assert!(!dest.join("skills/contrib").exists());
        assert!(!dest.join("apm.lock.yaml").exists());
        let manifest = fs::read_to_string(dest.join("apm.yml"))?;
        assert!(manifest.contains("name: beta"));
        assert!(!manifest.contains("targets"));
        assert!(!contains_symlink(&dest));

        // Re-synthesize with generic + contributor, replacing the prior cache cleanly.
        let opts = DiscoveryOptions {
            include_generic: true,
            include_contributor: true,
            ..DiscoveryOptions::default()
        };
        let dest = synthesize_phase1_cache(&formula, &cache, &opts)?;
        assert!(dest.join("skills/setup/SKILL.md").is_file());
        assert!(dest.join("skills/contrib/SKILL.md").is_file());
        let leftovers: Vec<String> = sorted_child_names(&cache)?;
        assert_eq!(leftovers, vec!["beta".to_owned()]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn synthesize_dereferences_internal_and_rejects_escaping_symlinks() -> TestResult {
        let tmp = TempDir::new()?;
        let mut formula = formula_with_skills(&tmp)?;
        formula.skills.truncate(1);
        let skill_dir = formula.skills[0].source_dir.clone();
        std::os::unix::fs::symlink(
            skill_dir.join("refs/notes.txt"),
            skill_dir.join("alias.txt"),
        )?;
        let cache = tmp.path().join("cache");

        let dest = synthesize_phase1_cache(&formula, &cache, &DiscoveryOptions::default())?;
        assert!(!contains_symlink(&dest));
        assert_eq!(
            fs::read_to_string(dest.join("skills/real/alias.txt"))?,
            "notes"
        );

        let outside = tmp.path().join("outside.txt");
        write(&outside, "secret")?;
        std::os::unix::fs::symlink(&outside, skill_dir.join("escape.txt"))?;
        let err = synthesize_phase1_cache(&formula, &cache, &DiscoveryOptions::default());
        assert!(matches!(err, Err(AppError::Discovery(_))));
        // Prior valid cache stays intact and no staging dirs leak.
        assert!(dest.join("skills/real/SKILL.md").is_file());
        assert_eq!(sorted_child_names(&cache)?, vec!["beta".to_owned()]);
        Ok(())
    }

    #[test]
    fn synthesize_rejects_unsafe_names() -> TestResult {
        let tmp = TempDir::new()?;
        let mut formula = formula_with_skills(&tmp)?;
        formula.name = "../evil".to_owned();
        let res = synthesize_phase1_cache(
            &formula,
            &tmp.path().join("cache"),
            &DiscoveryOptions::default(),
        );
        assert!(matches!(res, Err(AppError::Discovery(_))));
        Ok(())
    }

    #[test]
    fn hash_is_deterministic_and_sensitive() -> TestResult {
        let tmp = TempDir::new()?;
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        for root in [&a, &b] {
            write(&root.join("SKILL.md"), "hello")?;
            write(&root.join("refs/x.txt"), "x")?;
            write(&root.join("refs-z.txt"), "z")?;
        }
        let ha = hash_skill_tree(&a)?;
        assert_eq!(ha, hash_skill_tree(&b)?);
        assert_eq!(ha.len(), 64);
        assert!(
            ha.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        fs::rename(b.join("refs/x.txt"), b.join("refs/y.txt"))?;
        let renamed = hash_skill_tree(&b)?;
        assert_ne!(ha, renamed);

        fs::rename(b.join("refs/y.txt"), b.join("refs/x.txt"))?;
        assert_eq!(ha, hash_skill_tree(&b)?);
        write(&b.join("refs/x.txt"), "X")?;
        assert_ne!(ha, hash_skill_tree(&b)?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn hash_rejects_symlinks() -> TestResult {
        let tmp = TempDir::new()?;
        let dir = tmp.path().join("s");
        write(&dir.join("SKILL.md"), "hello")?;
        std::os::unix::fs::symlink(dir.join("SKILL.md"), dir.join("link.md"))?;
        assert!(matches!(hash_skill_tree(&dir), Err(AppError::Discovery(_))));

        let root_link = tmp.path().join("root-link");
        std::os::unix::fs::symlink(tmp.path().join("s"), &root_link)?;
        assert!(matches!(
            hash_skill_tree(&root_link),
            Err(AppError::Discovery(_))
        ));
        Ok(())
    }

    #[test]
    fn frontmatter_parsing_degrades_gracefully() {
        let fm = parse_frontmatter("---\ndescription: Hi\naudience: Contributor\n---\nbody");
        assert_eq!(fm.description.as_deref(), Some("Hi"));
        assert!(fm.contributor);
        assert_eq!(parse_frontmatter("no front"), Frontmatter::default());
        assert_eq!(
            parse_frontmatter("---\nunclosed: 1\n"),
            Frontmatter::default()
        );
        assert_eq!(
            parse_frontmatter("---\n: [bad\n---\n"),
            Frontmatter::default()
        );
        assert_eq!(
            parse_frontmatter("---\n- list\n---\n"),
            Frontmatter::default()
        );
    }

    #[test]
    fn safe_component_rejects_traversal() {
        assert!(is_safe_component("alpha"));
        assert!(!is_safe_component(""));
        assert!(!is_safe_component("."));
        assert!(!is_safe_component(".."));
        assert!(!is_safe_component("a/b"));
        assert!(!is_safe_component("/abs"));
    }
}
