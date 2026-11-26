use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AppError;

/// Well-known Homebrew installation prefixes checked as the final fallback.
pub const WELL_KNOWN_BREW_PREFIXES: &[&str] =
    &["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"];

/// Read-only environment lookup abstraction enabling zero-`unsafe` isolated testing in Rust 2024.
pub trait EnvLookup {
    /// Look up an environment variable by name.
    fn get_os(&self, key: &str) -> Option<OsString>;

    /// Look up an environment variable as a non-empty UTF-8 string.
    fn get_str(&self, key: &str) -> Option<String> {
        self.get_os(key)
            .and_then(|value| value.into_string().ok())
            .filter(|value| !value.is_empty())
    }
}

/// Process environment reader backed by `std::env::var_os`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessEnv;

impl EnvLookup for ProcessEnv {
    fn get_os(&self, key: &str) -> Option<OsString> {
        std::env::var_os(key)
    }
}

/// Deterministic in-memory environment map for unit and integration tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MapEnv {
    vars: BTreeMap<String, OsString>,
}

impl MapEnv {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<OsString>) -> &mut Self {
        self.vars.insert(key.into(), value.into());
        self
    }

    #[must_use]
    pub fn with(mut self, key: impl Into<String>, value: impl Into<OsString>) -> Self {
        self.insert(key, value);
        self
    }
}

impl EnvLookup for MapEnv {
    fn get_os(&self, key: &str) -> Option<OsString> {
        self.vars.get(key).cloned()
    }
}

/// Owned cloneable environment source embedded in `AppContext` so commands remain lifetime-free
/// and testable with zero `unsafe` process-env mutation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum EnvSource {
    #[default]
    Process,
    Map(MapEnv),
}

impl EnvLookup for EnvSource {
    fn get_os(&self, key: &str) -> Option<OsString> {
        match self {
            Self::Process => ProcessEnv.get_os(key),
            Self::Map(map) => map.get_os(key),
        }
    }
}

/// Provenance of the resolved `HOMEBREW_PREFIX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrewPrefixSource {
    CliFlag,
    EnvVar,
    CurrentExeAncestor,
    BrewCommand,
    WellKnown,
    FallbackDefault,
}

/// Resolved application paths strictly honoring `HOME` and XDG overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPaths {
    pub home: PathBuf,
    pub xdg_config_home: PathBuf,
    pub xdg_state_home: PathBuf,
    pub xdg_cache_home: PathBuf,
    pub xdg_data_home: PathBuf,
    /// True when `XDG_CONFIG_HOME` is explicitly set to a path different from `$HOME/.config`.
    pub custom_xdg_config_home: bool,
    /// Optional explicit override from `OPENCODE_SKILLS_DIR`.
    pub opencode_skills_dir_override: Option<PathBuf>,
    pub brew_prefix: PathBuf,
    pub brew_prefix_source: BrewPrefixSource,
    pub project_dir: PathBuf,
}

impl AppPaths {
    /// Resolve application paths from the live process environment, `current_exe()`, and cwd.
    pub fn resolve(
        cli_brew_prefix: Option<&Path>,
        cli_project_dir: Option<&Path>,
        env: &dyn EnvLookup,
    ) -> Result<Self, AppError> {
        let current_exe = std::env::current_exe().ok();
        let cwd = std::env::current_dir().map_err(|err| {
            AppError::PathResolution(format!("failed to read current dir: {err}"))
        })?;
        let well_known: Vec<PathBuf> = WELL_KNOWN_BREW_PREFIXES.iter().map(PathBuf::from).collect();
        Self::resolve_with(
            cli_brew_prefix,
            cli_project_dir,
            &cwd,
            current_exe.as_deref(),
            env,
            probe_brew_prefix,
            &well_known,
        )
    }

    /// Fully injectable path resolver enforcing exact `HOME`/XDG and `HOMEBREW_PREFIX` precedence:
    /// `--brew-prefix` > `HOMEBREW_PREFIX` env > `current_exe()` ancestor containing `opt/`
    /// > `brew --prefix` > well-known prefixes (`/opt/homebrew`, `/usr/local`, `/home/linuxbrew/.linuxbrew`).
    pub fn resolve_with<F>(
        cli_brew_prefix: Option<&Path>,
        cli_project_dir: Option<&Path>,
        cwd: &Path,
        current_exe: Option<&Path>,
        env: &dyn EnvLookup,
        brew_probe: F,
        well_known_prefixes: &[PathBuf],
    ) -> Result<Self, AppError>
    where
        F: FnOnce() -> Option<PathBuf>,
    {
        let home = non_empty_path(env.get_os("HOME")).ok_or_else(|| {
            AppError::PathResolution("HOME environment variable is unset or empty".to_owned())
        })?;
        let home = anchor_configured_path(&home, cwd, "HOME")?;
        let env_path = |key: &str| {
            non_empty_path(env.get_os(key))
                .map(|path| anchor_configured_path(&path, cwd, key))
                .transpose()
        };

        let default_config_home = home.join(".config");
        let explicit_xdg_config = env_path("XDG_CONFIG_HOME")?;
        let custom_xdg_config_home = explicit_xdg_config
            .as_ref()
            .is_some_and(|dir| dir != &default_config_home);
        let xdg_config_home = explicit_xdg_config.unwrap_or(default_config_home);

        let xdg_state_home =
            env_path("XDG_STATE_HOME")?.unwrap_or_else(|| home.join(".local/state"));
        let xdg_cache_home = env_path("XDG_CACHE_HOME")?.unwrap_or_else(|| home.join(".cache"));
        let xdg_data_home = env_path("XDG_DATA_HOME")?.unwrap_or_else(|| home.join(".local/share"));

        let opencode_skills_dir_override = env_path("OPENCODE_SKILLS_DIR")?;

        let (brew_prefix, brew_prefix_source) = resolve_brew_prefix(
            cli_brew_prefix,
            env,
            current_exe,
            brew_probe,
            well_known_prefixes,
        );
        let brew_prefix_label = match brew_prefix_source {
            BrewPrefixSource::CliFlag => "--brew-prefix",
            BrewPrefixSource::EnvVar => "HOMEBREW_PREFIX",
            _ => "Homebrew prefix",
        };
        let brew_prefix = anchor_configured_path(&brew_prefix, cwd, brew_prefix_label)?;

        let project_dir = match cli_project_dir {
            Some(dir) if dir.is_absolute() => dir.to_path_buf(),
            Some(dir) => cwd.join(dir),
            None => cwd.to_path_buf(),
        };

        Ok(Self {
            home,
            xdg_config_home,
            xdg_state_home,
            xdg_cache_home,
            xdg_data_home,
            custom_xdg_config_home,
            opencode_skills_dir_override,
            brew_prefix,
            brew_prefix_source,
            project_dir,
        })
    }

    #[must_use]
    pub fn app_config_dir(&self) -> PathBuf {
        self.xdg_config_home.join("aitools-skills")
    }

    #[must_use]
    pub fn user_config_file(&self) -> PathBuf {
        self.app_config_dir().join("config.toml")
    }

    #[must_use]
    pub fn project_config_file(&self) -> PathBuf {
        self.project_dir.join("aitools-skills.toml")
    }

    #[must_use]
    pub fn app_state_dir(&self) -> PathBuf {
        self.xdg_state_home.join("aitools-skills")
    }

    #[must_use]
    pub fn ledger_lock_file(&self) -> PathBuf {
        self.app_state_dir().join(".lock")
    }

    #[must_use]
    pub fn user_ledger_file(&self) -> PathBuf {
        self.app_state_dir().join("ledger-user.json")
    }

    /// Deterministic hash-keyed project ledger inside `XDG_STATE_HOME` so git repos stay clean.
    #[must_use]
    pub fn project_ledger_file(&self, project_root: &Path) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(project_root.to_string_lossy().as_bytes());
        let digest = hasher.finalize();
        let mut short_hex = String::with_capacity(16);
        for byte in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(short_hex, "{byte:02x}");
        }
        self.app_state_dir()
            .join("projects")
            .join(format!("{short_hex}.json"))
    }

    #[must_use]
    pub fn app_cache_dir(&self) -> PathBuf {
        self.xdg_cache_home.join("aitools-skills")
    }

    #[must_use]
    pub fn phase1_packages_cache_dir(&self) -> PathBuf {
        self.app_cache_dir().join("packages")
    }

    #[must_use]
    pub fn app_data_dir(&self) -> PathBuf {
        self.xdg_data_home.join("aitools-skills")
    }

    #[must_use]
    pub fn brew_opt_dir(&self) -> PathBuf {
        self.brew_prefix.join("opt")
    }

    #[must_use]
    pub fn brew_cellar_dir(&self) -> PathBuf {
        self.brew_prefix.join("Cellar")
    }

    #[must_use]
    pub fn user_apm_dir(&self) -> PathBuf {
        self.home.join(".apm")
    }

    #[must_use]
    pub fn user_apm_manifest(&self) -> PathBuf {
        self.user_apm_dir().join("apm.yml")
    }

    #[must_use]
    pub fn project_apm_manifest(&self) -> PathBuf {
        self.project_dir.join("apm.yml")
    }
}

fn non_empty_path(value: Option<OsString>) -> Option<PathBuf> {
    value.filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn anchor_configured_path(path: &Path, cwd: &Path, label: &str) -> Result<PathBuf, AppError> {
    let anchored = cwd.join(path);
    if anchored
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(AppError::PathResolution(format!(
            "{label} contains a parent-directory component"
        )));
    }
    if !anchored.is_absolute() {
        return Err(AppError::PathResolution(format!(
            "cannot resolve {label} to an absolute path"
        )));
    }
    Ok(anchored.components().collect())
}

fn resolve_brew_prefix<F>(
    cli_brew_prefix: Option<&Path>,
    env: &dyn EnvLookup,
    current_exe: Option<&Path>,
    brew_probe: F,
    well_known_prefixes: &[PathBuf],
) -> (PathBuf, BrewPrefixSource)
where
    F: FnOnce() -> Option<PathBuf>,
{
    // 1. Explicit `--brew-prefix` CLI flag.
    if let Some(prefix) = cli_brew_prefix.filter(|p| !p.as_os_str().is_empty()) {
        return (prefix.to_path_buf(), BrewPrefixSource::CliFlag);
    }

    // 2. `HOMEBREW_PREFIX` environment variable.
    if let Some(prefix) = non_empty_path(env.get_os("HOMEBREW_PREFIX")) {
        return (prefix, BrewPrefixSource::EnvVar);
    }

    // 3. Relocatable `current_exe()` ancestor containing `opt/`.
    if let Some(prefix) = current_exe.and_then(brew_prefix_from_exe) {
        return (prefix, BrewPrefixSource::CurrentExeAncestor);
    }

    // 4. `brew --prefix` probe.
    if let Some(prefix) = brew_probe().filter(|p| !p.as_os_str().is_empty()) {
        return (prefix, BrewPrefixSource::BrewCommand);
    }

    // 5. Well-known Homebrew prefixes existing on disk.
    for candidate in well_known_prefixes {
        if candidate.is_dir() {
            return (candidate.clone(), BrewPrefixSource::WellKnown);
        }
    }

    // 6. Platform default fallback when no prefix exists on disk yet.
    let fallback = well_known_prefixes
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(default_platform_brew_prefix()));
    (fallback, BrewPrefixSource::FallbackDefault)
}

/// Derive a relocatable Homebrew prefix from an executable path without spawning Ruby `brew`.
///
/// Recognizes:
/// - `<prefix>/bin/<exe>` where `<prefix>/opt` is a directory
/// - `<prefix>/Cellar/<formula>/<version>/bin/<exe>` where `<prefix>/opt` is a directory
/// - `<prefix>/opt/<formula>/bin/<exe>` where `<prefix>/opt` is a directory
///
/// Rejects filesystem root `/` (where `/opt` may exist as a system directory).
#[must_use]
pub fn brew_prefix_from_exe(exe_path: &Path) -> Option<PathBuf> {
    let bin_dir = exe_path.parent()?;
    if bin_dir.file_name().and_then(|s| s.to_str()) != Some("bin") {
        return None;
    }

    let parent_of_bin = bin_dir.parent()?;

    // Case A: `<prefix>/bin/<exe>`
    if is_valid_brew_prefix_candidate(parent_of_bin) {
        return Some(parent_of_bin.to_path_buf());
    }

    // Case B: `<prefix>/opt/<formula>/bin/<exe>`
    if let Some(maybe_opt) = parent_of_bin.parent()
        && maybe_opt.file_name().and_then(|s| s.to_str()) == Some("opt")
        && let Some(prefix) = maybe_opt.parent()
        && is_valid_brew_prefix_candidate(prefix)
    {
        return Some(prefix.to_path_buf());
    }

    // Case C: `<prefix>/Cellar/<formula>/<version>/bin/<exe>`
    if let Some(formula_dir) = parent_of_bin.parent()
        && let Some(cellar_dir) = formula_dir.parent()
        && cellar_dir.file_name().and_then(|s| s.to_str()) == Some("Cellar")
        && let Some(prefix) = cellar_dir.parent()
        && is_valid_brew_prefix_candidate(prefix)
    {
        return Some(prefix.to_path_buf());
    }

    None
}

fn is_valid_brew_prefix_candidate(candidate: &Path) -> bool {
    // Reject `/` or relative empty prefixes; require `<prefix>/opt` directory to exist.
    let is_root_only = candidate
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Prefix(_)));
    if is_root_only {
        return false;
    }
    candidate.join("opt").is_dir()
}

fn probe_brew_prefix() -> Option<PathBuf> {
    let output = Command::new("brew").arg("--prefix").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

#[must_use]
const fn default_platform_brew_prefix() -> &'static str {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "/opt/homebrew"
    } else if cfg!(target_os = "macos") {
        "/usr/local"
    } else {
        "/home/linuxbrew/.linuxbrew"
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn xdg_and_home_env_overrides_are_respected() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let cfg = tmp.path().join("custom-config");
        let state = tmp.path().join("custom-state");
        let cache = tmp.path().join("custom-cache");
        let data = tmp.path().join("custom-data");

        let env = MapEnv::new()
            .with("HOME", &home)
            .with("XDG_CONFIG_HOME", &cfg)
            .with("XDG_STATE_HOME", &state)
            .with("XDG_CACHE_HOME", &cache)
            .with("XDG_DATA_HOME", &data);

        let resolved = AppPaths::resolve_with(
            Some(&tmp.path().join("brew")),
            None,
            tmp.path(),
            None,
            &env,
            || None,
            &[],
        )?;

        assert_eq!(resolved.home, home);
        assert_eq!(resolved.xdg_config_home, cfg);
        assert_eq!(resolved.xdg_state_home, state);
        assert_eq!(resolved.xdg_cache_home, cache);
        assert_eq!(resolved.xdg_data_home, data);
        assert!(resolved.custom_xdg_config_home);
        assert_eq!(
            resolved.user_config_file(),
            cfg.join("aitools-skills").join("config.toml")
        );
        assert_eq!(
            resolved.user_ledger_file(),
            state.join("aitools-skills").join("ledger-user.json")
        );
        Ok(())
    }

    #[test]
    fn anchors_relative_overrides_to_cwd_without_resolving_opt()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let cwd = tmp.path();
        #[cfg(unix)]
        {
            fs::create_dir_all(cwd.join("cli-brew/opt"))?;
            fs::create_dir_all(cwd.join("cli-brew/Cellar/formula/1"))?;
            std::os::unix::fs::symlink("../Cellar/formula/1", cwd.join("cli-brew/opt/alias"))?;
        }
        let env = MapEnv::new()
            .with("HOME", "user")
            .with("HOMEBREW_PREFIX", "env-brew")
            .with("XDG_CONFIG_HOME", "./user/.config")
            .with("XDG_STATE_HOME", "state")
            .with("XDG_CACHE_HOME", "cache")
            .with("XDG_DATA_HOME", "data")
            .with("OPENCODE_SKILLS_DIR", "opencode/./skills");
        let resolved = AppPaths::resolve_with(
            Some(Path::new("cli-brew/opt/alias")),
            None,
            cwd,
            None,
            &env,
            || None,
            &[],
        )?;
        assert_eq!(resolved.brew_prefix, cwd.join("cli-brew/opt/alias"));
        assert_eq!(resolved.brew_prefix_source, BrewPrefixSource::CliFlag);
        assert_eq!(resolved.home, cwd.join("user"));
        assert_eq!(resolved.xdg_config_home, cwd.join("user/.config"));
        assert!(!resolved.custom_xdg_config_home);
        assert_eq!(resolved.xdg_state_home, cwd.join("state"));
        assert_eq!(resolved.xdg_cache_home, cwd.join("cache"));
        assert_eq!(resolved.xdg_data_home, cwd.join("data"));
        assert_eq!(
            resolved.opencode_skills_dir_override,
            Some(cwd.join("opencode/skills"))
        );

        let resolved = AppPaths::resolve_with(None, None, cwd, None, &env, || None, &[])?;
        assert_eq!(resolved.brew_prefix, cwd.join("env-brew"));
        assert_eq!(resolved.brew_prefix_source, BrewPrefixSource::EnvVar);
        Ok(())
    }

    #[test]
    fn rejects_parent_components_in_configured_paths() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let cwd = tmp.path();
        let base_env = MapEnv::new().with("HOME", "home");
        for key in [
            "HOME",
            "HOMEBREW_PREFIX",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "OPENCODE_SKILLS_DIR",
        ] {
            let env = base_env.clone().with(key, "missing/../path");
            assert!(matches!(
                AppPaths::resolve_with(None, None, cwd, None, &env, || None, &[]),
                Err(AppError::PathResolution(message)) if message.contains(key)
            ));
        }
        let bad_prefix = cwd.join("missing/../brew");
        assert!(matches!(
            AppPaths::resolve_with(Some(&bad_prefix), None, cwd, None, &base_env, || None, &[]),
            Err(AppError::PathResolution(message)) if message.contains("--brew-prefix")
        ));
        Ok(())
    }

    #[test]
    fn brew_prefix_precedence_cli_over_env_over_current_exe_over_brew_over_well_known()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");

        let cli_prefix = tmp.path().join("cli-brew");
        let env_prefix = tmp.path().join("env-brew");
        let exe_prefix = tmp.path().join("exe-brew");
        let brew_cmd_prefix = tmp.path().join("cmd-brew");
        let well_known_prefix = tmp.path().join("well-known-brew");

        fs::create_dir_all(exe_prefix.join("opt"))?;
        fs::create_dir_all(exe_prefix.join("Cellar/aitools-skills/0.1.0/bin"))?;
        fs::create_dir_all(&well_known_prefix)?;

        let cellar_exe = exe_prefix.join("Cellar/aitools-skills/0.1.0/bin/aitools-skills");
        let bin_exe = exe_prefix.join("bin/aitools-skills");

        let env_with_brew = MapEnv::new()
            .with("HOME", &home)
            .with("HOMEBREW_PREFIX", &env_prefix);
        let env_without_brew = MapEnv::new().with("HOME", &home);
        let well_known = vec![well_known_prefix.clone()];

        // 1. CLI flag wins over everything.
        let r1 = AppPaths::resolve_with(
            Some(&cli_prefix),
            None,
            tmp.path(),
            Some(&cellar_exe),
            &env_with_brew,
            || Some(brew_cmd_prefix.clone()),
            &well_known,
        )?;
        assert_eq!(r1.brew_prefix, cli_prefix);
        assert_eq!(r1.brew_prefix_source, BrewPrefixSource::CliFlag);

        // 2. HOMEBREW_PREFIX env wins over current_exe().
        let r2 = AppPaths::resolve_with(
            None,
            None,
            tmp.path(),
            Some(&cellar_exe),
            &env_with_brew,
            || Some(brew_cmd_prefix.clone()),
            &well_known,
        )?;
        assert_eq!(r2.brew_prefix, env_prefix);
        assert_eq!(r2.brew_prefix_source, BrewPrefixSource::EnvVar);

        // 3a. current_exe() in `<prefix>/Cellar/<f>/<v>/bin/<exe>` wins over brew probe.
        let r3a = AppPaths::resolve_with(
            None,
            None,
            tmp.path(),
            Some(&cellar_exe),
            &env_without_brew,
            || Some(brew_cmd_prefix.clone()),
            &well_known,
        )?;
        assert_eq!(r3a.brew_prefix, exe_prefix);
        assert_eq!(r3a.brew_prefix_source, BrewPrefixSource::CurrentExeAncestor);

        // 3b. current_exe() in `<prefix>/bin/<exe>` also resolves `<prefix>`.
        let r3b = AppPaths::resolve_with(
            None,
            None,
            tmp.path(),
            Some(&bin_exe),
            &env_without_brew,
            || Some(brew_cmd_prefix.clone()),
            &well_known,
        )?;
        assert_eq!(r3b.brew_prefix, exe_prefix);
        assert_eq!(r3b.brew_prefix_source, BrewPrefixSource::CurrentExeAncestor);

        // 4. `brew --prefix` probe wins over well-known prefixes.
        let r4 = AppPaths::resolve_with(
            None,
            None,
            tmp.path(),
            Some(Path::new("/tmp/unrelated/bin/aitools-skills")),
            &env_without_brew,
            || Some(brew_cmd_prefix.clone()),
            &well_known,
        )?;
        assert_eq!(r4.brew_prefix, brew_cmd_prefix);
        assert_eq!(r4.brew_prefix_source, BrewPrefixSource::BrewCommand);

        // 5. Well-known existing prefix wins when brew probe fails.
        let r5 = AppPaths::resolve_with(
            None,
            None,
            tmp.path(),
            None,
            &env_without_brew,
            || None,
            &well_known,
        )?;
        assert_eq!(r5.brew_prefix, well_known_prefix);
        assert_eq!(r5.brew_prefix_source, BrewPrefixSource::WellKnown);

        Ok(())
    }

    #[test]
    fn root_slash_is_never_returned_as_brew_prefix() {
        assert_eq!(brew_prefix_from_exe(Path::new("/bin/aitools-skills")), None);
    }
}
