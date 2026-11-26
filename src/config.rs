use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cli::{ColorChoice, Command, GlobalArgs};
use crate::error::AppError;
use crate::paths::{AppPaths, EnvLookup};
use crate::targets::{BackendChoice, Scope};

/// Default Homebrew tap scanned for installed skill formulae.
pub const DEFAULT_TAP: &str = "artagon/aitools";

/// Current opt-in TOML config schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Opt-in TOML configuration file (`$XDG_CONFIG_HOME/aitools-skills/config.toml` or `--config`).
///
/// Absent default files are treated as a no-op. This crate never auto-creates or writes config files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub schema_version: Option<u32>,
    pub tap: Option<String>,
    pub scope: Option<Scope>,
    pub backend: Option<BackendChoice>,
    pub targets: Option<Vec<String>>,
    pub all_detected: Option<bool>,
    pub legacy_skill_paths: Option<bool>,
    pub antigravity_ide: Option<bool>,
    pub include_generic: Option<bool>,
    pub contributor: Option<bool>,
    pub dedupe_identical: Option<bool>,
    pub offline: Option<bool>,
    pub strict: Option<bool>,
    #[serde(alias = "formulae")]
    pub only: Option<Vec<String>>,
    pub exclude: Option<Vec<String>>,
    pub prefer: Option<Vec<String>>,
}

impl FileConfig {
    /// Parse and validate a TOML config document without performing filesystem writes.
    pub fn parse_toml(raw: &str, source_label: &str) -> Result<Self, AppError> {
        let parsed: Self = toml::from_str(raw)?;
        if let Some(version) = parsed.schema_version
            && version != CONFIG_SCHEMA_VERSION
        {
            return Err(AppError::Config(format!(
                "unsupported config schema_version {version} in `{source_label}` (expected {CONFIG_SCHEMA_VERSION})"
            )));
        }
        Ok(parsed)
    }

    /// Overlay higher-precedence config values (e.g. project config over user config).
    #[must_use]
    pub fn overlay(&self, higher: &Self) -> Self {
        Self {
            schema_version: higher.schema_version.or(self.schema_version),
            tap: higher.tap.clone().or_else(|| self.tap.clone()),
            scope: higher.scope.or(self.scope),
            backend: higher.backend.or(self.backend),
            targets: higher.targets.clone().or_else(|| self.targets.clone()),
            all_detected: higher.all_detected.or(self.all_detected),
            legacy_skill_paths: higher.legacy_skill_paths.or(self.legacy_skill_paths),
            antigravity_ide: higher.antigravity_ide.or(self.antigravity_ide),
            include_generic: higher.include_generic.or(self.include_generic),
            contributor: higher.contributor.or(self.contributor),
            dedupe_identical: higher.dedupe_identical.or(self.dedupe_identical),
            offline: higher.offline.or(self.offline),
            strict: higher.strict.or(self.strict),
            only: higher.only.clone().or_else(|| self.only.clone()),
            exclude: higher.exclude.clone().or_else(|| self.exclude.clone()),
            prefer: higher.prefer.clone().or_else(|| self.prefer.clone()),
        }
    }
}

/// Result of reading opt-in TOML config file(s) from disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedConfig {
    pub loaded_paths: Vec<PathBuf>,
    pub merged: FileConfig,
}

/// CLI-layer overrides extracted from parsed arguments before env/config merging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub tap: Option<String>,
    pub scope: Option<Scope>,
    pub backend: Option<BackendChoice>,
    pub targets: Option<Vec<String>>,
    pub all_detected: Option<bool>,
    pub formulae: Option<Vec<String>>,
    pub exclude: Option<Vec<String>>,
    pub prefer: Option<Vec<String>>,
    pub legacy_skill_paths: Option<bool>,
    pub antigravity_ide: Option<bool>,
    pub include_generic: Option<bool>,
    pub contributor: Option<bool>,
    pub dedupe_identical: Option<bool>,
    pub dry_run: Option<bool>,
    pub offline: Option<bool>,
    pub force: Option<bool>,
    pub strict: Option<bool>,
    pub json: Option<bool>,
    pub quiet: Option<bool>,
    pub verbose: Option<bool>,
    pub color: Option<ColorChoice>,
}

impl CliOverrides {
    /// Extract CLI overrides from global and subcommand arguments.
    #[must_use]
    pub fn from_args(global: &GlobalArgs, command: &Command) -> Self {
        let (prefer, dedupe_identical, contributor, antigravity_ide) = match command {
            Command::Sync(args) => (
                non_empty_vec(&args.prefer),
                bool_flag(args.dedupe_identical),
                bool_flag(args.contributor),
                bool_flag(args.antigravity_ide),
            ),
            Command::Diff(args) => (
                non_empty_vec(&args.prefer),
                bool_flag(args.dedupe_identical),
                bool_flag(args.contributor),
                bool_flag(args.antigravity_ide),
            ),
            _ => (None, None, None, None),
        };

        let legacy_skill_paths = if global.legacy_skill_paths {
            Some(true)
        } else if global.no_legacy_skill_paths {
            Some(false)
        } else {
            None
        };

        let include_generic = if global.include_generic {
            Some(true)
        } else if global.no_include_generic {
            Some(false)
        } else {
            None
        };

        Self {
            tap: global.tap.clone(),
            scope: global.scope,
            backend: global.backend,
            targets: non_empty_vec(&global.target),
            all_detected: bool_flag(global.all_detected),
            formulae: non_empty_vec(&global.formula),
            exclude: non_empty_vec(&global.exclude),
            prefer,
            legacy_skill_paths,
            antigravity_ide,
            include_generic,
            contributor,
            dedupe_identical,
            dry_run: bool_flag(global.dry_run),
            offline: bool_flag(global.offline),
            force: bool_flag(global.force),
            strict: bool_flag(global.strict),
            json: bool_flag(global.json),
            quiet: bool_flag(global.quiet),
            verbose: bool_flag(global.verbose),
            color: global.color,
        }
    }
}

/// Fully resolved effective configuration following strict `CLI > env > config > default` precedence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveConfig {
    pub tap: String,
    pub scope: Scope,
    pub backend: BackendChoice,
    pub targets: Vec<String>,
    pub all_detected: bool,
    pub formulae: Vec<String>,
    pub exclude: Vec<String>,
    pub prefer: Vec<String>,
    pub legacy_skill_paths: bool,
    pub antigravity_ide: bool,
    pub include_generic: bool,
    pub contributor: bool,
    pub dedupe_identical: bool,
    pub dry_run: bool,
    pub offline: bool,
    pub force: bool,
    pub strict: bool,
    pub json: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub color: ColorChoice,
    pub loaded_config_paths: Vec<PathBuf>,
}

impl Default for EffectiveConfig {
    fn default() -> Self {
        Self {
            tap: DEFAULT_TAP.to_owned(),
            scope: Scope::User,
            backend: BackendChoice::Auto,
            targets: Vec::new(),
            all_detected: false,
            formulae: Vec::new(),
            exclude: Vec::new(),
            prefer: Vec::new(),
            legacy_skill_paths: false,
            antigravity_ide: false,
            include_generic: false,
            contributor: false,
            dedupe_identical: false,
            dry_run: false,
            offline: false,
            force: false,
            strict: false,
            json: false,
            quiet: false,
            verbose: false,
            color: ColorChoice::Auto,
            loaded_config_paths: Vec::new(),
        }
    }
}

/// Load opt-in TOML config file(s) from disk without ever creating or writing files.
///
/// - If `explicit_config` (or `HOMEBREW_AITOOLS_CONFIG`) is set, the file MUST exist or an error is returned.
/// - Otherwise, missing default user/project config files are silently ignored (no-op).
pub fn load_config_files(
    paths: &AppPaths,
    explicit_config: Option<&Path>,
    cli_scope: Option<Scope>,
    env: &dyn EnvLookup,
) -> Result<LoadedConfig, AppError> {
    let env_config = env.get_os("HOMEBREW_AITOOLS_CONFIG").and_then(|value| {
        if value.is_empty() {
            None
        } else {
            Some(PathBuf::from(value))
        }
    });

    if let Some(path) = explicit_config.or(env_config.as_deref()) {
        if !path.exists() {
            return Err(AppError::Config(format!(
                "explicit config file does not exist: {}",
                path.display()
            )));
        }
        let parsed = read_toml_file(path)?;
        return Ok(LoadedConfig {
            loaded_paths: vec![path.to_path_buf()],
            merged: parsed,
        });
    }

    let mut loaded_paths = Vec::new();
    let mut merged = FileConfig::default();

    let user_path = paths.user_config_file();
    if user_path.exists() {
        merged = read_toml_file(&user_path)?;
        loaded_paths.push(user_path);
    }

    // Determine effective scope to decide whether to overlay project-local `aitools-skills.toml`.
    let env_scope = parse_env_scope(env)?;
    let preliminary_scope = cli_scope.or(env_scope).or(merged.scope).unwrap_or_default();

    if preliminary_scope == Scope::Project {
        let project_path = paths.project_config_file();
        if project_path.exists() {
            let project_cfg = read_toml_file(&project_path)?;
            merged = merged.overlay(&project_cfg);
            loaded_paths.push(project_path);
        }
    }

    Ok(LoadedConfig {
        loaded_paths,
        merged,
    })
}

/// Merge CLI overrides, environment variables (`HOMEBREW_AITOOLS_*`), config file, and defaults.
///
/// Precedence: `CLI > env > config > default`.
pub fn resolve_effective_config(
    cli: &CliOverrides,
    env: &dyn EnvLookup,
    loaded: &LoadedConfig,
) -> Result<EffectiveConfig, AppError> {
    let cfg = &loaded.merged;

    let tap = cli
        .tap
        .clone()
        .or_else(|| env.get_str("HOMEBREW_AITOOLS_TAP"))
        .or_else(|| cfg.tap.clone())
        .unwrap_or_else(|| DEFAULT_TAP.to_owned());

    let scope = cli
        .scope
        .or(parse_env_scope(env)?)
        .or(cfg.scope)
        .unwrap_or(Scope::User);

    let backend = cli
        .backend
        .or(parse_env_backend(env)?)
        .or(cfg.backend)
        .unwrap_or(BackendChoice::Auto);

    let targets = cli
        .targets
        .clone()
        .or_else(|| parse_env_list(env, "HOMEBREW_AITOOLS_TARGETS"))
        .or_else(|| cfg.targets.clone())
        .unwrap_or_default();

    let all_detected = cli
        .all_detected
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_ALL_DETECTED")?)
        .or(cfg.all_detected)
        .unwrap_or(false);

    let formulae = cli
        .formulae
        .clone()
        .or_else(|| parse_env_list(env, "HOMEBREW_AITOOLS_FORMULAE"))
        .or_else(|| cfg.only.clone())
        .unwrap_or_default();

    let exclude = cli
        .exclude
        .clone()
        .or_else(|| parse_env_list(env, "HOMEBREW_AITOOLS_EXCLUDE"))
        .or_else(|| cfg.exclude.clone())
        .unwrap_or_default();

    let prefer = cli
        .prefer
        .clone()
        .or_else(|| parse_env_list(env, "HOMEBREW_AITOOLS_PREFER"))
        .or_else(|| cfg.prefer.clone())
        .unwrap_or_default();

    let legacy_skill_paths = cli
        .legacy_skill_paths
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_LEGACY_SKILL_PATHS")?)
        .or(cfg.legacy_skill_paths)
        .unwrap_or(false);

    let antigravity_ide = cli
        .antigravity_ide
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_ANTIGRAVITY_IDE")?)
        .or(cfg.antigravity_ide)
        .unwrap_or(false);

    let include_generic = cli
        .include_generic
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_INCLUDE_GENERIC")?)
        .or(cfg.include_generic)
        .unwrap_or(false);

    let contributor = cli
        .contributor
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_CONTRIBUTOR")?)
        .or(cfg.contributor)
        .unwrap_or(false);

    let dedupe_identical = cli
        .dedupe_identical
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_DEDUPE_IDENTICAL")?)
        .or(cfg.dedupe_identical)
        .unwrap_or(false);

    let dry_run = cli
        .dry_run
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_DRY_RUN")?)
        .unwrap_or(false);

    let offline = cli
        .offline
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_OFFLINE")?)
        .or(cfg.offline)
        .unwrap_or(false);

    let force = cli
        .force
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_FORCE")?)
        .unwrap_or(false);

    let strict = cli
        .strict
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_STRICT")?)
        .or(cfg.strict)
        .unwrap_or(false);

    let json = cli
        .json
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_JSON")?)
        .unwrap_or(false);

    let quiet = cli
        .quiet
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_QUIET")?)
        .unwrap_or(false);

    let verbose = cli
        .verbose
        .or(parse_env_bool(env, "HOMEBREW_AITOOLS_VERBOSE")?)
        .unwrap_or(false);

    let color = cli
        .color
        .or(parse_env_color(env)?)
        .unwrap_or(ColorChoice::Auto);

    Ok(EffectiveConfig {
        tap,
        scope,
        backend,
        targets,
        all_detected,
        formulae,
        exclude,
        prefer,
        legacy_skill_paths,
        antigravity_ide,
        include_generic,
        contributor,
        dedupe_identical,
        dry_run,
        offline,
        force,
        strict,
        json,
        quiet,
        verbose,
        color,
        loaded_config_paths: loaded.loaded_paths.clone(),
    })
}

fn read_toml_file(path: &Path) -> Result<FileConfig, AppError> {
    let raw = fs::read_to_string(path).map_err(|err| AppError::io(path, err))?;
    FileConfig::parse_toml(&raw, &path.display().to_string())
}

fn bool_flag(flag: bool) -> Option<bool> {
    flag.then_some(true)
}

fn non_empty_vec(items: &[String]) -> Option<Vec<String>> {
    if items.is_empty() {
        None
    } else {
        Some(items.to_vec())
    }
}

fn parse_env_list(env: &dyn EnvLookup, key: &str) -> Option<Vec<String>> {
    let raw = env.get_str(key)?;
    let items: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if items.is_empty() { None } else { Some(items) }
}

fn parse_env_bool(env: &dyn EnvLookup, key: &str) -> Result<Option<bool>, AppError> {
    let Some(raw) = env.get_str(key) else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        other => Err(AppError::Config(format!(
            "invalid boolean value `{other}` for environment variable `{key}`"
        ))),
    }
}

fn parse_env_scope(env: &dyn EnvLookup) -> Result<Option<Scope>, AppError> {
    let Some(raw) = env.get_str("HOMEBREW_AITOOLS_SCOPE") else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" => Ok(Some(Scope::User)),
        "project" => Ok(Some(Scope::Project)),
        other => Err(AppError::Config(format!(
            "invalid scope `{other}` in HOMEBREW_AITOOLS_SCOPE (expected `user` or `project`)"
        ))),
    }
}

fn parse_env_backend(env: &dyn EnvLookup) -> Result<Option<BackendChoice>, AppError> {
    let Some(raw) = env.get_str("HOMEBREW_AITOOLS_BACKEND") else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(Some(BackendChoice::Auto)),
        "apm" => Ok(Some(BackendChoice::Apm)),
        "symlink" => Ok(Some(BackendChoice::Symlink)),
        other => Err(AppError::Config(format!(
            "invalid backend `{other}` in HOMEBREW_AITOOLS_BACKEND (expected `auto`, `apm`, or `symlink`)"
        ))),
    }
}

fn parse_env_color(env: &dyn EnvLookup) -> Result<Option<ColorChoice>, AppError> {
    let Some(raw) = env.get_str("HOMEBREW_AITOOLS_COLOR") else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(Some(ColorChoice::Auto)),
        "always" => Ok(Some(ColorChoice::Always)),
        "never" => Ok(Some(ColorChoice::Never)),
        other => Err(AppError::Config(format!(
            "invalid color mode `{other}` in HOMEBREW_AITOOLS_COLOR (expected `auto`, `always`, or `never`)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use crate::paths::{AppPaths, MapEnv};

    use super::*;

    #[test]
    fn absent_default_config_is_noop_and_never_auto_writes()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let cfg_home = tmp.path().join("xdg-config");
        let env = MapEnv::new()
            .with("HOME", &home)
            .with("XDG_CONFIG_HOME", &cfg_home);
        let paths = AppPaths::resolve_with(
            Some(&tmp.path().join("brew")),
            None,
            tmp.path(),
            None,
            &env,
            || None,
            &[],
        )?;

        let loaded = load_config_files(&paths, None, None, &env)?;
        assert!(loaded.loaded_paths.is_empty());
        assert_eq!(loaded.merged, FileConfig::default());
        assert!(!paths.user_config_file().exists());
        assert!(!paths.app_config_dir().exists());
        Ok(())
    }

    #[test]
    fn absent_explicit_config_returns_error() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let env = MapEnv::new().with("HOME", tmp.path().join("home"));
        let paths = AppPaths::resolve_with(
            Some(&tmp.path().join("brew")),
            None,
            tmp.path(),
            None,
            &env,
            || None,
            &[],
        )?;

        let missing = tmp.path().join("does-not-exist.toml");
        let result = load_config_files(&paths, Some(&missing), None, &env);
        assert!(matches!(result, Err(AppError::Config(_))));
        Ok(())
    }

    #[test]
    fn strict_precedence_cli_over_env_over_config_over_default()
    -> Result<(), Box<dyn std::error::Error>> {
        let file_cfg = FileConfig::parse_toml(
            r#"
schema_version = 1
tap = "config/tap"
scope = "project"
backend = "apm"
targets = ["claude"]
legacy_skill_paths = true
include_generic = true
strict = true
"#,
            "config.toml",
        )?;
        let loaded = LoadedConfig {
            loaded_paths: vec![PathBuf::from("config.toml")],
            merged: file_cfg,
        };

        // 1. Default only (empty config, empty env, empty CLI).
        let empty_env = MapEnv::new();
        let default_eff = resolve_effective_config(
            &CliOverrides::default(),
            &empty_env,
            &LoadedConfig::default(),
        )?;
        assert_eq!(default_eff.tap, DEFAULT_TAP);
        assert_eq!(default_eff.scope, Scope::User);
        assert_eq!(default_eff.backend, BackendChoice::Auto);
        assert!(!default_eff.legacy_skill_paths);
        assert!(!default_eff.strict);

        // 2. Config beats default.
        let cfg_eff = resolve_effective_config(&CliOverrides::default(), &empty_env, &loaded)?;
        assert_eq!(cfg_eff.tap, "config/tap");
        assert_eq!(cfg_eff.scope, Scope::Project);
        assert_eq!(cfg_eff.backend, BackendChoice::Apm);
        assert_eq!(cfg_eff.targets, vec!["claude"]);
        assert!(cfg_eff.legacy_skill_paths);
        assert!(cfg_eff.include_generic);
        assert!(cfg_eff.strict);

        // 3. Env beats config.
        let env = MapEnv::new()
            .with("HOMEBREW_AITOOLS_TAP", "env/tap")
            .with("HOMEBREW_AITOOLS_SCOPE", "user")
            .with("HOMEBREW_AITOOLS_BACKEND", "symlink")
            .with("HOMEBREW_AITOOLS_TARGETS", "codex,gemini")
            .with("HOMEBREW_AITOOLS_LEGACY_SKILL_PATHS", "false")
            .with("HOMEBREW_AITOOLS_STRICT", "0");
        let env_eff = resolve_effective_config(&CliOverrides::default(), &env, &loaded)?;
        assert_eq!(env_eff.tap, "env/tap");
        assert_eq!(env_eff.scope, Scope::User);
        assert_eq!(env_eff.backend, BackendChoice::Symlink);
        assert_eq!(env_eff.targets, vec!["codex", "gemini"]);
        assert!(!env_eff.legacy_skill_paths);
        assert!(!env_eff.strict);
        // Unset in env falls back to config.
        assert!(env_eff.include_generic);

        // 4. CLI beats env and config.
        let cli = CliOverrides {
            tap: Some("cli/tap".to_owned()),
            scope: Some(Scope::Project),
            backend: Some(BackendChoice::Auto),
            targets: Some(vec!["antigravity".to_owned()]),
            legacy_skill_paths: Some(true),
            include_generic: Some(false),
            strict: Some(true),
            ..CliOverrides::default()
        };
        let cli_eff = resolve_effective_config(&cli, &env, &loaded)?;
        assert_eq!(cli_eff.tap, "cli/tap");
        assert_eq!(cli_eff.scope, Scope::Project);
        assert_eq!(cli_eff.backend, BackendChoice::Auto);
        assert_eq!(cli_eff.targets, vec!["antigravity"]);
        assert!(cli_eff.legacy_skill_paths);
        assert!(!cli_eff.include_generic);
        assert!(cli_eff.strict);
        Ok(())
    }
}
