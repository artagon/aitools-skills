use std::path::PathBuf;

use clap::builder::BoolishValueParser;
use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use serde::{Deserialize, Serialize};

use crate::targets::{BackendChoice, Scope};

/// Terminal color preference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

/// Offline-first Homebrew agent skill registrar for `artagon/aitools`.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "aitools-skills",
    version,
    about = "Offline-first Homebrew agent skill registrar for artagon/aitools",
    long_about = None,
    propagate_version = true
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Command,
}

/// Global options shared across subcommands with `HOMEBREW_AITOOLS_*` env bindings.
#[derive(Debug, Clone, Default, Args)]
pub struct GlobalArgs {
    /// Homebrew tap name to discover skill formulae from (default: artagon/aitools).
    #[arg(long, global = true, env = "HOMEBREW_AITOOLS_TAP", value_name = "TAP")]
    pub tap: Option<String>,

    /// Installation scope: user (default) or project.
    #[arg(long, global = true, env = "HOMEBREW_AITOOLS_SCOPE", value_enum)]
    pub scope: Option<Scope>,

    /// Project root directory for `--scope project` (default: current directory).
    #[arg(
        long,
        visible_alias = "dir",
        global = true,
        env = "HOMEBREW_AITOOLS_PROJECT_DIR",
        value_name = "PATH"
    )]
    pub project_dir: Option<PathBuf>,

    /// Execution backend: auto (default), apm, or symlink.
    #[arg(long, global = true, env = "HOMEBREW_AITOOLS_BACKEND", value_enum)]
    pub backend: Option<BackendChoice>,

    /// Explicit target harness(es), repeatable or comma-separated.
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_TARGETS",
        value_delimiter = ',',
        value_name = "TARGET"
    )]
    pub target: Vec<String>,

    /// Auto-detect and select all installed agent CLIs on this host.
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_ALL_DETECTED",
        value_parser = BoolishValueParser::new()
    )]
    pub all_detected: bool,

    /// Restrict operation to specific installed tap formula(e), repeatable or comma-separated.
    #[arg(
        long,
        visible_alias = "only",
        global = true,
        env = "HOMEBREW_AITOOLS_FORMULAE",
        value_delimiter = ',',
        value_name = "FORMULA"
    )]
    pub formula: Vec<String>,

    /// Exclude named tap formula(e), repeatable or comma-separated.
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_EXCLUDE",
        value_delimiter = ',',
        value_name = "FORMULA"
    )]
    pub exclude: Vec<String>,

    /// Override Homebrew prefix (precedence: --brew-prefix > HOMEBREW_PREFIX > exe ancestor).
    #[arg(long, global = true, value_name = "PATH")]
    pub brew_prefix: Option<PathBuf>,

    /// Explicit TOML config file path (fails if missing; default XDG config is optional).
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_CONFIG",
        value_name = "PATH"
    )]
    pub config: Option<PathBuf>,

    /// Route legacy per-client skill paths through native symlinks [env: HOMEBREW_AITOOLS_LEGACY_SKILL_PATHS=].
    #[arg(long, global = true, conflicts_with = "no_legacy_skill_paths")]
    pub legacy_skill_paths: bool,

    /// Explicitly disable legacy per-client skill paths (overrides env and config).
    #[arg(long, global = true, conflicts_with = "legacy_skill_paths")]
    pub no_legacy_skill_paths: bool,

    /// Register generic skill names (e.g. setup, status, stats) [env: HOMEBREW_AITOOLS_INCLUDE_GENERIC=].
    #[arg(long, global = true, conflicts_with = "no_include_generic")]
    pub include_generic: bool,

    /// Explicitly skip generic skill names (overrides env and config).
    #[arg(long, global = true, conflicts_with = "include_generic")]
    pub no_include_generic: bool,

    /// Preview planned operations with zero filesystem writes and zero `apm` invocations.
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_DRY_RUN",
        value_parser = BoolishValueParser::new()
    )]
    pub dry_run: bool,

    /// Fail closed if `apm.yml` references non-local remote dependencies.
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_OFFLINE",
        value_parser = BoolishValueParser::new()
    )]
    pub offline: bool,

    /// Allow overwriting unmanaged real directories (never overrides non-Homebrew symlinks).
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_FORCE",
        value_parser = BoolishValueParser::new()
    )]
    pub force: bool,

    /// Promote warning diagnostics to exit code 1 (CI mode).
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_STRICT",
        value_parser = BoolishValueParser::new()
    )]
    pub strict: bool,

    /// Emit deterministic JSON v1 envelope on stdout (logs/diagnostics stay on stderr).
    #[arg(
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_JSON",
        value_parser = BoolishValueParser::new()
    )]
    pub json: bool,

    /// Suppress non-essential human output.
    #[arg(
        short,
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_QUIET",
        value_parser = BoolishValueParser::new()
    )]
    pub quiet: bool,

    /// Emit verbose diagnostic details on stderr.
    #[arg(
        short,
        long,
        global = true,
        env = "HOMEBREW_AITOOLS_VERBOSE",
        value_parser = BoolishValueParser::new()
    )]
    pub verbose: bool,

    /// Color mode for human output (honors NO_COLOR in auto mode).
    #[arg(long, global = true, env = "HOMEBREW_AITOOLS_COLOR", value_enum)]
    pub color: Option<ColorChoice>,
}

/// Top-level CLI subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// List installed tap skill formulae, detected CLIs, and optional passive non-skill assets.
    List(ListArgs),
    /// Compare desired skills, ownership ledger, and live disk state.
    Status(StatusArgs),
    /// Show read-only sync plan and unified diffs without writing or invoking `apm`.
    Diff(DiffArgs),
    /// Reconcile installed tap skills into selected agent harnesses.
    Sync(SyncArgs),
    /// Prune uninstalled tap formulae and dangling tap-managed symlinks.
    Prune(PruneArgs),
    /// Deregister named tap formulae (or `--all`) while preserving user skills.
    Uninstall(UninstallArgs),
    /// Run `apm audit --ci` and verify symlink and SHA-256 integrity.
    Audit(AuditArgs),
    /// Diagnose `apm` setup, shadowing, partial-rollback leftovers, and broken links.
    Doctor(DoctorArgs),
    /// Generate static shell completion scripts.
    Completions(CompletionsArgs),
    /// Generate roff manpage(s) for Homebrew packaging.
    #[command(name = "__generate_man", hide = true)]
    GenerateMan(GenerateManArgs),
    /// Blocked self-updater command (upgrades are managed by Homebrew).
    #[command(name = "update", hide = true)]
    Update(BlockedUpdateArgs),
    /// Blocked self-updater command (upgrades are managed by Homebrew).
    #[command(name = "self-update", hide = true)]
    SelfUpdate(BlockedUpdateArgs),
    /// Blocked self-updater command (upgrades are managed by Homebrew).
    #[command(name = "upgrade", hide = true)]
    Upgrade(BlockedUpdateArgs),
}

impl Command {
    /// Stable lowercase command name used in JSON envelopes and logs.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::List(_) => "list",
            Self::Status(_) => "status",
            Self::Diff(_) => "diff",
            Self::Sync(_) => "sync",
            Self::Prune(_) => "prune",
            Self::Uninstall(_) => "uninstall",
            Self::Audit(_) => "audit",
            Self::Doctor(_) => "doctor",
            Self::Completions(_) => "completions",
            Self::GenerateMan(_) => "__generate_man",
            Self::Update(_) => "update",
            Self::SelfUpdate(_) => "self-update",
            Self::Upgrade(_) => "upgrade",
        }
    }

    /// Return the blocked command name when the user invokes a disabled self-updater.
    #[must_use]
    pub const fn blocked_update_name(&self) -> Option<&'static str> {
        match self {
            Self::Update(_) => Some("update"),
            Self::SelfUpdate(_) => Some("self-update"),
            Self::Upgrade(_) => Some("upgrade"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Args)]
pub struct ListArgs {
    /// Include read-only passive non-skill assets (hooks, plugins, MCP configs).
    #[arg(long)]
    pub assets: bool,

    /// Display all built-in target harnesses, including undetected ones.
    #[arg(long)]
    pub all_targets: bool,

    /// Display only target harnesses detected on this host.
    #[arg(long, conflicts_with = "all_targets")]
    pub detected_only: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub struct StatusArgs {}

#[derive(Debug, Clone, Default, Args)]
pub struct DiffArgs {
    /// Ordered formula preference for skill-name collision tie-breaking.
    #[arg(long, value_delimiter = ',', value_name = "FORMULA")]
    pub prefer: Vec<String>,

    /// Deduplicate byte-identical colliding skill trees.
    #[arg(long)]
    pub dedupe_identical: bool,

    /// Include contributor-audience skills.
    #[arg(long)]
    pub contributor: bool,

    /// Include Antigravity IDE skills directory (`~/.gemini/config/skills/`).
    #[arg(long)]
    pub antigravity_ide: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub struct SyncArgs {
    /// Replace persisted managed APM targets instead of unioning.
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "TARGET",
        conflicts_with = "remove_target"
    )]
    pub set_targets: Vec<String>,

    /// Remove specific target(s) from persisted managed APM targets.
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "TARGET",
        conflicts_with = "set_targets"
    )]
    pub remove_target: Vec<String>,

    /// Ordered formula preference for skill-name collision tie-breaking.
    #[arg(long, value_delimiter = ',', value_name = "FORMULA")]
    pub prefer: Vec<String>,

    /// Deduplicate byte-identical colliding skill trees.
    #[arg(long)]
    pub dedupe_identical: bool,

    /// Include contributor-audience skills.
    #[arg(long)]
    pub contributor: bool,

    /// Include Antigravity IDE skills directory (`~/.gemini/config/skills/`).
    #[arg(long)]
    pub antigravity_ide: bool,

    /// Under `--backend apm`, allow native symlinks for APM-unsupported targets (kimi, qwen).
    #[arg(long)]
    pub allow_symlink_fallback: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub struct PruneArgs {}

#[derive(Debug, Clone, Default, Args)]
pub struct UninstallArgs {
    /// Tap formula name(s) to deregister.
    #[arg(value_name = "FORMULA")]
    pub formulae: Vec<String>,

    /// Deregister all tap-managed skills in the active scope.
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub struct AuditArgs {}

#[derive(Debug, Clone, Default, Args)]
pub struct DoctorArgs {}

#[derive(Debug, Clone, Args)]
pub struct CompletionsArgs {
    /// Target shell for completion script generation.
    #[arg(value_enum)]
    pub shell: Shell,
}

#[derive(Debug, Clone, Default, Args)]
pub struct GenerateManArgs {
    /// Output directory for generated `.1` manpage files (writes main manpage to stdout if omitted).
    #[arg(long, value_name = "DIR")]
    pub out_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Args)]
pub struct BlockedUpdateArgs {
    /// Swallow any trailing arguments so blocked self-updater always exits 2 with Homebrew guidance.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    pub _args: Vec<String>,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn blocked_update_subcommands_parse_with_extra_flags() -> Result<(), clap::Error> {
        for sub in ["update", "self-update", "upgrade"] {
            let parsed = Cli::try_parse_from(["aitools-skills", sub, "--force", "--yes"])?;
            assert_eq!(parsed.command.blocked_update_name(), Some(sub));
        }
        Ok(())
    }

    #[test]
    fn global_flags_parse_across_subcommands() -> Result<(), clap::Error> {
        let parsed = Cli::try_parse_from([
            "aitools-skills",
            "sync",
            "--tap",
            "artagon/aitools",
            "--scope",
            "project",
            "--project-dir",
            "/tmp/repo",
            "--backend",
            "symlink",
            "--target",
            "claude,codex",
            "--formula",
            "ripwire,qmd",
            "--brew-prefix",
            "/opt/homebrew",
            "--legacy-skill-paths",
            "--include-generic",
            "--dry-run",
            "--offline",
            "--force",
            "--strict",
            "--json",
            "--quiet",
            "--verbose",
            "--color",
            "never",
        ])?;
        assert_eq!(parsed.global.tap.as_deref(), Some("artagon/aitools"));
        assert_eq!(parsed.global.scope, Some(Scope::Project));
        assert_eq!(parsed.global.backend, Some(BackendChoice::Symlink));
        assert_eq!(parsed.global.target, vec!["claude", "codex"]);
        assert_eq!(parsed.global.formula, vec!["ripwire", "qmd"]);
        assert!(parsed.global.legacy_skill_paths);
        assert!(parsed.global.include_generic);
        assert!(parsed.global.dry_run);
        assert!(parsed.global.offline);
        assert!(parsed.global.force);
        assert!(parsed.global.strict);
        assert!(parsed.global.json);
        assert!(parsed.global.quiet);
        assert!(parsed.global.verbose);
        assert_eq!(parsed.global.color, Some(ColorChoice::Never));
        Ok(())
    }
}
