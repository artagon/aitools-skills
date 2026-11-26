pub mod backend;
pub mod cli;
pub mod commands;
pub mod config;
pub mod discovery;
pub mod error;
pub mod ledger;
pub mod output;
pub mod paths;
pub mod preflight;
pub mod targets;
pub mod yaml_edit;

use crate::cli::Cli;
use crate::commands::AppContext;
use crate::config::{CliOverrides, load_config_files, resolve_effective_config};
use crate::error::{AppError, ExitCode};
use crate::output::{CommandReport, OutputConfig};
use crate::paths::{AppPaths, EnvSource};
use crate::targets::HarnessRegistry;

/// Top-level CLI execution entrypoint backed by the live process environment.
#[must_use]
pub fn run(cli: Cli) -> ExitCode {
    run_with_env(cli, &EnvSource::Process)
}

/// Top-level CLI execution entrypoint with injectable environment lookup.
#[must_use]
pub fn run_with_env(cli: Cli, env: &EnvSource) -> ExitCode {
    let cmd_name = cli.command.name();
    let pre_output_cfg = OutputConfig {
        json: cli.global.json,
        quiet: cli.global.quiet,
        verbose: cli.global.verbose,
        color: cli.global.color.unwrap_or_default(),
        strict: cli.global.strict,
    };

    // Always block self-updater commands immediately with exit code 2 before touching paths/config.
    if let Some(subcommand) = cli.command.blocked_update_name() {
        let err = AppError::SelfUpdateBlocked {
            subcommand: subcommand.to_owned(),
        };
        return output::emit_error(&pre_output_cfg, cmd_name, cli.global.dry_run, &err, env);
    }

    match build_context_and_dispatch(&cli, env) {
        Ok((output_cfg, report)) => output::emit_report(&output_cfg, &report, env),
        Err((output_cfg, err)) => {
            output::emit_error(&output_cfg, cmd_name, cli.global.dry_run, &err, env)
        }
    }
}

/// Build `AppContext` and execute a command without emitting to stdout/stderr (useful for tests).
pub fn execute_with_env(cli: &Cli, env: &EnvSource) -> Result<CommandReport, AppError> {
    if let Some(subcommand) = cli.command.blocked_update_name() {
        return Err(AppError::SelfUpdateBlocked {
            subcommand: subcommand.to_owned(),
        });
    }
    build_context_and_dispatch(cli, env)
        .map(|(_, report)| report)
        .map_err(|(_, err)| err)
}

fn build_context_and_dispatch(
    cli: &Cli,
    env: &EnvSource,
) -> Result<(OutputConfig, CommandReport), (OutputConfig, AppError)> {
    let fallback_out = OutputConfig {
        json: cli.global.json,
        quiet: cli.global.quiet,
        verbose: cli.global.verbose,
        color: cli.global.color.unwrap_or_default(),
        strict: cli.global.strict,
    };

    let paths = AppPaths::resolve(
        cli.global.brew_prefix.as_deref(),
        cli.global.project_dir.as_deref(),
        env,
    )
    .map_err(|err| (fallback_out, err))?;

    let loaded_cfg = load_config_files(&paths, cli.global.config.as_deref(), cli.global.scope, env)
        .map_err(|err| (fallback_out, err))?;

    let cli_overrides = CliOverrides::from_args(&cli.global, &cli.command);
    let effective = resolve_effective_config(&cli_overrides, env, &loaded_cfg)
        .map_err(|err| (fallback_out, err))?;

    let output_cfg = OutputConfig {
        json: effective.json,
        quiet: effective.quiet,
        verbose: effective.verbose,
        color: effective.color,
        strict: effective.strict,
    };

    let ctx = AppContext {
        paths,
        config: effective,
        registry: HarnessRegistry::builtin(),
        env: env.clone(),
    };

    let report = commands::dispatch(&ctx, &cli.command).map_err(|err| (output_cfg, err))?;
    Ok((output_cfg, report))
}
