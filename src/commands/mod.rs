pub mod audit;
pub mod completions;
pub mod diff;
pub mod doctor;
pub mod list;
pub mod prune;
pub mod status;
pub mod sync;
pub mod uninstall;

use crate::cli::Command;
use crate::config::EffectiveConfig;
use crate::error::AppError;
use crate::output::CommandReport;
use crate::paths::{AppPaths, EnvSource};
use crate::targets::HarnessRegistry;

/// Shared immutable context passed to every command handler.
#[derive(Debug, Clone)]
pub struct AppContext {
    pub paths: AppPaths,
    pub config: EffectiveConfig,
    pub registry: HarnessRegistry,
    pub env: EnvSource,
}

/// Dispatch a parsed CLI `Command` to its dedicated module handler.
pub fn dispatch(ctx: &AppContext, command: &Command) -> Result<CommandReport, AppError> {
    match command {
        Command::List(args) => list::run(ctx, args),
        Command::Status(args) => status::run(ctx, args),
        Command::Diff(args) => diff::run(ctx, args),
        Command::Sync(args) => sync::run(ctx, args),
        Command::Prune(args) => prune::run(ctx, args),
        Command::Uninstall(args) => uninstall::run(ctx, args),
        Command::Audit(args) => audit::run(ctx, args),
        Command::Doctor(args) => doctor::run(ctx, args),
        Command::Completions(args) => completions::run_completions(ctx, args),
        Command::GenerateMan(args) => completions::run_generate_man(ctx, args),
        Command::Update(_) => Err(AppError::SelfUpdateBlocked {
            subcommand: "update".to_owned(),
        }),
        Command::SelfUpdate(_) => Err(AppError::SelfUpdateBlocked {
            subcommand: "self-update".to_owned(),
        }),
        Command::Upgrade(_) => Err(AppError::SelfUpdateBlocked {
            subcommand: "upgrade".to_owned(),
        }),
    }
}
