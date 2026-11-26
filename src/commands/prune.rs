use crate::cli::PruneArgs;
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills prune` (reconcile uninstalled tap formulae and dangling symlinks).
pub fn run(_ctx: &AppContext, _args: &PruneArgs) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::prune"))
}
