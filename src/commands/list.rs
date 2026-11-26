use crate::cli::ListArgs;
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills list` (read-only tap skill, CLI detection, and passive asset inventory).
pub fn run(_ctx: &AppContext, _args: &ListArgs) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::list"))
}
