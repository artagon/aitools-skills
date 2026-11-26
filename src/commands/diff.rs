use crate::cli::DiffArgs;
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills diff` (100% read-only plan and unified diffs; never invokes `apm`).
pub fn run(_ctx: &AppContext, _args: &DiffArgs) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::diff"))
}
