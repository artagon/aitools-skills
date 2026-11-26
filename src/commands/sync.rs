use crate::cli::SyncArgs;
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills sync` (preflight -> APM teardown -> APM install -> symlinks -> ledger).
pub fn run(_ctx: &AppContext, _args: &SyncArgs) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::sync"))
}
