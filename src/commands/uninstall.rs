use crate::cli::UninstallArgs;
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills uninstall` (deregister named tap formulae or `--all`, preserving user skills).
pub fn run(_ctx: &AppContext, _args: &UninstallArgs) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::uninstall"))
}
