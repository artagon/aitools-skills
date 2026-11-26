use crate::cli::AuditArgs;
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills audit` (`apm audit --ci` in `~/.apm` for user scope or `<project_dir>`
/// for project scope, plus symlink and SHA-256 ledger integrity verification).
pub fn run(_ctx: &AppContext, _args: &AuditArgs) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::audit"))
}
