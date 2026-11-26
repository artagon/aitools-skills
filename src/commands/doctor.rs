use crate::cli::DoctorArgs;
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills doctor` (diagnostics for `apm`, shadowing, partial-rollback leftovers,
/// dual-scope duplicates, and broken symlinks).
pub fn run(_ctx: &AppContext, _args: &DoctorArgs) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::doctor"))
}
