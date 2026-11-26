use crate::cli::{CompletionsArgs, GenerateManArgs};
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

/// Execute `aitools-skills completions <shell>`.
pub fn run_completions(
    _ctx: &AppContext,
    _args: &CompletionsArgs,
) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::completions"))
}

/// Execute hidden `aitools-skills __generate_man [--out-dir <DIR>]`.
pub fn run_generate_man(
    _ctx: &AppContext,
    _args: &GenerateManArgs,
) -> Result<CommandReport, AppError> {
    Err(AppError::NotImplemented("commands::generate_man"))
}
