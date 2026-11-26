use std::process::ExitCode as ProcessExitCode;

use clap::Parser;

use aitools_skills::cli::Cli;
use aitools_skills::error::ExitCode;

fn main() -> ProcessExitCode {
    match Cli::try_parse() {
        Ok(cli) => aitools_skills::run(cli).to_process_exit_code(),
        Err(err) => {
            let _ = err.print();
            let raw = err.exit_code();
            if raw == 0 {
                ExitCode::Ok.to_process_exit_code()
            } else {
                ExitCode::UsageOrBlocked.to_process_exit_code()
            }
        }
    }
}
