pub mod human;
pub mod json;

use std::collections::BTreeSet;
use std::io::IsTerminal;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli::ColorChoice;
use crate::error::{AppError, Diagnostic, ExitCode};
use crate::paths::EnvLookup;

pub use self::json::{JSON_SCHEMA_VERSION, JsonEnvelope, canonicalize_json_value};

/// Output formatting controls shared across commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputConfig {
    pub json: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub color: ColorChoice,
    pub strict: bool,
}

/// Structured result produced by every command handler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandReport {
    pub command: String,
    pub dry_run: bool,
    pub data: Value,
    #[serde(skip)]
    pub human_lines: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(skip)]
    pub exit_code_override: Option<ExitCode>,
    /// Optional raw stdout payload for `completions` or `__generate_man` (bypasses envelope wrapping).
    #[serde(skip)]
    pub raw_stdout: Option<String>,
}

impl CommandReport {
    /// Construct a new command report with a structured JSON payload.
    #[must_use]
    pub fn new(command: impl Into<String>, dry_run: bool, data: Value) -> Self {
        Self {
            command: command.into(),
            dry_run,
            data,
            human_lines: Vec::new(),
            diagnostics: Vec::new(),
            exit_code_override: None,
            raw_stdout: None,
        }
    }

    /// Construct a report that writes raw text directly to stdout (used by `completions` / `__generate_man`).
    #[must_use]
    pub fn raw_stdout(command: impl Into<String>, content: String) -> Self {
        Self {
            command: command.into(),
            dry_run: false,
            data: Value::Null,
            human_lines: Vec::new(),
            diagnostics: Vec::new(),
            exit_code_override: None,
            raw_stdout: Some(content),
        }
    }

    /// Deterministically deduplicate and sort diagnostics via `BTreeSet`.
    #[must_use]
    pub fn sorted_diagnostics(&self) -> Vec<Diagnostic> {
        let unique: BTreeSet<Diagnostic> = self.diagnostics.iter().cloned().collect();
        unique.into_iter().collect()
    }

    /// Compute the effective exit code, honoring explicit overrides and `--strict`.
    #[must_use]
    pub fn effective_exit_code(&self, strict: bool) -> ExitCode {
        if let Some(override_code) = self.exit_code_override
            && override_code != ExitCode::Ok
        {
            return override_code;
        }
        ExitCode::from_diagnostics(&self.diagnostics, strict)
    }
}

/// Determine whether ANSI colors should be emitted on stderr.
#[must_use]
pub fn should_use_color(choice: ColorChoice, env: &dyn EnvLookup) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => env.get_os("NO_COLOR").is_none() && std::io::stderr().is_terminal(),
    }
}

/// Render and write a `CommandReport` to stdout/stderr, returning the final exit code.
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub fn emit_report(cfg: &OutputConfig, report: &CommandReport, env: &dyn EnvLookup) -> ExitCode {
    let exit_code = report.effective_exit_code(cfg.strict);

    if let Some(raw) = &report.raw_stdout {
        print!("{raw}");
        return exit_code;
    }

    if cfg.json {
        let envelope = JsonEnvelope::from_report(report, cfg.strict);
        match json::to_pretty_string(&envelope) {
            Ok(rendered) => {
                println!("{rendered}");
                return exit_code;
            }
            Err(err) => {
                eprintln!("error: failed to serialize JSON output: {err}");
                return ExitCode::OperationalError;
            }
        }
    }

    let use_color = should_use_color(cfg.color, env);
    let (stdout_text, stderr_text) = human::format_report(report, cfg.quiet, use_color);
    if !stdout_text.is_empty() {
        print!("{stdout_text}");
    }
    if !stderr_text.is_empty() {
        eprint!("{stderr_text}");
    }
    exit_code
}

/// Render and write a top-level `AppError` (stdout JSON envelope in `--json` mode; stderr in human mode).
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub fn emit_error(
    cfg: &OutputConfig,
    command: &str,
    dry_run: bool,
    err: &AppError,
    env: &dyn EnvLookup,
) -> ExitCode {
    let exit_code = err.exit_code();
    if cfg.json {
        let envelope = JsonEnvelope::from_error(command, dry_run, err);
        match json::to_pretty_string(&envelope) {
            Ok(rendered) => println!("{rendered}"),
            Err(ser_err) => eprintln!("error: failed to serialize error envelope: {ser_err}"),
        }
        return exit_code;
    }

    let use_color = should_use_color(cfg.color, env);
    let stderr_text = human::format_error(err, use_color);
    if !stderr_text.is_empty() {
        eprint!("{stderr_text}");
    }
    exit_code
}

/// Emit a verbose log line strictly to stderr (never corrupting stdout JSON payloads).
#[allow(clippy::print_stderr)]
pub fn log_verbose(cfg: &OutputConfig, message: &str) {
    if cfg.verbose && !cfg.quiet {
        eprintln!("[verbose] {message}");
    }
}
