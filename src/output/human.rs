use std::fmt::Write as _;

use crate::error::{AppError, Diagnostic, Severity};
use crate::output::CommandReport;

/// Format a `CommandReport` into `(stdout_text, stderr_text)`.
///
/// Primary human data goes to `stdout`; all diagnostics go strictly to `stderr`.
#[must_use]
pub fn format_report(report: &CommandReport, quiet: bool, use_color: bool) -> (String, String) {
    let mut stdout_buf = String::new();
    if !quiet {
        for line in &report.human_lines {
            let _ = writeln!(stdout_buf, "{line}");
        }
    }

    let mut stderr_buf = String::new();
    for diag in report.sorted_diagnostics() {
        format_diagnostic(&mut stderr_buf, &diag, use_color);
    }

    (stdout_buf, stderr_buf)
}

/// Format an `AppError` and any attached diagnostics for `stderr`.
#[must_use]
pub fn format_error(err: &AppError, use_color: bool) -> String {
    let mut stderr_buf = String::new();
    for diag in err.diagnostics() {
        format_diagnostic(&mut stderr_buf, diag, use_color);
    }

    let label = if use_color {
        "\x1b[1;31merror\x1b[0m"
    } else {
        "error"
    };
    let _ = writeln!(stderr_buf, "{label}: {err}");
    stderr_buf
}

fn format_diagnostic(buf: &mut String, diag: &Diagnostic, use_color: bool) {
    let severity_tag = match (diag.severity, use_color) {
        (Severity::Error, true) => "\x1b[1;31merror\x1b[0m",
        (Severity::Warning, true) => "\x1b[1;33mwarning\x1b[0m",
        (Severity::Info, true) => "\x1b[1;36minfo\x1b[0m",
        (Severity::Error, false) => "error",
        (Severity::Warning, false) => "warning",
        (Severity::Info, false) => "info",
    };

    let _ = write!(buf, "{severity_tag}[{}]: {}", diag.code, diag.message);
    if let Some(formula) = &diag.formula {
        let _ = write!(buf, " (formula={formula})");
    }
    if let Some(skill) = &diag.skill {
        let _ = write!(buf, " (skill={skill})");
    }
    if let Some(target) = &diag.target {
        let _ = write!(buf, " (target={target})");
    }
    if let Some(path) = &diag.path {
        let _ = write!(buf, " [{}]", path.display());
    }
    buf.push('\n');

    if let Some(hint) = &diag.hint {
        let _ = writeln!(buf, "  hint: {hint}");
    }
}
