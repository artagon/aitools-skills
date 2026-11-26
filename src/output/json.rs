use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::{AppError, Diagnostic};
use crate::output::CommandReport;

/// Frozen JSON envelope schema version (`schema_version: 1`).
pub const JSON_SCHEMA_VERSION: u32 = 1;

/// Deterministic JSON v1 envelope emitted on `stdout` when `--json` is enabled.
///
/// Never contains volatile timestamps. Object keys inside `data` are recursively
/// canonicalized via `BTreeMap`, and `diagnostics` are sorted/deduplicated via `BTreeSet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonEnvelope {
    pub schema_version: u32,
    pub command: String,
    pub ok: bool,
    pub exit_code: u8,
    pub dry_run: bool,
    pub data: Value,
    pub diagnostics: Vec<Diagnostic>,
}

impl JsonEnvelope {
    /// Build a deterministic JSON v1 envelope from a `CommandReport`.
    #[must_use]
    pub fn from_report(report: &CommandReport, strict: bool) -> Self {
        let exit_code = report.effective_exit_code(strict);
        Self {
            schema_version: JSON_SCHEMA_VERSION,
            command: report.command.clone(),
            ok: exit_code.code() == 0,
            exit_code: exit_code.code(),
            dry_run: report.dry_run,
            data: canonicalize_json_value(report.data.clone()),
            diagnostics: report.sorted_diagnostics(),
        }
    }

    /// Build a deterministic JSON v1 error envelope from an `AppError`.
    #[must_use]
    pub fn from_error(command: &str, dry_run: bool, err: &AppError) -> Self {
        let exit_code = err.exit_code();
        let sorted_diags: BTreeSet<Diagnostic> = err.diagnostics().iter().cloned().collect();
        Self {
            schema_version: JSON_SCHEMA_VERSION,
            command: command.to_owned(),
            ok: false,
            exit_code: exit_code.code(),
            dry_run,
            data: canonicalize_json_value(json!({
                "error": err.to_string(),
            })),
            diagnostics: sorted_diags.into_iter().collect(),
        }
    }
}

/// Recursively sort all JSON object keys using `BTreeMap` for byte-identical determinism.
#[must_use]
pub fn canonicalize_json_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(canonicalize_json_value)
                .collect::<Vec<_>>(),
        ),
        scalar => scalar,
    }
}

/// Serialize a `JsonEnvelope` to deterministic pretty-printed JSON.
pub fn to_pretty_string(envelope: &JsonEnvelope) -> Result<String, AppError> {
    serde_json::to_string_pretty(envelope).map_err(AppError::from)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::error::{DiagnosticCode, ExitCode};

    use super::*;

    #[test]
    fn json_envelope_is_deterministic_and_sorts_keys_and_diagnostics() -> Result<(), AppError> {
        let mut report_a = CommandReport::new(
            "status",
            true,
            json!({
                "zebra": 1,
                "alpha": { "z": true, "a": false }
            }),
        );
        report_a.diagnostics.push(
            Diagnostic::warning(DiagnosticCode::GenericBundleSkipped, "skipped setup")
                .with_formula("mlflow")
                .with_skill("setup"),
        );
        report_a.diagnostics.push(
            Diagnostic::error(DiagnosticCode::SkillCollision, "duplicate skill")
                .with_skill("phoenix-cli"),
        );

        let mut report_b = CommandReport::new(
            "status",
            true,
            json!({
                "alpha": { "a": false, "z": true },
                "zebra": 1
            }),
        );
        report_b.diagnostics.push(
            Diagnostic::error(DiagnosticCode::SkillCollision, "duplicate skill")
                .with_skill("phoenix-cli"),
        );
        report_b.diagnostics.push(
            Diagnostic::warning(DiagnosticCode::GenericBundleSkipped, "skipped setup")
                .with_formula("mlflow")
                .with_skill("setup"),
        );

        let env_a = JsonEnvelope::from_report(&report_a, false);
        let env_b = JsonEnvelope::from_report(&report_b, false);

        assert_eq!(env_a.schema_version, 1);
        assert_eq!(env_a.command, "status");
        assert!(!env_a.ok);
        assert_eq!(env_a.exit_code, 1);
        assert!(env_a.dry_run);
        assert_eq!(env_a.diagnostics.len(), 2);
        // Errors sort before warnings.
        assert_eq!(env_a.diagnostics[0].code, DiagnosticCode::SkillCollision);
        assert_eq!(
            env_a.diagnostics[1].code,
            DiagnosticCode::GenericBundleSkipped
        );

        let json_a = to_pretty_string(&env_a)?;
        let json_b = to_pretty_string(&env_b)?;
        assert_eq!(json_a, json_b);
        Ok(())
    }

    #[test]
    fn strict_flag_flips_warning_envelope_to_not_ok_exit_one() {
        let mut report = CommandReport::new("sync", false, json!({}));
        report.diagnostics.push(Diagnostic::warning(
            DiagnosticCode::GenericBundleSkipped,
            "skipped generic skill",
        ));

        let non_strict = JsonEnvelope::from_report(&report, false);
        assert!(non_strict.ok);
        assert_eq!(non_strict.exit_code, ExitCode::Ok.code());

        let strict = JsonEnvelope::from_report(&report, true);
        assert!(!strict.ok);
        assert_eq!(strict.exit_code, ExitCode::OperationalError.code());
    }
}
