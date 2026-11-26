use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Process exit codes mandated by the CLI contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ExitCode {
    /// Clean success.
    Ok = 0,
    /// Operational failure, conflict, audit failure, or strict-mode warning.
    OperationalError = 1,
    /// CLI argument usage error or blocked self-updater command.
    UsageOrBlocked = 2,
}

impl ExitCode {
    /// Return the numeric POSIX exit status (`0`, `1`, or `2`).
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Convert to `std::process::ExitCode`.
    #[must_use]
    pub fn to_process_exit_code(self) -> std::process::ExitCode {
        std::process::ExitCode::from(self.code())
    }

    /// Compute the exit code from emitted diagnostics under the active `--strict` setting.
    #[must_use]
    pub fn from_diagnostics(diagnostics: &[Diagnostic], strict: bool) -> Self {
        if diagnostics.iter().any(|d| d.severity == Severity::Error) {
            return Self::OperationalError;
        }
        if strict && diagnostics.iter().any(|d| d.severity == Severity::Warning) {
            return Self::OperationalError;
        }
        Self::Ok
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(value: ExitCode) -> Self {
        value.to_process_exit_code()
    }
}

/// Diagnostic severity level. Ordered `Error < Warning < Info` for deterministic sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error => f.write_str("error"),
            Self::Warning => f.write_str("warning"),
            Self::Info => f.write_str("info"),
        }
    }
}

/// Stable kebab-case diagnostic identifiers for deterministic CI and AI-agent branching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiagnosticCode {
    SkillCollision,
    UnmanagedDirConflict,
    ForeignSymlinkConflict,
    SymlinkInPackage,
    InvalidPackageManifest,
    OfflineRemoteDeps,
    ApmUnavailable,
    ApmTargetDrift,
    LegacyPathBypass,
    OrphanLedgerEntry,
    HandEditedSkill,
    BrokenSymlink,
    GenericBundleSkipped,
}

impl DiagnosticCode {
    /// Complete frozen inventory of all 13 typed diagnostic codes.
    pub const ALL: [Self; 13] = [
        Self::SkillCollision,
        Self::UnmanagedDirConflict,
        Self::ForeignSymlinkConflict,
        Self::SymlinkInPackage,
        Self::InvalidPackageManifest,
        Self::OfflineRemoteDeps,
        Self::ApmUnavailable,
        Self::ApmTargetDrift,
        Self::LegacyPathBypass,
        Self::OrphanLedgerEntry,
        Self::HandEditedSkill,
        Self::BrokenSymlink,
        Self::GenericBundleSkipped,
    ];

    /// Stable kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SkillCollision => "skill-collision",
            Self::UnmanagedDirConflict => "unmanaged-dir-conflict",
            Self::ForeignSymlinkConflict => "foreign-symlink-conflict",
            Self::SymlinkInPackage => "symlink-in-package",
            Self::InvalidPackageManifest => "invalid-package-manifest",
            Self::OfflineRemoteDeps => "offline-remote-deps",
            Self::ApmUnavailable => "apm-unavailable",
            Self::ApmTargetDrift => "apm-target-drift",
            Self::LegacyPathBypass => "legacy-path-bypass",
            Self::OrphanLedgerEntry => "orphan-ledger-entry",
            Self::HandEditedSkill => "hand-edited-skill",
            Self::BrokenSymlink => "broken-symlink",
            Self::GenericBundleSkipped => "generic-bundle-skipped",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured diagnostic item emitted in JSON `diagnostics[]` and human `stderr`.
///
/// Field ordering ensures `Ord` groups errors before warnings before info,
/// then sorts deterministically by code, formula, skill, target, path, message, and hint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: DiagnosticCode,
    pub formula: Option<String>,
    pub skill: Option<String>,
    pub target: Option<String>,
    pub path: Option<PathBuf>,
    pub message: String,
    pub hint: Option<String>,
}

impl Diagnostic {
    /// Construct an error-severity diagnostic.
    #[must_use]
    pub fn error(code: DiagnosticCode, message: impl Into<String>) -> Self {
        Self::new(Severity::Error, code, message)
    }

    /// Construct a warning-severity diagnostic.
    #[must_use]
    pub fn warning(code: DiagnosticCode, message: impl Into<String>) -> Self {
        Self::new(Severity::Warning, code, message)
    }

    /// Construct an info-severity diagnostic.
    #[must_use]
    pub fn info(code: DiagnosticCode, message: impl Into<String>) -> Self {
        Self::new(Severity::Info, code, message)
    }

    #[must_use]
    fn new(severity: Severity, code: DiagnosticCode, message: impl Into<String>) -> Self {
        Self {
            severity,
            code,
            formula: None,
            skill: None,
            target: None,
            path: None,
            message: message.into(),
            hint: None,
        }
    }

    #[must_use]
    pub fn with_formula(mut self, formula: impl Into<String>) -> Self {
        self.formula = Some(formula.into());
        self
    }

    #[must_use]
    pub fn with_skill(mut self, skill: impl Into<String>) -> Self {
        self.skill = Some(skill.into());
        self
    }

    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    #[must_use]
    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// Top-level typed application error.
#[derive(Debug, Error)]
pub enum AppError {
    #[error(
        "Homebrew manages aitools-skills upgrades (`{subcommand}` is disabled). Run: brew upgrade artagon/aitools/aitools-skills"
    )]
    SelfUpdateBlocked { subcommand: String },

    #[error("CLI usage error: {0}")]
    Usage(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("path resolution error: {0}")]
    PathResolution(String),

    #[error("discovery error: {0}")]
    Discovery(String),

    #[error("target resolution error: {0}")]
    Target(String),

    #[error("preflight blocked execution with {count} issue(s)")]
    PreflightBlocked {
        count: usize,
        diagnostics: Vec<Diagnostic>,
    },

    #[error("ledger error: {0}")]
    Ledger(String),

    #[error("unsupported ledger schema version {found} (expected {expected})")]
    UnsupportedLedgerVersion { found: u32, expected: u32 },

    #[error("YAML edit error: {0}")]
    YamlEdit(String),

    #[error("OpenAPM (`apm`) error: {0}")]
    Apm(String),

    #[error("symlink backend error: {0}")]
    Symlink(String),

    #[error("command `{command}` failed: {message}")]
    Operational {
        command: String,
        message: String,
        diagnostics: Vec<Diagnostic>,
    },

    #[error("I/O error at `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("YAML parse error: {0}")]
    Yaml(#[from] yaml_serde::Error),

    #[error("not yet implemented: {0}")]
    NotImplemented(&'static str),
}

impl AppError {
    /// Construct an I/O error bound to a concrete filesystem path.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Map this error to the mandated CLI exit code (`1` or `2`).
    #[must_use]
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::SelfUpdateBlocked { .. } | Self::Usage(_) => ExitCode::UsageOrBlocked,
            _ => ExitCode::OperationalError,
        }
    }

    /// Return any structured diagnostics carried by this error.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        match self {
            Self::PreflightBlocked { diagnostics, .. } | Self::Operational { diagnostics, .. } => {
                diagnostics
            }
            _ => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn all_13_diagnostic_codes_serialize_to_exact_kebab_case() -> Result<(), AppError> {
        let expected = [
            "skill-collision",
            "unmanaged-dir-conflict",
            "foreign-symlink-conflict",
            "symlink-in-package",
            "invalid-package-manifest",
            "offline-remote-deps",
            "apm-unavailable",
            "apm-target-drift",
            "legacy-path-bypass",
            "orphan-ledger-entry",
            "hand-edited-skill",
            "broken-symlink",
            "generic-bundle-skipped",
        ];
        assert_eq!(DiagnosticCode::ALL.len(), expected.len());
        let mut seen = BTreeSet::new();
        for (code, exp) in DiagnosticCode::ALL.iter().zip(expected.iter()) {
            assert_eq!(code.as_str(), *exp);
            let serialized = serde_json::to_string(code)?;
            assert_eq!(serialized, format!("\"{exp}\""));
            assert!(seen.insert(*exp));
        }
        Ok(())
    }

    #[test]
    fn strict_mode_promotes_warnings_to_exit_one() {
        let warn = vec![Diagnostic::warning(
            DiagnosticCode::GenericBundleSkipped,
            "skipped generic skill",
        )];
        assert_eq!(ExitCode::from_diagnostics(&warn, false), ExitCode::Ok);
        assert_eq!(
            ExitCode::from_diagnostics(&warn, true),
            ExitCode::OperationalError
        );

        let err = vec![Diagnostic::error(
            DiagnosticCode::ForeignSymlinkConflict,
            "foreign symlink",
        )];
        assert_eq!(
            ExitCode::from_diagnostics(&err, false),
            ExitCode::OperationalError
        );
    }

    #[test]
    fn self_update_blocked_maps_to_exit_two() {
        let err = AppError::SelfUpdateBlocked {
            subcommand: "self-update".to_owned(),
        };
        assert_eq!(err.exit_code(), ExitCode::UsageOrBlocked);
        assert_eq!(err.exit_code().code(), 2);
        assert!(
            err.to_string()
                .contains("brew upgrade artagon/aitools/aitools-skills")
        );
    }
}
