use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// Observed syntactic representation of `targets:` in an `apm.yml` manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetsStyle {
    Missing,
    Block,
    Flow,
}

/// Inspected state of `~/.apm/apm.yml` or `<project_dir>/apm.yml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApmManifestState {
    pub path: PathBuf,
    pub exists: bool,
    pub targets_style: Option<TargetsStyle>,
    pub targets: Vec<String>,
    /// Local filesystem dependency paths under `dependencies.apm`.
    pub local_apm_deps: Vec<String>,
    /// Non-local/remote dependency specs under `dependencies.apm` (blocked under `--offline`).
    pub remote_apm_deps: Vec<String>,
}

/// Target reconciliation strategy when editing `apm.yml` `targets:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetUpdateMode {
    /// Additive union with existing user targets (default `sync`).
    Union(Vec<String>),
    /// Explicit replacement (`--set-targets`, `--remove-target`, or `apm -> symlink` teardown).
    Replace(Vec<String>),
}

/// Lossless `yaml-edit` reconciliation output verified by `yaml_serde` round-trip parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApmReconcileResult {
    pub changed: bool,
    pub previous_targets: Vec<String>,
    pub updated_targets: Vec<String>,
    pub rendered_yaml: String,
}

/// Read and inspect an existing `apm.yml` manifest (missing file returns `exists: false`).
pub fn inspect_apm_manifest(_path: &Path) -> Result<ApmManifestState, AppError> {
    Err(AppError::NotImplemented("yaml_edit::inspect_apm_manifest"))
}

/// Losslessly reconcile ONLY the `targets:` key in `original_yaml` using `yaml-edit`,
/// preserving comments, formatting, and all user/non-tap entries, and verifying via
/// `yaml_serde` round-trip parsing before returning.
pub fn reconcile_apm_manifest(
    _original_yaml: &str,
    _mode: &TargetUpdateMode,
) -> Result<ApmReconcileResult, AppError> {
    Err(AppError::NotImplemented(
        "yaml_edit::reconcile_apm_manifest",
    ))
}

/// Atomically persist reconciled YAML to `path` via sibling `NamedTempFile` rename.
pub fn write_apm_manifest_atomic(_path: &Path, _rendered_yaml: &str) -> Result<(), AppError> {
    Err(AppError::NotImplemented(
        "yaml_edit::write_apm_manifest_atomic",
    ))
}
