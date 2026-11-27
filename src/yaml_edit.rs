//! Lossless reconciler for the top-level `targets:` key of an OpenAPM `apm.yml` manifest.
//!
//! The editor is span-scoped: it locates the byte range of the top-level `targets:` value (or
//! the legacy singular `target:` value) and rewrites only that range. Every byte outside the
//! range (comments, key order, formatting, and all user keys) is copied verbatim. Every edit is
//! then verified by a `yaml_serde` round-trip guard before it is returned. Layouts that the
//! editor cannot rewrite exactly (anchors, tags, nested or multi-line items, flow sequences with
//! internal comments) fail closed with [`AppError::YamlEdit`].
//!
//! OpenAPM 0.35.0 rejects `targets: []` and rejects a manifest that declares both `target:` and
//! `targets:`. The editor therefore removes the declaration when no target remains, and it
//! migrates a changed singular `target:` declaration to plural `targets:` in place.

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use yaml_serde::{Mapping, Value};

use crate::error::AppError;
use crate::preflight::{FileIdentity, capture_file_identity};
use crate::targets::HarnessId;

const TARGETS_KEY: &str = "targets";
/// Legacy singular key that OpenAPM still accepts (mutually exclusive with `targets:`).
const LEGACY_TARGET_KEY: &str = "target";
const DEFAULT_ITEM_PREFIX: &str = "  - ";
const BARE_ALL_TARGET: &str = "all";
/// Mapping keys that mark a `dependencies.apm` entry as a remote (network) source.
const REMOTE_DEP_KEYS: &[&str] = &["git", "url", "repo", "repository", "source"];
/// Top-level sections whose `apm` list OpenAPM resolves during `apm install`.
const APM_DEPENDENCY_SECTIONS: &[&str] = &["dependencies", "devDependencies", "dev_dependencies"];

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
    /// Local filesystem dependency paths under `dependencies.apm`, `devDependencies.apm`, and
    /// `dev_dependencies.apm`.
    pub local_apm_deps: Vec<String>,
    /// Redacted locators of non-local/remote dependency entries in the same sections (blocked
    /// under `--offline`). Each entry names the manifest field and index plus a safe hint
    /// (for example `dependencies.apm[2] (url https://example.com)`); raw specs, credentials,
    /// paths, and query strings are never stored.
    pub remote_apm_deps: Vec<String>,
}

/// Manifest bytes bound to the identity of the file they were read from (YAML-01).
///
/// [`write_apm_manifest_snapshot`] commits a reconciled rendering only if the manifest path
/// still resolves to the same referent with the same `(dev, ino)` identity and content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApmManifestSnapshot {
    /// Inspected state parsed from exactly [`Self::raw`].
    pub state: ApmManifestState,
    /// Raw manifest text, or `None` when the manifest did not exist at read time.
    pub raw: Option<String>,
    referent: PathBuf,
    identity: Option<FileIdentity>,
}

impl ApmManifestSnapshot {
    /// The resolved file that was read (the symlink target for a symlinked manifest).
    #[must_use]
    pub fn referent(&self) -> &Path {
        &self.referent
    }
}

/// Return true if `name` is a canonical OpenAPM target name (`HarnessId::apm_target_name`).
#[must_use]
pub fn is_known_apm_target(name: &str) -> bool {
    HarnessId::ALL
        .iter()
        .filter_map(|harness| harness.apm_target_name())
        .any(|known| known == name)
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
pub fn inspect_apm_manifest(path: &Path) -> Result<ApmManifestState, AppError> {
    match fs::read_to_string(path) {
        Ok(raw) => inspect_apm_manifest_str(path, &raw),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(missing_state(path)),
        Err(err) => Err(AppError::io(path, err)),
    }
}

/// Inspect manifest text `raw` that was read from `path` (no filesystem access).
///
/// Both the plural `targets:` key and the legacy singular `target:` key populate `targets`.
/// A manifest that declares both keys fails closed, because OpenAPM rejects it.
pub fn inspect_apm_manifest_str(path: &Path, raw: &str) -> Result<ApmManifestState, AppError> {
    let root = parse_root_mapping(raw)?;
    let key = declared_targets_key(&root)?;
    let targets = extract_targets(root.get(key), key)?;
    // Style is informational: an undetectable layout yields `None` instead of an error, so
    // read-only callers (for example the `--offline` guard) still see the dependency lists.
    let targets_style = locate_targets(raw, key)
        .ok()
        .filter(|location| location_matches(location, &root, key, &targets))
        .map(|location| location.style());
    let (local_apm_deps, remote_apm_deps) = classify_apm_dependencies(&root);

    Ok(ApmManifestState {
        path: path.to_path_buf(),
        exists: true,
        targets_style,
        targets,
        local_apm_deps,
        remote_apm_deps,
    })
}

/// Read `path` once and bind its text to the resolved referent and `(dev, ino)` identity.
///
/// A symlinked manifest resolves to its target. A dangling symlink or a missing file yields a
/// snapshot with `raw: None` and `state.exists == false`.
pub fn read_apm_manifest_snapshot(path: &Path) -> Result<ApmManifestSnapshot, AppError> {
    let missing = |referent: PathBuf| ApmManifestSnapshot {
        state: missing_state(path),
        raw: None,
        referent,
        identity: None,
    };
    let referent = match resolve_write_target(path) {
        Ok(referent) => referent,
        Err(AppError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            return Ok(missing(path.to_path_buf()));
        }
        Err(err) => return Err(err),
    };
    let mut file = match fs::File::open(&referent) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(missing(referent)),
        Err(err) => return Err(AppError::io(&referent, err)),
    };
    let meta = file.metadata().map_err(|e| AppError::io(&referent, e))?;
    if !meta.is_file() {
        return Err(AppError::YamlEdit(format!(
            "apm.yml referent `{}` is not a regular file",
            referent.display()
        )));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| AppError::io(&referent, e))?;
    let opened = identity_of(&meta);
    if capture_file_identity(&referent)? != Some(opened) {
        return Err(AppError::YamlEdit(format!(
            "apm.yml `{}` was replaced while it was being read; retry",
            referent.display()
        )));
    }
    let state = inspect_apm_manifest_str(path, &raw)?;
    Ok(ApmManifestSnapshot {
        state,
        raw: Some(raw),
        referent,
        identity: Some(opened),
    })
}

/// Losslessly reconcile ONLY the `targets:` key in `original_yaml` using `yaml-edit`,
/// preserving comments, formatting, and all user/non-tap entries, and verifying via
/// `yaml_serde` round-trip parsing before returning.
///
/// When no target remains, the whole `targets:` (or legacy `target:`) declaration is removed;
/// `targets: []` is never written. A changed legacy `target:` declaration is rewritten as
/// `targets:` so the two keys never coexist.
pub fn reconcile_apm_manifest(
    original_yaml: &str,
    mode: &TargetUpdateMode,
) -> Result<ApmReconcileResult, AppError> {
    let root = parse_root_mapping(original_yaml)?;
    let key = declared_targets_key(&root)?;
    let previous_targets = extract_targets(root.get(key), key)?;
    let location = locate_targets(original_yaml, key)?;
    if !location_matches(&location, &root, key, &previous_targets) {
        return Err(AppError::YamlEdit(format!(
            "cannot losslessly locate the top-level `{key}:` entries in apm.yml"
        )));
    }

    let plan = plan_targets(&location, &previous_targets, mode)?;
    let remove_declaration =
        plan.updated.is_empty() && !matches!(location, TargetsLocation::Missing { .. });
    if plan.updated == previous_targets && !remove_declaration {
        return Ok(ApmReconcileResult {
            changed: false,
            previous_targets,
            updated_targets: plan.updated,
            rendered_yaml: original_yaml.to_owned(),
        });
    }
    if let TargetsLocation::Inline {
        has_comment: true, ..
    } = location
    {
        return Err(AppError::YamlEdit(format!(
            "apm.yml `{key}:` flow sequence contains comments that a rewrite would drop; \
             move the comments outside the brackets or convert it to a block sequence"
        )));
    }

    let rendered_yaml = render(original_yaml, &location, &plan, key);
    verify_round_trip(&root, &rendered_yaml, &plan.updated)?;

    Ok(ApmReconcileResult {
        changed: true,
        previous_targets,
        updated_targets: plan.updated,
        rendered_yaml,
    })
}

/// Atomically persist reconciled YAML to `path` via sibling `NamedTempFile` rename.
pub fn write_apm_manifest_atomic(path: &Path, rendered_yaml: &str) -> Result<(), AppError> {
    let target = resolve_write_target(path)?;
    write_atomic_to(&target, rendered_yaml, None)
}

/// Atomically persist `rendered_yaml` over the manifest captured in `snapshot`.
///
/// Fails closed with [`AppError::YamlEdit`] if the manifest path was retargeted to another
/// referent, or if the referent's identity or content changed since the snapshot was read.
pub fn write_apm_manifest_snapshot(
    snapshot: &ApmManifestSnapshot,
    rendered_yaml: &str,
) -> Result<(), AppError> {
    let target = resolve_write_target(&snapshot.state.path)?;
    verify_snapshot(snapshot, &target)?;
    write_atomic_to(&target, rendered_yaml, Some(snapshot))
}

fn missing_state(path: &Path) -> ApmManifestState {
    ApmManifestState {
        path: path.to_path_buf(),
        exists: false,
        ..Default::default()
    }
}

fn write_atomic_to(
    target: &Path,
    rendered_yaml: &str,
    snapshot: Option<&ApmManifestSnapshot>,
) -> Result<(), AppError> {
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    ensure_private_dir(&parent)?;

    let existing = match fs::metadata(target) {
        Ok(meta) => Some(meta),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(AppError::io(target, err)),
    };

    let mut tmp = tempfile::NamedTempFile::new_in(&parent).map_err(|e| AppError::io(&parent, e))?;
    tmp.write_all(rendered_yaml.as_bytes())
        .map_err(|e| AppError::io(tmp.path(), e))?;
    tmp.flush().map_err(|e| AppError::io(tmp.path(), e))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| AppError::io(tmp.path(), e))?;
    apply_permissions(tmp.path(), existing.as_ref().map(fs::Metadata::permissions))?;
    preserve_ownership(tmp.path(), target, existing.as_ref())?;
    // Re-check immediately before the rename to keep the conflict window minimal.
    if let Some(snapshot) = snapshot {
        verify_snapshot(snapshot, target)?;
    }
    tmp.persist(target)
        .map_err(|e| AppError::io(target, e.error))?;
    sync_dir(&parent)
}

/// Fail closed if `target` is no longer the snapshot referent, or if its identity or bytes moved.
fn verify_snapshot(snapshot: &ApmManifestSnapshot, target: &Path) -> Result<(), AppError> {
    let conflict = |what: &str| {
        AppError::YamlEdit(format!(
            "refusing to write apm.yml `{}`: {what} since it was read; rerun to reconcile again",
            snapshot.state.path.display()
        ))
    };
    if target != snapshot.referent {
        return Err(conflict(
            "the manifest path was retargeted to a different file",
        ));
    }
    if capture_file_identity(target)? != snapshot.identity {
        return Err(conflict("the manifest file was replaced or removed"));
    }
    if let Some(raw) = &snapshot.raw {
        let current = fs::read_to_string(target).map_err(|e| AppError::io(target, e))?;
        if current != *raw {
            return Err(conflict("the manifest content was modified concurrently"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn identity_of(meta: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt as _;
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
fn identity_of(_meta: &fs::Metadata) -> FileIdentity {
    FileIdentity { dev: 0, ino: 0 }
}

/// Keep the replaced manifest's owner and group, or abort before the rename.
#[cfg(unix)]
fn preserve_ownership(
    tmp: &Path,
    target: &Path,
    existing: Option<&fs::Metadata>,
) -> Result<(), AppError> {
    use std::os::unix::fs::MetadataExt as _;
    let Some(existing) = existing else {
        return Ok(());
    };
    let staged = fs::metadata(tmp).map_err(|e| AppError::io(tmp, e))?;
    if staged.uid() != existing.uid() {
        return Err(AppError::YamlEdit(format!(
            "refusing to replace `{}`: its owner (uid {}) differs from the writer (uid {}); \
             rerun as the file owner",
            target.display(),
            existing.uid(),
            staged.uid()
        )));
    }
    if staged.gid() != existing.gid() {
        std::os::unix::fs::chown(tmp, None, Some(existing.gid())).map_err(|err| {
            AppError::YamlEdit(format!(
                "refusing to replace `{}`: cannot preserve its group (gid {}): {err}",
                target.display(),
                existing.gid()
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn preserve_ownership(
    _tmp: &Path,
    _target: &Path,
    _existing: Option<&fs::Metadata>,
) -> Result<(), AppError> {
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Semantic helpers (`yaml_serde`)
// ---------------------------------------------------------------------------------------------

fn parse_root_mapping(raw: &str) -> Result<Mapping, AppError> {
    if raw
        .lines()
        .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
    {
        return Ok(Mapping::new());
    }
    match yaml_serde::from_str::<Value>(raw)? {
        Value::Mapping(mapping) => Ok(mapping),
        Value::Null => Ok(Mapping::new()),
        _ => Err(AppError::YamlEdit(
            "apm.yml root must be a YAML mapping".to_owned(),
        )),
    }
}

/// Pick the declared targets key. OpenAPM rejects `target:` together with `targets:`.
fn declared_targets_key(root: &Mapping) -> Result<&'static str, AppError> {
    match (
        root.contains_key(TARGETS_KEY),
        root.contains_key(LEGACY_TARGET_KEY),
    ) {
        (true, true) => Err(AppError::YamlEdit(
            "apm.yml declares both `target:` and `targets:`; OpenAPM rejects this manifest. \
             Keep only `targets:`"
                .to_owned(),
        )),
        (false, true) => Ok(LEGACY_TARGET_KEY),
        _ => Ok(TARGETS_KEY),
    }
}

fn extract_targets(value: Option<&Value>, key: &str) -> Result<Vec<String>, AppError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        // The legacy singular key accepts a comma-separated list (`target: claude,codex`).
        Some(Value::String(single)) if key == LEGACY_TARGET_KEY => single
            .split(',')
            .map(|part| {
                let part = part.trim();
                if part.is_empty() {
                    Err(AppError::YamlEdit(
                        "apm.yml `target:` contains an empty entry".to_owned(),
                    ))
                } else {
                    Ok(part.to_owned())
                }
            })
            .collect(),
        Some(Value::String(single)) => Ok(vec![single.clone()]),
        Some(Value::Sequence(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(name) => Ok(name.clone()),
                _ => Err(AppError::YamlEdit(format!(
                    "apm.yml `{key}:` entries must be strings"
                ))),
            })
            .collect(),
        Some(_) => Err(AppError::YamlEdit(format!(
            "apm.yml `{key}:` must be a string or a sequence of strings"
        ))),
    }
}

/// Split APM dependency entries of every resolved section into local paths and redacted
/// remote locators.
fn classify_apm_dependencies(root: &Mapping) -> (Vec<String>, Vec<String>) {
    let mut local = Vec::new();
    let mut remote = Vec::new();
    for section in APM_DEPENDENCY_SECTIONS {
        let Some(apm) = root.get(*section).and_then(|deps| deps.get("apm")) else {
            continue;
        };
        let entries: Vec<(Option<usize>, &Value)> = match apm {
            Value::Null => Vec::new(),
            Value::Sequence(items) => items
                .iter()
                .enumerate()
                .map(|(i, v)| (Some(i), v))
                .collect(),
            other => vec![(None, other)],
        };
        for (index, entry) in entries {
            match classify_dependency(entry) {
                DependencyKind::Local(spec) => local.push(spec),
                DependencyKind::Remote(hint) => {
                    let locator = index.map_or_else(
                        || format!("{section}.apm"),
                        |i| format!("{section}.apm[{i}]"),
                    );
                    remote.push(format!("{locator} ({hint})"));
                }
            }
        }
    }
    (local, remote)
}

enum DependencyKind {
    Local(String),
    /// A safe, redacted description of a remote entry (never the raw spec).
    Remote(String),
}

/// Classify one APM dependency entry. Unknown shapes are classified as remote so that the
/// `--offline` guard fails closed.
fn classify_dependency(entry: &Value) -> DependencyKind {
    match entry {
        Value::String(spec) if is_local_spec(spec) => DependencyKind::Local(spec.clone()),
        Value::String(spec) => DependencyKind::Remote(describe_remote_spec(spec)),
        Value::Mapping(map) => {
            if let Some(key) = REMOTE_DEP_KEYS.iter().find(|key| map.contains_key(**key)) {
                let hint = map.get(*key).and_then(Value::as_str).map_or_else(
                    || format!("`{key}` mapping"),
                    |spec| format!("`{key}` mapping, {}", describe_remote_spec(spec)),
                );
                return DependencyKind::Remote(hint);
            }
            if let Some(spec) = map.get("local").and_then(Value::as_str) {
                return DependencyKind::Local(spec.to_owned());
            }
            match map.get("path").and_then(Value::as_str) {
                Some(spec) if is_local_spec(spec) => DependencyKind::Local(spec.to_owned()),
                _ => DependencyKind::Remote("unrecognized mapping".to_owned()),
            }
        }
        _ => DependencyKind::Remote("unsupported value".to_owned()),
    }
}

fn is_local_spec(spec: &str) -> bool {
    let spec = spec.trim();
    matches!(spec, "." | ".." | "~")
        || ["/", "./", "../", "~/", "file://"]
            .iter()
            .any(|prefix| spec.starts_with(prefix))
}

/// Describe a remote spec without userinfo, path, query, or fragment.
fn describe_remote_spec(spec: &str) -> String {
    let spec = spec.trim();
    if let Some((scheme, rest)) = spec.split_once("://") {
        let authority = rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .rsplit('@')
            .next()
            .unwrap_or("");
        let scheme_ok = !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        let host_ok = !authority.is_empty()
            && authority
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
        return if scheme_ok && host_ok {
            format!("url {scheme}://{authority}")
        } else {
            "url".to_owned()
        };
    }
    // scp-like `user@host:path`: report only the host.
    if let Some((_, after_at)) = spec.split_once('@')
        && let Some((host, _)) = after_at.split_once(':')
        && !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return format!("git host {host}");
    }
    "registry or shorthand reference".to_owned()
}

fn verify_round_trip(
    original_root: &Mapping,
    rendered: &str,
    expected_targets: &[String],
) -> Result<(), AppError> {
    let parsed = parse_root_mapping(rendered).map_err(|err| {
        AppError::YamlEdit(format!("reconciled apm.yml failed to re-parse: {err}"))
    })?;
    if parsed.contains_key(LEGACY_TARGET_KEY) {
        return Err(AppError::YamlEdit(
            "round-trip guard: reconciled apm.yml still declares legacy `target:`".to_owned(),
        ));
    }
    if expected_targets.is_empty() && parsed.contains_key(TARGETS_KEY) {
        return Err(AppError::YamlEdit(
            "round-trip guard: empty `targets:` must be removed, not written".to_owned(),
        ));
    }
    let targets = extract_targets(parsed.get(TARGETS_KEY), TARGETS_KEY)?;
    if targets != expected_targets {
        return Err(AppError::YamlEdit(format!(
            "round-trip guard: reconciled targets {targets:?} differ from expected {expected_targets:?}"
        )));
    }
    let without_targets = |mapping: &Mapping| {
        let mut copy = mapping.clone();
        copy.shift_remove(TARGETS_KEY);
        copy.shift_remove(LEGACY_TARGET_KEY);
        copy
    };
    let before = without_targets(original_root);
    let after = without_targets(&parsed);
    if !before.iter().eq(after.iter()) {
        return Err(AppError::YamlEdit(
            "round-trip guard: non-`targets` keys drifted during reconciliation".to_owned(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Target planning
// ---------------------------------------------------------------------------------------------

/// Edit plan: which existing entries survive (by position) and which entries are appended.
struct TargetPlan {
    keep: Vec<bool>,
    appended: Vec<String>,
    updated: Vec<String>,
}

fn plan_targets(
    location: &TargetsLocation,
    previous: &[String],
    mode: &TargetUpdateMode,
) -> Result<TargetPlan, AppError> {
    let (keep, appended) = match mode {
        TargetUpdateMode::Union(add) => {
            validate_targets(add)?;
            let keep = vec![true; previous.len()];
            if previous.iter().any(|t| t == BARE_ALL_TARGET) {
                // A user-authored `all` already covers every target; never expand it.
                (keep, Vec::new())
            } else {
                let appended: BTreeSet<&String> =
                    add.iter().filter(|t| !previous.contains(t)).collect();
                (keep, appended.into_iter().cloned().collect())
            }
        }
        TargetUpdateMode::Replace(desired) => {
            validate_targets(desired)?;
            let mut emitted: Vec<&String> = Vec::new();
            let keep = previous
                .iter()
                .map(|t| {
                    let survive = desired.contains(t) && !emitted.contains(&t);
                    if survive {
                        emitted.push(t);
                    }
                    survive
                })
                .collect();
            let mut appended: Vec<String> = Vec::new();
            for t in desired {
                if !emitted.contains(&t) && !appended.contains(t) {
                    appended.push(t.clone());
                }
            }
            (keep, appended)
        }
    };

    // An inline scalar (`targets: claude`) is rewritten as a flow sequence; its single entry
    // maps onto `previous[0]` like any other entry.
    if let TargetsLocation::Block(block) = location
        && block.item_count() != previous.len()
    {
        return Err(AppError::YamlEdit(
            "apm.yml `targets:` block layout does not match its parsed entries".to_owned(),
        ));
    }

    let mut updated: Vec<String> = previous
        .iter()
        .zip(&keep)
        .filter(|(_, survive)| **survive)
        .map(|(t, _)| t.clone())
        .collect();
    updated.extend(appended.iter().cloned());
    Ok(TargetPlan {
        keep,
        appended,
        updated,
    })
}

fn validate_targets(targets: &[String]) -> Result<(), AppError> {
    for target in targets {
        if target.is_empty() || target.trim() != target {
            return Err(AppError::YamlEdit(format!(
                "invalid APM target name {target:?}"
            )));
        }
        if target.eq_ignore_ascii_case(BARE_ALL_TARGET) {
            return Err(AppError::YamlEdit(
                "refusing to write bare `all` into apm.yml `targets:`; pass explicit targets"
                    .to_owned(),
            ));
        }
        if target.chars().any(char::is_control) {
            return Err(AppError::YamlEdit(format!(
                "APM target name {target:?} contains control characters"
            )));
        }
        if !is_known_apm_target(target) {
            let known: Vec<&str> = HarnessId::ALL
                .iter()
                .filter_map(|harness| harness.apm_target_name())
                .collect();
            return Err(AppError::YamlEdit(format!(
                "unknown OpenAPM target {target:?}; expected one of: {}",
                known.join(", ")
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Lexical location of the top-level `targets:` span
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
enum TargetsLocation {
    /// No top-level `targets:` key; insert a block sequence at `insert_at`.
    Missing { insert_at: usize },
    /// `targets:` followed by block sequence items on subsequent lines (or a null value).
    Block(BlockTargets),
    /// Inline value on the key line: flow sequence (`[a, b]`) or a single scalar.
    Inline {
        /// Byte offset of the column-0 key token.
        key_start: usize,
        /// Byte offset just after the key token (including its `:`).
        key_token_end: usize,
        value_start: usize,
        value_end: usize,
        /// True when a flow sequence contains a `#` comment between its brackets.
        has_comment: bool,
    },
}

impl TargetsLocation {
    const fn style(&self) -> TargetsStyle {
        match self {
            Self::Missing { .. } => TargetsStyle::Missing,
            Self::Block(_) => TargetsStyle::Block,
            Self::Inline { .. } => TargetsStyle::Flow,
        }
    }
}

#[derive(Debug)]
struct BlockTargets {
    /// Byte offset of the column-0 key token.
    key_start: usize,
    /// Byte offset just after the `targets:` token on the key line.
    key_token_end: usize,
    /// Byte offset just after the key line (including its newline, if any).
    key_line_end: usize,
    /// Byte offset just after the last item line.
    region_end: usize,
    /// Lines between `key_line_end` and `region_end`.
    lines: Vec<RegionLine>,
}

impl BlockTargets {
    fn item_count(&self) -> usize {
        self.lines
            .iter()
            .filter(|line| matches!(line, RegionLine::Item { .. }))
            .count()
    }

    fn item_values(&self) -> Vec<&str> {
        self.lines
            .iter()
            .filter_map(|line| match line {
                RegionLine::Item { value, .. } => Some(value.as_str()),
                RegionLine::Other(_) => None,
            })
            .collect()
    }
}

#[derive(Debug)]
enum RegionLine {
    /// A `- value` sequence item line. `prefix` is the indentation, dash, and spacing.
    Item {
        prefix: String,
        value: String,
        text: String,
    },
    /// A blank or comment line inside the sequence region.
    Other(String),
}

fn location_matches(
    location: &TargetsLocation,
    root: &Mapping,
    key: &str,
    targets: &[String],
) -> bool {
    match location {
        TargetsLocation::Missing { .. } => {
            !root.contains_key(TARGETS_KEY) && !root.contains_key(LEGACY_TARGET_KEY)
        }
        TargetsLocation::Block(block) => root.contains_key(key) && block.item_values() == targets,
        TargetsLocation::Inline { .. } => root.contains_key(key),
    }
}

fn split_lines(raw: &str) -> Vec<(usize, &str)> {
    let mut lines = Vec::new();
    let mut start = 0;
    for line in raw.split_inclusive('\n') {
        lines.push((start, line));
        start += line.len();
    }
    lines
}

fn strip_eol(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

fn is_comment_or_blank(content: &str) -> bool {
    let trimmed = content.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

/// Return the byte length of a column-0 `<key>:` token on `content`, if present.
fn key_token_len(content: &str, key: &str) -> Option<usize> {
    [
        format!("{key}:"),
        format!("\"{key}\":"),
        format!("'{key}':"),
    ]
    .iter()
    .find_map(|token| {
        let rest = content.strip_prefix(token.as_str())?;
        (rest.is_empty() || rest.starts_with([' ', '\t'])).then_some(token.len())
    })
}

fn locate_targets(raw: &str, key: &str) -> Result<TargetsLocation, AppError> {
    let lines = split_lines(raw);
    let mut found: Option<(usize, usize, usize)> = None;
    for (idx, (start, line)) in lines.iter().enumerate() {
        if let Some(len) = key_token_len(strip_eol(line), key) {
            if found.is_some() {
                return Err(AppError::YamlEdit(format!(
                    "apm.yml declares `{key}:` more than once"
                )));
            }
            found = Some((idx, *start, len));
        }
    }

    let Some((idx, start, token_len)) = found else {
        return Ok(TargetsLocation::Missing {
            insert_at: missing_insert_offset(&lines, raw.len()),
        });
    };
    let key_line = lines.get(idx).map_or("", |(_, line)| *line);
    let content = strip_eol(key_line);
    let after_key = content.get(token_len..).unwrap_or("");
    let value = after_key.trim_start();
    let value_start = start + token_len + (after_key.len() - value.len());

    let key_token_end = start + token_len;
    if value.is_empty() || value.starts_with('#') {
        return locate_block(&lines, idx, start, key_token_end, start + key_line.len());
    }
    if value.starts_with('[') {
        let (close, has_comment) = find_flow_close(raw, value_start).ok_or_else(|| {
            AppError::YamlEdit(format!("unterminated `{key}:` flow sequence in apm.yml"))
        })?;
        let value_end = close + 1;
        ensure_line_tail_is_comment(raw, value_end)?;
        return Ok(TargetsLocation::Inline {
            key_start: start,
            key_token_end,
            value_start,
            value_end,
            has_comment,
        });
    }
    if value.starts_with(['{', '&', '*', '!', '|', '>', '?', '-']) {
        return Err(AppError::YamlEdit(format!(
            "unsupported apm.yml `{key}:` value form (mapping, anchor, alias, tag, or block scalar)"
        )));
    }
    let (_, consumed) = parse_scalar_token(value)
        .ok_or_else(|| AppError::YamlEdit(format!("unparseable apm.yml `{key}:` scalar value")))?;
    let value_end = value_start + consumed;
    ensure_line_tail_is_comment(raw, value_end)?;
    Ok(TargetsLocation::Inline {
        key_start: start,
        key_token_end,
        value_start,
        value_end,
        has_comment: false,
    })
}

fn locate_block(
    lines: &[(usize, &str)],
    key_idx: usize,
    key_start: usize,
    key_token_end: usize,
    key_line_end: usize,
) -> Result<TargetsLocation, AppError> {
    let mut region: Vec<RegionLine> = Vec::new();
    let mut pending: Vec<RegionLine> = Vec::new();
    let mut region_end = key_line_end;
    let mut indent: Option<String> = None;

    for (start, line) in lines.iter().skip(key_idx + 1) {
        let content = strip_eol(line);
        if is_comment_or_blank(content) {
            pending.push(RegionLine::Other((*line).to_owned()));
            continue;
        }
        let trimmed = content.trim_start();
        let leading = &content[..content.len() - trimmed.len()];
        if !is_dash_item(trimmed) {
            if leading.is_empty() {
                break;
            }
            return Err(AppError::YamlEdit(
                "unsupported multi-line or nested content under apm.yml `targets:`".to_owned(),
            ));
        }
        match &indent {
            Some(existing) if existing != leading => {
                return Err(AppError::YamlEdit(
                    "inconsistent indentation under apm.yml `targets:`".to_owned(),
                ));
            }
            Some(_) => {}
            None => indent = Some(leading.to_owned()),
        }
        let item = parse_block_item(content, line)?;
        region.append(&mut pending);
        region.push(item);
        region_end = start + line.len();
    }

    Ok(TargetsLocation::Block(BlockTargets {
        key_start,
        key_token_end,
        key_line_end,
        region_end,
        lines: region,
    }))
}

fn is_dash_item(trimmed: &str) -> bool {
    trimmed
        .strip_prefix('-')
        .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
}

fn parse_block_item(content: &str, line: &str) -> Result<RegionLine, AppError> {
    let unsupported = || {
        AppError::YamlEdit(
            "unsupported apm.yml `targets:` item (only plain or quoted strings are editable)"
                .to_owned(),
        )
    };
    let trimmed = content.trim_start();
    let after_dash = trimmed.get(1..).ok_or_else(unsupported)?;
    let value = after_dash.trim_start();
    if value.is_empty() || value.starts_with(['#', '[', '{', '&', '*', '!', '|', '>', '?', '-']) {
        return Err(unsupported());
    }
    let prefix = content[..content.len() - value.len()].to_owned();
    let (parsed, consumed) = parse_scalar_token(value).ok_or_else(unsupported)?;
    let tail = value.get(consumed..).unwrap_or("").trim_start();
    if !(tail.is_empty() || tail.starts_with('#')) {
        return Err(unsupported());
    }
    Ok(RegionLine::Item {
        prefix,
        value: parsed,
        text: line.to_owned(),
    })
}

/// Parse a single plain, single-quoted, or double-quoted scalar at the start of `s`.
/// Returns the decoded value and the number of bytes the token occupies.
fn parse_scalar_token(s: &str) -> Option<(String, usize)> {
    if let Some(rest) = s.strip_prefix('"') {
        let mut escaped = false;
        for (idx, ch) in rest.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => {
                    let token = s.get(..idx + 2)?;
                    let decoded: String = serde_json::from_str(token).ok()?;
                    return Some((decoded, token.len()));
                }
                _ => {}
            }
        }
        return None;
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let mut decoded = String::new();
        let mut chars = rest.char_indices().peekable();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\'' {
                if matches!(chars.peek(), Some((_, '\''))) {
                    chars.next();
                    decoded.push('\'');
                } else {
                    return Some((decoded, idx + 2));
                }
            } else {
                decoded.push(ch);
            }
        }
        return None;
    }
    let end = find_comment_start(s).unwrap_or(s.len());
    let plain = s.get(..end)?.trim_end();
    (!plain.is_empty()).then(|| (plain.to_owned(), plain.len()))
}

/// Byte index of a ` #` comment start (a `#` preceded by whitespace).
fn find_comment_start(s: &str) -> Option<usize> {
    let mut prev_ws = false;
    for (idx, ch) in s.char_indices() {
        if ch == '#' && prev_ws {
            return Some(idx);
        }
        prev_ws = ch.is_whitespace();
    }
    None
}

/// Find the byte index of the `]` matching the `[` at `open`, honoring quotes and comments.
/// The flag reports whether a `#` comment occurs between the brackets.
fn find_flow_close(raw: &str, open: usize) -> Option<(usize, bool)> {
    let tail = raw.get(open..)?;
    let mut depth = 0usize;
    let (mut in_single, mut in_double, mut escaped, mut in_comment) = (false, false, false, false);
    let mut has_comment = false;
    let mut prev_ws = true;
    for (offset, ch) in tail.char_indices() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                prev_ws = true;
            }
            continue;
        }
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' if prev_ws => {
                in_comment = true;
                has_comment = true;
            }
            '[' | '{' => depth += 1,
            ']' | '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some((open + offset, has_comment));
                }
            }
            _ => {}
        }
        prev_ws = ch.is_whitespace();
    }
    None
}

fn ensure_line_tail_is_comment(raw: &str, from: usize) -> Result<(), AppError> {
    let tail = raw.get(from..).unwrap_or("");
    let line_tail = strip_eol(tail.split_inclusive('\n').next().unwrap_or(""));
    let trimmed = line_tail.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        Ok(())
    } else {
        Err(AppError::YamlEdit(
            "unexpected content after apm.yml `targets:` value".to_owned(),
        ))
    }
}

/// Insert point for a missing `targets:` key: after the last content line, so trailing footer
/// comments, blank lines, and a `...` document-end marker stay at the end of the file.
fn missing_insert_offset(lines: &[(usize, &str)], total_len: usize) -> usize {
    lines
        .iter()
        .filter(|(_, line)| {
            let content = strip_eol(line);
            let trimmed = content.trim();
            !is_comment_or_blank(content) && trimmed != "..." && trimmed != "---"
        })
        .map(|(start, line)| start + line.len())
        .next_back()
        .unwrap_or(total_len)
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

/// Render the edited manifest. `key` is the declared key; a legacy `target:` token is always
/// rewritten as `targets:`. An empty `plan.updated` removes the declaration entirely.
fn render(raw: &str, location: &TargetsLocation, plan: &TargetPlan, key: &str) -> String {
    let newline = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = String::with_capacity(raw.len() + 64);
    match location {
        TargetsLocation::Missing { insert_at } => {
            if plan.updated.is_empty() {
                // Never write `targets: []`; an absent key already means "no targets".
                out.push_str(raw);
                return out;
            }
            let (head, tail) = raw.split_at(*insert_at);
            out.push_str(head);
            if !out.is_empty() && !out.ends_with('\n') {
                out.push_str(newline);
            }
            out.push_str(TARGETS_KEY);
            out.push(':');
            out.push_str(newline);
            for target in &plan.updated {
                push_item(&mut out, DEFAULT_ITEM_PREFIX, target, newline);
            }
            out.push_str(tail);
        }
        TargetsLocation::Inline {
            key_start,
            key_token_end,
            value_start,
            value_end,
            ..
        } => {
            out.push_str(&raw[..*key_start]);
            if plan.updated.is_empty() {
                // Drop the whole declaration line (value and trailing comment).
                out.push_str(&raw[line_end_after(raw, *value_end)..]);
                return out;
            }
            push_key_token(&mut out, raw, *key_start, *key_token_end, key);
            out.push_str(&raw[*key_token_end..*value_start]);
            out.push_str(&render_flow(&plan.updated));
            out.push_str(&raw[*value_end..]);
        }
        TargetsLocation::Block(block) => render_block(raw, block, plan, key, newline, &mut out),
    }
    out
}

/// Byte offset just past the line that contains `from` (including its newline, if any).
fn line_end_after(raw: &str, from: usize) -> usize {
    raw.get(from..)
        .and_then(|tail| tail.find('\n'))
        .map_or(raw.len(), |idx| from + idx + 1)
}

/// Emit the key token, renaming a legacy `target:` declaration to `targets:`.
fn push_key_token(out: &mut String, raw: &str, key_start: usize, key_token_end: usize, key: &str) {
    if key == TARGETS_KEY {
        out.push_str(&raw[key_start..key_token_end]);
    } else {
        out.push_str(TARGETS_KEY);
        out.push(':');
    }
}

fn render_block(
    raw: &str,
    block: &BlockTargets,
    plan: &TargetPlan,
    key: &str,
    newline: &str,
    out: &mut String,
) {
    out.push_str(&raw[..block.key_start]);
    if plan.updated.is_empty() {
        // Remove the key line and every item; keep user comment and blank lines verbatim.
        for line in &block.lines {
            if let RegionLine::Other(text) = line {
                out.push_str(&with_newline(text, newline));
            }
        }
        out.push_str(&raw[block.region_end..]);
        return;
    }
    push_key_token(out, raw, block.key_start, block.key_token_end, key);
    out.push_str(&raw[block.key_token_end..block.key_line_end]);

    let mut region: Vec<String> = Vec::new();
    let mut insert_pos = 0usize;
    let mut item_prefix: Option<&str> = None;
    let mut item_idx = 0usize;
    for line in &block.lines {
        match line {
            RegionLine::Item { prefix, text, .. } => {
                item_prefix.get_or_insert(prefix.as_str());
                if plan.keep.get(item_idx).copied().unwrap_or(false) {
                    region.push(with_newline(text, newline));
                    insert_pos = region.len();
                }
                item_idx += 1;
            }
            RegionLine::Other(text) => region.push(with_newline(text, newline)),
        }
    }
    let prefix = item_prefix.unwrap_or(DEFAULT_ITEM_PREFIX);
    let appended: Vec<String> = plan
        .appended
        .iter()
        .map(|target| {
            let mut line = String::new();
            push_item(&mut line, prefix, target, newline);
            line
        })
        .collect();
    region.splice(insert_pos..insert_pos, appended);

    if !region.is_empty() && !out.is_empty() && !out.ends_with('\n') {
        out.push_str(newline);
    }
    for line in region {
        out.push_str(&line);
    }
    out.push_str(&raw[block.region_end..]);
}

fn with_newline(text: &str, newline: &str) -> String {
    if text.ends_with('\n') {
        text.to_owned()
    } else {
        format!("{text}{newline}")
    }
}

fn push_item(out: &mut String, prefix: &str, target: &str, newline: &str) {
    out.push_str(prefix);
    out.push_str(&render_scalar(target));
    out.push_str(newline);
}

fn render_flow(targets: &[String]) -> String {
    let items: Vec<String> = targets.iter().map(|t| render_scalar(t)).collect();
    format!("[{}]", items.join(", "))
}

/// Render a target as a plain scalar when unambiguous, else as a double-quoted scalar.
fn render_scalar(target: &str) -> String {
    let plain_charset = target
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'));
    if plain_charset && !is_yaml_special_plain(target) {
        target.to_owned()
    } else {
        serde_json::to_string(target).unwrap_or_else(|_| format!("\"{target}\""))
    }
}

fn is_yaml_special_plain(value: &str) -> bool {
    const RESERVED: &[&str] = &["null", "true", "false", "yes", "no", "on", "off", "y", "n"];
    RESERVED.iter().any(|r| value.eq_ignore_ascii_case(r))
        || value.parse::<f64>().is_ok()
        || value.starts_with("0x")
        || value.starts_with("0o")
}

// ---------------------------------------------------------------------------------------------
// Atomic write helpers
// ---------------------------------------------------------------------------------------------

/// Resolve the file to replace. A symlinked manifest is written through to its target so the
/// user's symlink (for example a dotfile manager link) is preserved.
fn resolve_write_target(path: &Path) -> Result<PathBuf, AppError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            fs::canonicalize(path).map_err(|e| AppError::io(path, e))
        }
        Ok(meta) if meta.is_dir() => Err(AppError::YamlEdit(format!(
            "refusing to overwrite directory `{}` with apm.yml content",
            path.display()
        ))),
        Ok(_) => Ok(path.to_path_buf()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(err) => Err(AppError::io(path, err)),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), AppError> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| AppError::io(dir, e))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| AppError::io(dir, e))
    }
}

fn apply_permissions(tmp: &Path, existing: Option<fs::Permissions>) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = existing.map_or(0o600, |perms| perms.mode() & 0o7777);
        fs::set_permissions(tmp, fs::Permissions::from_mode(mode)).map_err(|e| AppError::io(tmp, e))
    }
    #[cfg(not(unix))]
    {
        match existing {
            Some(perms) => fs::set_permissions(tmp, perms).map_err(|e| AppError::io(tmp, e)),
            None => Ok(()),
        }
    }
}

fn sync_dir(dir: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        fs::File::open(dir)
            .and_then(|handle| handle.sync_all())
            .map_err(|e| AppError::io(dir, e))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn names(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn replace(items: &[&str]) -> TargetUpdateMode {
        TargetUpdateMode::Replace(names(items))
    }

    fn reparse_targets(rendered: &str) -> Result<Vec<String>, AppError> {
        let root = parse_root_mapping(rendered)?;
        extract_targets(root.get(TARGETS_KEY), TARGETS_KEY)
    }

    const MISSING: &str = "\
# Header comment: user-owned APM manifest
name: my-skills   # inline name comment
version: 1.0.0
dependencies:
  apm:
    - ./local/pkg   # local dep
    - microsoft/apm-sample-package
scripts:
  build: echo hi
# Footer comment
";

    #[test]
    fn state1_missing_targets_key_is_inserted_losslessly() -> TestResult {
        let res = reconcile_apm_manifest(MISSING, &replace(&["codex", "claude"]))?;
        assert!(res.changed);
        assert!(res.previous_targets.is_empty());
        assert_eq!(res.updated_targets, names(&["codex", "claude"]));
        let expected = MISSING.replace(
            "# Footer comment\n",
            "targets:\n  - codex\n  - claude\n# Footer comment\n",
        );
        assert_eq!(res.rendered_yaml, expected);
        assert_eq!(reparse_targets(&res.rendered_yaml)?, res.updated_targets);
        Ok(())
    }

    #[test]
    fn missing_targets_in_empty_and_comment_only_files() -> TestResult {
        let res = reconcile_apm_manifest("", &replace(&["claude"]))?;
        assert_eq!(res.rendered_yaml, "targets:\n  - claude\n");

        let comments = "# only a comment\n";
        let res = reconcile_apm_manifest(comments, &replace(&["claude"]))?;
        assert_eq!(
            res.rendered_yaml,
            "# only a comment\ntargets:\n  - claude\n"
        );

        let no_newline = "name: x";
        let res = reconcile_apm_manifest(no_newline, &replace(&["claude"]))?;
        assert_eq!(res.rendered_yaml, "name: x\ntargets:\n  - claude\n");
        Ok(())
    }

    const BLOCK: &str = "\
# header
name: x
targets:   # managed by aitools-skills
  - claude   # keep me
  - codex
  # interleaved comment
  - gemini
dependencies:
  apm:
    - ./pkg
# footer
";

    #[test]
    fn state2_block_sequence_replace_preserves_comments_and_user_keys() -> TestResult {
        let res = reconcile_apm_manifest(BLOCK, &replace(&["cursor", "claude"]))?;
        assert!(res.changed);
        assert_eq!(res.previous_targets, names(&["claude", "codex", "gemini"]));
        assert_eq!(res.updated_targets, names(&["claude", "cursor"]));
        let expected = "\
# header
name: x
targets:   # managed by aitools-skills
  - claude   # keep me
  - cursor
  # interleaved comment
dependencies:
  apm:
    - ./pkg
# footer
";
        assert_eq!(res.rendered_yaml, expected);
        Ok(())
    }

    #[test]
    fn block_sequence_union_appends_sorted_new_targets() -> TestResult {
        let mode = TargetUpdateMode::Union(names(&["opencode", "cursor", "claude"]));
        let res = reconcile_apm_manifest(BLOCK, &mode)?;
        assert_eq!(
            res.updated_targets,
            names(&["claude", "codex", "gemini", "cursor", "opencode"])
        );
        let expected = BLOCK.replace("  - gemini\n", "  - gemini\n  - cursor\n  - opencode\n");
        assert_eq!(res.rendered_yaml, expected);
        Ok(())
    }

    #[test]
    fn block_sequence_at_key_indent_and_crlf_are_preserved() -> TestResult {
        let raw = "targets:\r\n- claude\r\n- codex\r\nname: x\r\n";
        let res = reconcile_apm_manifest(raw, &replace(&["claude", "cursor"]))?;
        assert_eq!(
            res.rendered_yaml,
            "targets:\r\n- claude\r\n- cursor\r\nname: x\r\n"
        );
        Ok(())
    }

    /// APM-01: removing the last target removes the declaration; `targets: []` is never written.
    #[test]
    fn replace_with_empty_list_removes_targets_declaration() -> TestResult {
        let res = reconcile_apm_manifest(BLOCK, &replace(&[]))?;
        assert!(res.changed);
        assert!(res.updated_targets.is_empty());
        let expected = "\
# header
name: x
  # interleaved comment
dependencies:
  apm:
    - ./pkg
# footer
";
        assert_eq!(res.rendered_yaml, expected);
        let root = parse_root_mapping(&res.rendered_yaml)?;
        assert!(!root.contains_key(TARGETS_KEY));
        assert!(!root.contains_key(LEGACY_TARGET_KEY));
        assert!(root.contains_key("name") && root.contains_key("dependencies"));

        let flow = "# top\nname: x\ntargets: [claude, codex] # t\nversion: 2\n# bottom\n";
        let res = reconcile_apm_manifest(flow, &replace(&[]))?;
        assert_eq!(res.rendered_yaml, "# top\nname: x\nversion: 2\n# bottom\n");

        let at_eof = "name: x\ntargets: [claude]";
        let res = reconcile_apm_manifest(at_eof, &replace(&[]))?;
        assert_eq!(res.rendered_yaml, "name: x\n");

        // A pre-existing invalid `targets: []` (or null) is removed rather than kept.
        for raw in ["name: x\ntargets: []\n", "name: x\ntargets:\n"] {
            let res = reconcile_apm_manifest(raw, &replace(&[]))?;
            assert!(res.changed, "{raw:?}");
            assert_eq!(res.rendered_yaml, "name: x\n");
        }
        Ok(())
    }

    /// APM-02: the legacy singular `target:` key is read, migrated, removed, and never
    /// coexists with `targets:`.
    #[test]
    fn legacy_singular_target_key_is_supported() -> TestResult {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("apm.yml");
        fs::write(&path, "name: x\ntarget: claude,codex # legacy\n")?;
        let state = inspect_apm_manifest(&path)?;
        assert_eq!(state.targets, names(&["claude", "codex"]));
        assert_eq!(state.targets_style, Some(TargetsStyle::Flow));

        let raw = "name: x\ntarget: claude # legacy\nversion: 1\n";
        let res = reconcile_apm_manifest(raw, &TargetUpdateMode::Union(names(&["codex"])))?;
        assert_eq!(res.previous_targets, names(&["claude"]));
        assert_eq!(
            res.rendered_yaml,
            "name: x\ntargets: [claude, codex] # legacy\nversion: 1\n"
        );

        let block = "target:\n  - claude\n  - codex\nname: x\n";
        let res = reconcile_apm_manifest(block, &replace(&["codex"]))?;
        assert_eq!(res.rendered_yaml, "targets:\n  - codex\nname: x\n");

        let res = reconcile_apm_manifest(raw, &replace(&[]))?;
        assert_eq!(res.rendered_yaml, "name: x\nversion: 1\n");

        // Unchanged legacy declarations are left as written.
        let res = reconcile_apm_manifest(raw, &replace(&["claude"]))?;
        assert!(!res.changed);
        assert_eq!(res.rendered_yaml, raw);

        let both = "target: claude\ntargets: [codex]\n";
        assert!(matches!(
            reconcile_apm_manifest(both, &replace(&["codex"])),
            Err(AppError::YamlEdit(_))
        ));
        fs::write(&path, both)?;
        assert!(matches!(
            inspect_apm_manifest(&path),
            Err(AppError::YamlEdit(_))
        ));
        Ok(())
    }

    /// APM-02: new target values must be canonical OpenAPM target names.
    #[test]
    fn unknown_target_names_fail_closed() -> TestResult {
        for bad in [
            "antigravity",
            "kimi",
            "qwen",
            "antigravity-ide",
            "Claude",
            "claud",
            "a b",
            "",
        ] {
            assert!(
                matches!(
                    reconcile_apm_manifest(BLOCK, &replace(&["claude", bad])),
                    Err(AppError::YamlEdit(_))
                ),
                "{bad:?} must be rejected"
            );
            assert!(matches!(
                reconcile_apm_manifest(BLOCK, &TargetUpdateMode::Union(names(&[bad]))),
                Err(AppError::YamlEdit(_))
            ));
        }
        for good in [
            "agent-skills",
            "claude",
            "codex",
            "copilot",
            "cursor",
            "gemini",
            "windsurf",
            "vscode",
            "opencode",
            "kiro",
            "grok-build",
            "hermes",
        ] {
            assert!(is_known_apm_target(good), "{good}");
        }
        // Unrecognized user targets already in the file survive a union.
        let user = "targets: [my-custom]\n";
        let res = reconcile_apm_manifest(user, &TargetUpdateMode::Union(names(&["claude"])))?;
        assert_eq!(res.rendered_yaml, "targets: [my-custom, claude]\n");
        Ok(())
    }

    /// YAML-02: a flow sequence with internal comments is never silently rewritten.
    #[test]
    fn flow_sequence_with_internal_comments_fails_closed() -> TestResult {
        let multiline = "targets: [\n  claude,  # c1\n  codex\n]\nname: y\n";
        for mode in [
            replace(&["codex", "gemini"]),
            replace(&[]),
            TargetUpdateMode::Union(names(&["cursor"])),
        ] {
            assert!(
                matches!(
                    reconcile_apm_manifest(multiline, &mode),
                    Err(AppError::YamlEdit(_))
                ),
                "{mode:?}"
            );
        }
        // No change needed: the file is returned untouched.
        let res = reconcile_apm_manifest(multiline, &replace(&["claude", "codex"]))?;
        assert!(!res.changed);

        // `#` inside a quoted item is not a comment.
        let quoted = "targets: [\"x #y\", codex]  # tail\n";
        let res = reconcile_apm_manifest(quoted, &replace(&["codex"]))?;
        assert_eq!(res.rendered_yaml, "targets: [codex]  # tail\n");
        Ok(())
    }

    #[test]
    fn state3_flow_sequence_updates_and_round_trips() -> TestResult {
        let raw = "name: x\ntargets: [claude, codex]  # flow comment\nversion: 2\n";
        let res = reconcile_apm_manifest(raw, &replace(&["codex", "gemini"]))?;
        assert_eq!(
            res.rendered_yaml,
            "name: x\ntargets: [codex, gemini]  # flow comment\nversion: 2\n"
        );
        assert_eq!(
            reparse_targets(&res.rendered_yaml)?,
            names(&["codex", "gemini"])
        );

        let quoted = "targets: [\"claude\", 'codex']\n";
        let res = reconcile_apm_manifest(quoted, &replace(&["claude"]))?;
        assert_eq!(res.rendered_yaml, "targets: [claude]\n");

        let multiline = "targets: [\n  claude,\n  codex\n]\nname: y\n";
        let res = reconcile_apm_manifest(multiline, &replace(&["codex", "gemini"]))?;
        assert_eq!(res.rendered_yaml, "targets: [codex, gemini]\nname: y\n");

        let scalar = "targets: claude # single\n";
        let res = reconcile_apm_manifest(scalar, &replace(&["claude", "codex"]))?;
        assert_eq!(res.rendered_yaml, "targets: [claude, codex] # single\n");
        Ok(())
    }

    #[test]
    fn state4_inspect_detects_styles_and_local_vs_remote_deps() -> TestResult {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("apm.yml");
        let raw = "\
# header comment
name: demo  # inline
targets: [claude, codex] # inline targets comment
dependencies:
  apm:
    - ./skills/local-a
    - ../sibling
    - /abs/pkg
    - ~/home-pkg
    - microsoft/apm-sample-package
    - https://example.com/org/repo.git
    - git: git@github.com:org/private.git
      path: skills/x
    - path: ./mapped-local
    - local: ../mapped-local-2
    - name: unknown-shape
  mcp:
    - io.github.example/server
scripts:
  test: echo ok
# footer comment
";
        fs::write(&path, raw)?;
        let state = inspect_apm_manifest(&path)?;
        assert!(state.exists);
        assert_eq!(state.path, path);
        assert_eq!(state.targets_style, Some(TargetsStyle::Flow));
        assert_eq!(state.targets, names(&["claude", "codex"]));
        assert_eq!(
            state.local_apm_deps,
            names(&[
                "./skills/local-a",
                "../sibling",
                "/abs/pkg",
                "~/home-pkg",
                "./mapped-local",
                "../mapped-local-2",
            ])
        );
        assert_eq!(
            state.remote_apm_deps,
            names(&[
                "dependencies.apm[4] (registry or shorthand reference)",
                "dependencies.apm[5] (url https://example.com)",
                "dependencies.apm[6] (`git` mapping, git host github.com)",
                "dependencies.apm[9] (unrecognized mapping)",
            ])
        );

        fs::write(&path, BLOCK)?;
        let state = inspect_apm_manifest(&path)?;
        assert_eq!(state.targets_style, Some(TargetsStyle::Block));
        assert_eq!(state.local_apm_deps, names(&["./pkg"]));
        assert!(state.remote_apm_deps.is_empty());

        fs::write(&path, MISSING)?;
        let state = inspect_apm_manifest(&path)?;
        assert_eq!(state.targets_style, Some(TargetsStyle::Missing));
        assert!(state.targets.is_empty());
        assert_eq!(
            state.remote_apm_deps,
            names(&["dependencies.apm[1] (registry or shorthand reference)"])
        );

        let missing = inspect_apm_manifest(&tmp.path().join("absent.yml"))?;
        assert!(!missing.exists);
        assert_eq!(missing.targets_style, None);
        Ok(())
    }

    /// APM-05 / APM-06: development dependency sections are inspected, and remote entries are
    /// reported only as redacted locators.
    #[test]
    fn dev_dependencies_are_inspected_and_remote_specs_redacted() -> TestResult {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("apm.yml");
        let raw = "\
dependencies:
  apm:
    - ./prod-local
devDependencies:
  apm:
    - ./dev-local
    - https://user:s3cr3t@git.example.com/org/private.git?token=abc
    - git: https://ci:hunter2@host.example/x.git
dev_dependencies:
  apm: deploy@ci.example:org/repo.git
";
        fs::write(&path, raw)?;
        let state = inspect_apm_manifest(&path)?;
        assert_eq!(
            state.local_apm_deps,
            names(&["./prod-local", "./dev-local"])
        );
        assert_eq!(
            state.remote_apm_deps,
            names(&[
                "devDependencies.apm[1] (url https://git.example.com)",
                "devDependencies.apm[2] (`git` mapping, url https://host.example)",
                "dev_dependencies.apm (git host ci.example)",
            ])
        );
        let joined = state.remote_apm_deps.join(" ");
        for secret in ["s3cr3t", "abc", "hunter2", "user", "deploy", "org/"] {
            assert!(!joined.contains(secret), "leaked {secret}: {joined}");
        }
        Ok(())
    }

    /// YAML-01: the commit is bound to the snapshot's referent, identity, and content.
    #[test]
    fn snapshot_write_rejects_concurrent_modification() -> TestResult {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("apm.yml");
        fs::write(&path, "targets: [claude]\n")?;

        let snapshot = read_apm_manifest_snapshot(&path)?;
        assert_eq!(snapshot.raw.as_deref(), Some("targets: [claude]\n"));
        assert_eq!(snapshot.state.targets, names(&["claude"]));
        write_apm_manifest_snapshot(&snapshot, "targets: [codex]\n")?;
        assert_eq!(fs::read_to_string(&path)?, "targets: [codex]\n");

        // In-place content change after the read.
        let snapshot = read_apm_manifest_snapshot(&path)?;
        fs::write(&path, "targets: [gemini]\n")?;
        assert!(matches!(
            write_apm_manifest_snapshot(&snapshot, "targets: [cursor]\n"),
            Err(AppError::YamlEdit(_))
        ));
        assert_eq!(fs::read_to_string(&path)?, "targets: [gemini]\n");

        // Replacement by another inode with identical bytes.
        let snapshot = read_apm_manifest_snapshot(&path)?;
        let other = tmp.path().join("other.yml");
        fs::write(&other, "targets: [gemini]\n")?;
        fs::rename(&other, &path)?;
        assert!(matches!(
            write_apm_manifest_snapshot(&snapshot, "targets: [cursor]\n"),
            Err(AppError::YamlEdit(_))
        ));

        // Removal after the read.
        let snapshot = read_apm_manifest_snapshot(&path)?;
        fs::remove_file(&path)?;
        assert!(matches!(
            write_apm_manifest_snapshot(&snapshot, "targets: [cursor]\n"),
            Err(AppError::YamlEdit(_))
        ));
        assert!(!path.exists());

        let missing = read_apm_manifest_snapshot(&path)?;
        assert!(!missing.state.exists);
        assert!(missing.raw.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_write_rejects_symlink_retarget() -> TestResult {
        let tmp = TempDir::new()?;
        let first = tmp.path().join("first.yml");
        let second = tmp.path().join("second.yml");
        fs::write(&first, "targets: [claude]\n")?;
        fs::write(&second, "targets: [claude]\n")?;
        let link = tmp.path().join("apm.yml");
        std::os::unix::fs::symlink(&first, &link)?;

        let snapshot = read_apm_manifest_snapshot(&link)?;
        assert_eq!(snapshot.referent(), fs::canonicalize(&first)?);
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink(&second, &link)?;
        assert!(matches!(
            write_apm_manifest_snapshot(&snapshot, "targets: [codex]\n"),
            Err(AppError::YamlEdit(_))
        ));
        assert_eq!(fs::read_to_string(&first)?, "targets: [claude]\n");
        assert_eq!(fs::read_to_string(&second)?, "targets: [claude]\n");

        let dangling = tmp.path().join("dangling.yml");
        std::os::unix::fs::symlink(tmp.path().join("nowhere.yml"), &dangling)?;
        assert!(!read_apm_manifest_snapshot(&dangling)?.state.exists);
        Ok(())
    }

    #[test]
    fn state4_header_footer_and_inline_comments_survive_flow_edit() -> TestResult {
        let raw = "# top\n\nname: demo # n\ntargets: [claude] # t\n\n# bottom\n";
        let res = reconcile_apm_manifest(raw, &TargetUpdateMode::Union(names(&["codex"])))?;
        assert_eq!(
            res.rendered_yaml,
            "# top\n\nname: demo # n\ntargets: [claude, codex] # t\n\n# bottom\n"
        );
        Ok(())
    }

    #[test]
    fn state5_idempotent_when_targets_already_match() -> TestResult {
        let res = reconcile_apm_manifest(BLOCK, &replace(&["gemini", "codex", "claude"]))?;
        assert!(!res.changed);
        assert_eq!(res.rendered_yaml, BLOCK);
        assert_eq!(res.previous_targets, res.updated_targets);

        let res = reconcile_apm_manifest(BLOCK, &TargetUpdateMode::Union(names(&["codex"])))?;
        assert!(!res.changed);
        assert_eq!(res.rendered_yaml, BLOCK);

        let res = reconcile_apm_manifest(MISSING, &replace(&[]))?;
        assert!(!res.changed);
        assert_eq!(res.rendered_yaml, MISSING);
        Ok(())
    }

    #[test]
    fn bare_all_is_never_written_or_expanded() -> TestResult {
        assert!(matches!(
            reconcile_apm_manifest(BLOCK, &replace(&["all"])),
            Err(AppError::YamlEdit(_))
        ));
        assert!(matches!(
            reconcile_apm_manifest(BLOCK, &TargetUpdateMode::Union(names(&["ALL"]))),
            Err(AppError::YamlEdit(_))
        ));
        let user_all = "targets: [all]\n";
        let res = reconcile_apm_manifest(user_all, &TargetUpdateMode::Union(names(&["codex"])))?;
        assert!(!res.changed);
        assert_eq!(res.rendered_yaml, user_all);
        Ok(())
    }

    #[test]
    fn unsupported_layouts_fail_closed() {
        for raw in [
            "targets: &t [claude]\n",
            "targets: !!seq [claude]\n",
            "targets:\n  - name: claude\n",
            "targets: [claude]\ntargets: [codex]\n",
            "- just\n- a list\n",
        ] {
            assert!(
                reconcile_apm_manifest(raw, &replace(&["codex"])).is_err(),
                "expected fail-closed for {raw:?}"
            );
        }
    }

    #[test]
    fn special_target_names_are_quoted() -> TestResult {
        assert_eq!(
            render_flow(&names(&["yes", "1.5", "a b", "grok-build"])),
            "[\"yes\", \"1.5\", \"a b\", grok-build]"
        );
        let res = reconcile_apm_manifest("targets: []\n", &replace(&["grok-build", "kiro"]))?;
        assert_eq!(res.rendered_yaml, "targets: [grok-build, kiro]\n");
        assert_eq!(
            reparse_targets(&res.rendered_yaml)?,
            names(&["grok-build", "kiro"])
        );
        Ok(())
    }

    #[test]
    fn state5_write_apm_manifest_atomic_creates_private_files() -> TestResult {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("nested").join(".apm").join("apm.yml");
        write_apm_manifest_atomic(&path, "targets: [claude]\n")?;
        assert_eq!(fs::read_to_string(&path)?, "targets: [claude]\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
            let parent = path.parent().ok_or("missing parent")?;
            assert_eq!(fs::metadata(parent)?.permissions().mode() & 0o777, 0o700);

            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            write_apm_manifest_atomic(&path, "targets: [codex]\n")?;
            assert_eq!(fs::read_to_string(&path)?, "targets: [codex]\n");
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o644);
        }

        let leftovers = fs::read_dir(path.parent().ok_or("missing parent")?)?.count();
        assert_eq!(leftovers, 1, "temporary files must not remain");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn write_apm_manifest_atomic_writes_through_symlink() -> TestResult {
        let tmp = TempDir::new()?;
        let real = tmp.path().join("dotfiles-apm.yml");
        fs::write(&real, "targets: []\n")?;
        let link = tmp.path().join("apm.yml");
        std::os::unix::fs::symlink(&real, &link)?;
        write_apm_manifest_atomic(&link, "targets: [claude]\n")?;
        assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
        assert_eq!(fs::read_to_string(&real)?, "targets: [claude]\n");
        Ok(())
    }
}
