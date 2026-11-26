//! Lossless reconciler for the top-level `targets:` key of an OpenAPM `apm.yml` manifest.
//!
//! The editor is span-scoped: it locates the byte range of the top-level `targets:` value and
//! rewrites only that range. Every byte outside the range (comments, key order, formatting, and
//! all user keys) is copied verbatim. Every edit is then verified by a `yaml_serde` round-trip
//! guard before it is returned. Layouts that the editor cannot rewrite exactly (anchors, tags,
//! nested or multi-line items) fail closed with [`AppError::YamlEdit`].

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use yaml_serde::{Mapping, Value};

use crate::error::AppError;

const TARGETS_KEY: &str = "targets";
const DEFAULT_ITEM_PREFIX: &str = "  - ";
const BARE_ALL_TARGET: &str = "all";
/// Mapping keys that mark a `dependencies.apm` entry as a remote (network) source.
const REMOTE_DEP_KEYS: &[&str] = &["git", "url", "repo", "repository", "source"];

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
pub fn inspect_apm_manifest(path: &Path) -> Result<ApmManifestState, AppError> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(ApmManifestState {
                path: path.to_path_buf(),
                exists: false,
                ..Default::default()
            });
        }
        Err(err) => return Err(AppError::io(path, err)),
    };

    let root = parse_root_mapping(&raw)?;
    let targets = extract_targets(root.get(TARGETS_KEY))?;
    // Style is informational: an undetectable layout yields `None` instead of an error, so
    // read-only callers (for example the `--offline` guard) still see the dependency lists.
    let targets_style = locate_targets(&raw)
        .ok()
        .filter(|location| location_matches(location, &root, &targets))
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

/// Losslessly reconcile ONLY the `targets:` key in `original_yaml` using `yaml-edit`,
/// preserving comments, formatting, and all user/non-tap entries, and verifying via
/// `yaml_serde` round-trip parsing before returning.
pub fn reconcile_apm_manifest(
    original_yaml: &str,
    mode: &TargetUpdateMode,
) -> Result<ApmReconcileResult, AppError> {
    let root = parse_root_mapping(original_yaml)?;
    let previous_targets = extract_targets(root.get(TARGETS_KEY))?;
    let location = locate_targets(original_yaml)?;
    if !location_matches(&location, &root, &previous_targets) {
        return Err(AppError::YamlEdit(
            "cannot losslessly locate the top-level `targets:` entries in apm.yml".to_owned(),
        ));
    }

    let plan = plan_targets(&location, &previous_targets, mode)?;
    if plan.updated == previous_targets {
        return Ok(ApmReconcileResult {
            changed: false,
            previous_targets,
            updated_targets: plan.updated,
            rendered_yaml: original_yaml.to_owned(),
        });
    }

    let rendered_yaml = render(original_yaml, &location, &plan);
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
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    ensure_private_dir(&parent)?;

    let existing_permissions = match fs::metadata(&target) {
        Ok(meta) => Some(meta.permissions()),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(AppError::io(&target, err)),
    };

    let mut tmp = tempfile::NamedTempFile::new_in(&parent).map_err(|e| AppError::io(&parent, e))?;
    tmp.write_all(rendered_yaml.as_bytes())
        .map_err(|e| AppError::io(tmp.path(), e))?;
    tmp.flush().map_err(|e| AppError::io(tmp.path(), e))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| AppError::io(tmp.path(), e))?;
    apply_permissions(tmp.path(), existing_permissions)?;
    tmp.persist(&target)
        .map_err(|e| AppError::io(&target, e.error))?;
    sync_dir(&parent)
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

fn extract_targets(value: Option<&Value>) -> Result<Vec<String>, AppError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(single)) => Ok(vec![single.clone()]),
        Some(Value::Sequence(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(name) => Ok(name.clone()),
                _ => Err(AppError::YamlEdit(
                    "apm.yml `targets:` entries must be strings".to_owned(),
                )),
            })
            .collect(),
        Some(_) => Err(AppError::YamlEdit(
            "apm.yml `targets:` must be a string or a sequence of strings".to_owned(),
        )),
    }
}

fn classify_apm_dependencies(root: &Mapping) -> (Vec<String>, Vec<String>) {
    let mut local = Vec::new();
    let mut remote = Vec::new();
    let Some(apm) = root.get("dependencies").and_then(|deps| deps.get("apm")) else {
        return (local, remote);
    };
    let entries: Vec<&Value> = match apm {
        Value::Null => Vec::new(),
        Value::Sequence(items) => items.iter().collect(),
        other => vec![other],
    };
    for entry in entries {
        match classify_dependency(entry) {
            DependencyKind::Local(spec) => local.push(spec),
            DependencyKind::Remote(spec) => remote.push(spec),
        }
    }
    (local, remote)
}

enum DependencyKind {
    Local(String),
    Remote(String),
}

/// Classify one `dependencies.apm` entry. Unknown shapes are classified as remote so that the
/// `--offline` guard fails closed.
fn classify_dependency(entry: &Value) -> DependencyKind {
    match entry {
        Value::String(spec) if is_local_spec(spec) => DependencyKind::Local(spec.clone()),
        Value::String(spec) => DependencyKind::Remote(spec.clone()),
        Value::Mapping(map) => {
            if let Some(key) = REMOTE_DEP_KEYS.iter().find(|key| map.contains_key(**key)) {
                let spec = map
                    .get(*key)
                    .and_then(Value::as_str)
                    .map_or_else(|| describe_value(entry), str::to_owned);
                return DependencyKind::Remote(spec);
            }
            if let Some(spec) = map.get("local").and_then(Value::as_str) {
                return DependencyKind::Local(spec.to_owned());
            }
            match map.get("path").and_then(Value::as_str) {
                Some(spec) if is_local_spec(spec) => DependencyKind::Local(spec.to_owned()),
                _ => DependencyKind::Remote(describe_value(entry)),
            }
        }
        other => DependencyKind::Remote(describe_value(other)),
    }
}

fn is_local_spec(spec: &str) -> bool {
    let spec = spec.trim();
    matches!(spec, "." | ".." | "~")
        || ["/", "./", "../", "~/", "file://"]
            .iter()
            .any(|prefix| spec.starts_with(prefix))
}

fn describe_value(value: &Value) -> String {
    yaml_serde::to_string(value).map_or_else(
        |_| "<unrepresentable dependency>".to_owned(),
        |text| text.trim().replace('\n', " "),
    )
}

fn verify_round_trip(
    original_root: &Mapping,
    rendered: &str,
    expected_targets: &[String],
) -> Result<(), AppError> {
    let parsed = parse_root_mapping(rendered).map_err(|err| {
        AppError::YamlEdit(format!("reconciled apm.yml failed to re-parse: {err}"))
    })?;
    let targets = extract_targets(parsed.get(TARGETS_KEY))?;
    if targets != expected_targets {
        return Err(AppError::YamlEdit(format!(
            "round-trip guard: reconciled targets {targets:?} differ from expected {expected_targets:?}"
        )));
    }
    let without_targets = |mapping: &Mapping| {
        let mut copy = mapping.clone();
        copy.shift_remove(TARGETS_KEY);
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
        value_start: usize,
        value_end: usize,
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

fn location_matches(location: &TargetsLocation, root: &Mapping, targets: &[String]) -> bool {
    match location {
        TargetsLocation::Missing { .. } => !root.contains_key(TARGETS_KEY),
        TargetsLocation::Block(block) => {
            root.contains_key(TARGETS_KEY) && block.item_values() == targets
        }
        TargetsLocation::Inline { .. } => root.contains_key(TARGETS_KEY),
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

/// Return the byte length of a column-0 `targets:` key token on `content`, if present.
fn key_token_len(content: &str) -> Option<usize> {
    ["targets:", "\"targets\":", "'targets':"]
        .iter()
        .find_map(|token| {
            let rest = content.strip_prefix(token)?;
            (rest.is_empty() || rest.starts_with([' ', '\t'])).then_some(token.len())
        })
}

fn locate_targets(raw: &str) -> Result<TargetsLocation, AppError> {
    let lines = split_lines(raw);
    let mut found: Option<(usize, usize, usize)> = None;
    for (idx, (start, line)) in lines.iter().enumerate() {
        if let Some(len) = key_token_len(strip_eol(line)) {
            if found.is_some() {
                return Err(AppError::YamlEdit(
                    "apm.yml declares `targets:` more than once".to_owned(),
                ));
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

    if value.is_empty() || value.starts_with('#') {
        return locate_block(&lines, idx, start + token_len, start + key_line.len());
    }
    if value.starts_with('[') {
        let close = find_flow_close(raw, value_start).ok_or_else(|| {
            AppError::YamlEdit("unterminated `targets:` flow sequence in apm.yml".to_owned())
        })?;
        let value_end = close + 1;
        ensure_line_tail_is_comment(raw, value_end)?;
        return Ok(TargetsLocation::Inline {
            value_start,
            value_end,
        });
    }
    if value.starts_with(['{', '&', '*', '!', '|', '>', '?', '-']) {
        return Err(AppError::YamlEdit(
            "unsupported apm.yml `targets:` value form (mapping, anchor, alias, tag, or block scalar)"
                .to_owned(),
        ));
    }
    let (_, consumed) = parse_scalar_token(value).ok_or_else(|| {
        AppError::YamlEdit("unparseable apm.yml `targets:` scalar value".to_owned())
    })?;
    let value_end = value_start + consumed;
    ensure_line_tail_is_comment(raw, value_end)?;
    Ok(TargetsLocation::Inline {
        value_start,
        value_end,
    })
}

fn locate_block(
    lines: &[(usize, &str)],
    key_idx: usize,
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
fn find_flow_close(raw: &str, open: usize) -> Option<usize> {
    let tail = raw.get(open..)?;
    let mut depth = 0usize;
    let (mut in_single, mut in_double, mut escaped, mut in_comment) = (false, false, false, false);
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
            '#' if prev_ws => in_comment = true,
            '[' | '{' => depth += 1,
            ']' | '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open + offset);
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

fn render(raw: &str, location: &TargetsLocation, plan: &TargetPlan) -> String {
    let newline = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = String::with_capacity(raw.len() + 64);
    match location {
        TargetsLocation::Missing { insert_at } => {
            let (head, tail) = raw.split_at(*insert_at);
            out.push_str(head);
            if !out.is_empty() && !out.ends_with('\n') {
                out.push_str(newline);
            }
            out.push_str(TARGETS_KEY);
            out.push(':');
            if plan.updated.is_empty() {
                out.push_str(" []");
                out.push_str(newline);
            } else {
                out.push_str(newline);
                for target in &plan.updated {
                    push_item(&mut out, DEFAULT_ITEM_PREFIX, target, newline);
                }
            }
            out.push_str(tail);
        }
        TargetsLocation::Inline {
            value_start,
            value_end,
        } => {
            out.push_str(&raw[..*value_start]);
            out.push_str(&render_flow(&plan.updated));
            out.push_str(&raw[*value_end..]);
        }
        TargetsLocation::Block(block) => render_block(raw, block, plan, newline, &mut out),
    }
    out
}

fn render_block(
    raw: &str,
    block: &BlockTargets,
    plan: &TargetPlan,
    newline: &str,
    out: &mut String,
) {
    if plan.updated.is_empty() {
        // `targets:` with no items parses as null; write an explicit empty flow sequence.
        out.push_str(&raw[..block.key_token_end]);
        out.push_str(" []");
        out.push_str(&raw[block.key_token_end..block.key_line_end]);
    } else {
        out.push_str(&raw[..block.key_line_end]);
    }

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
        extract_targets(root.get(TARGETS_KEY))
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
        let res = reconcile_apm_manifest(raw, &replace(&["claude", "kimi"]))?;
        assert_eq!(
            res.rendered_yaml,
            "targets:\r\n- claude\r\n- kimi\r\nname: x\r\n"
        );
        Ok(())
    }

    #[test]
    fn replace_with_empty_list_writes_empty_flow_sequence() -> TestResult {
        let res = reconcile_apm_manifest(BLOCK, &replace(&[]))?;
        assert!(res.changed);
        assert!(res.updated_targets.is_empty());
        assert!(res.rendered_yaml.contains(
            "targets: []   # managed by aitools-skills\n  # interleaved comment\ndependencies:"
        ));
        assert!(reparse_targets(&res.rendered_yaml)?.is_empty());
        Ok(())
    }

    #[test]
    fn state3_flow_sequence_updates_and_round_trips() -> TestResult {
        let raw = "name: x\ntargets: [claude, codex]  # flow comment\nversion: 2\n";
        let res = reconcile_apm_manifest(raw, &replace(&["codex", "kimi"]))?;
        assert_eq!(
            res.rendered_yaml,
            "name: x\ntargets: [codex, kimi]  # flow comment\nversion: 2\n"
        );
        assert_eq!(
            reparse_targets(&res.rendered_yaml)?,
            names(&["codex", "kimi"])
        );

        let quoted = "targets: [\"claude\", 'codex']\n";
        let res = reconcile_apm_manifest(quoted, &replace(&["claude"]))?;
        assert_eq!(res.rendered_yaml, "targets: [claude]\n");

        let multiline = "targets: [\n  claude,  # c1\n  codex\n]\nname: y\n";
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
        assert_eq!(state.remote_apm_deps.len(), 4);
        assert_eq!(state.remote_apm_deps[0], "microsoft/apm-sample-package");
        assert_eq!(state.remote_apm_deps[1], "https://example.com/org/repo.git");
        assert_eq!(state.remote_apm_deps[2], "git@github.com:org/private.git");
        assert!(state.remote_apm_deps[3].contains("unknown-shape"));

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
            names(&["microsoft/apm-sample-package"])
        );

        let missing = inspect_apm_manifest(&tmp.path().join("absent.yml"))?;
        assert!(!missing.exists);
        assert_eq!(missing.targets_style, None);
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
        let res = reconcile_apm_manifest("targets: []\n", &replace(&["yes", "1.5", "a b"]))?;
        assert_eq!(res.rendered_yaml, "targets: [\"yes\", \"1.5\", \"a b\"]\n");
        assert_eq!(
            reparse_targets(&res.rendered_yaml)?,
            names(&["yes", "1.5", "a b"])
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
