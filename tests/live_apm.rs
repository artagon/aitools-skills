#![cfg(unix)]
#![allow(clippy::print_stderr)]

use assert_cmd::{Command, cargo::cargo_bin_cmd};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const MANIFEST: &str = "home/.apm/apm.yml";
const LEDGER: &str = "state/aitools-skills/ledger-user.json";

struct LiveApm {
    _tmp: TempDir,
    root: PathBuf,
    binary: PathBuf,
}

impl LiveApm {
    fn new() -> TestResult<Option<Self>> {
        let path = env::var_os("PATH").unwrap_or_default();
        let binary = env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("apm"))
            .find(|candidate| {
                candidate
                    .metadata()
                    .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            });
        let Some(binary) = binary else {
            eprintln!("SKIP live OpenAPM test: no executable apm on the original PATH");
            return Ok(None);
        };
        let tmp = TempDir::new()?;
        let root = tmp.path().canonicalize()?;
        for dir in ["home", "brew/opt", "bin", "tmp"] {
            fs::create_dir_all(root.join(dir))?;
        }
        let trace = root.join("bin/apm");
        fs::write(
            root.join("bin/real-apm-path"),
            format!("{}\n", binary.display()),
        )?;
        fs::write(
            &trace,
            r#"#!/bin/sh
bin_dir=${0%/*}
IFS= read -r real_apm < "$bin_dir/real-apm-path" || exit 98
printf '%s|%s\n' "$PWD" "$*" >> "$bin_dir/../apm.trace" || exit 98
exec "$real_apm" "$@"
"#,
        )?;
        fs::set_permissions(trace, fs::Permissions::from_mode(0o755))?;
        Ok(Some(Self {
            _tmp: tmp,
            root,
            binary,
        }))
    }

    fn isolated(&self, mut command: Command) -> TestResult<Command> {
        let bin = self.root.join("bin");
        let real_dir = self.binary.parent().ok_or("apm has no parent directory")?;
        let path = env::join_paths([
            bin.as_path(),
            real_dir,
            Path::new("/usr/bin"),
            Path::new("/bin"),
        ])?;
        command
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("HOMEBREW_PREFIX", self.root.join("brew"))
            .env("TMPDIR", self.root.join("tmp"))
            .env("PATH", path)
            .env("NO_COLOR", "1")
            .env("DO_NOT_TRACK", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .current_dir(&self.root)
            .timeout(Duration::from_secs(60));
        Ok(command)
    }

    fn cli(&self) -> TestResult<Command> {
        self.isolated(cargo_bin_cmd!("aitools-skills"))
    }

    fn run(&self, args: &[&str], code: i32) -> TestResult<Value> {
        run_json(self.cli()?, args, code)
    }

    fn add_formula(&self, formula: &str, skill: &str, native: bool) -> TestResult {
        let keg = self.root.join("brew/Cellar").join(formula).join("1.0.0");
        let share = keg.join("share").join(formula);
        let package = if native {
            share.join("apm").join(formula)
        } else {
            share
        };
        let dir = package.join("skills").join(skill);
        fs::create_dir_all(&dir)?;
        fs::write(
            keg.join("INSTALL_RECEIPT.json"),
            br#"{"source":{"tap":"artagon/aitools","versions":{"stable":"1.0.0"}}}"#,
        )?;
        if native {
            fs::write(
                package.join("apm.yml"),
                format!(
                    "name: {formula}\nversion: 1.0.0\ndescription: Local integration fixture\n"
                ),
            )?;
        }
        fs::write(
            dir.join("SKILL.md"),
            format!(
                "---\nname: {skill}\ndescription: Local integration fixture\n---\n\nFrom {formula}.\n"
            ),
        )?;
        symlink(
            Path::new("../Cellar").join(formula).join("1.0.0"),
            self.root.join("brew/opt").join(formula),
        )?;
        Ok(())
    }

    fn add_two_formulae(&self) -> TestResult {
        self.add_formula("alpha", "alpha-skill", true)?;
        self.add_formula("beta", "beta-skill", false)
    }

    fn sync_user(&self) -> TestResult {
        let report = self.run(&["sync", "--backend", "apm", "--target", "claude,codex"], 0)?;
        assert_eq!(report["data"]["apm_targets"], json!(["claude", "codex"]));
        assert_eq!(
            self.targets()?,
            BTreeSet::from(["claude".to_owned(), "codex".to_owned()])
        );
        Ok(())
    }

    fn audit_user(&self, options: &[&str]) -> TestResult {
        let mut args = vec!["audit"];
        args.extend_from_slice(options);
        let audit = self.run(&args, 0)?;
        assert_audit_on_disk(&audit, &self.root.join("home/.apm"), &self.trace()?)
    }

    fn assert_skill(&self, base: &str, formula: &str) -> TestResult {
        let path = self
            .root
            .join(base)
            .join(format!("{formula}-skill/SKILL.md"));
        assert!(
            fs::read_to_string(&path)?.contains(&format!("From {formula}.")),
            "{}",
            path.display()
        );
        Ok(())
    }

    fn targets(&self) -> TestResult<BTreeSet<String>> {
        let value: yaml_serde::Value =
            yaml_serde::from_slice(&fs::read(self.root.join(MANIFEST))?)?;
        let Some(targets) = value.get("targets") else {
            return Ok(BTreeSet::new());
        };
        let parsed: Vec<String> = yaml_serde::from_value(targets.clone())?;
        assert!(
            !parsed.is_empty(),
            "real OpenAPM rejects an empty target list"
        );
        assert!(!parsed.iter().any(|target| target == "all"));
        Ok(parsed.into_iter().collect())
    }

    fn trace(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.root.join("apm.trace"))?)
    }
}

fn run_json(mut command: Command, args: &[&str], code: i32) -> TestResult<Value> {
    let output = command.arg("--json").args(args).output()?;
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], args[0]);
    assert_eq!(report["exit_code"], code);
    Ok(report)
}

fn assert_audit_on_disk(report: &Value, cwd: &Path, trace: &str) -> TestResult {
    let apm = &report["data"]["apm_audit"];
    assert_eq!(apm["status"], "passed");
    assert_eq!(apm["exit_code"], 0);
    assert_eq!(apm["working_dir"], serde_json::to_value(cwd)?);
    assert!(
        apm["apm_version"]
            .as_str()
            .is_some_and(|version| !version.is_empty())
    );
    let invocation = format!("{}|audit --ci", cwd.display());
    assert!(trace.lines().any(|line| line == invocation), "{trace}");
    Ok(())
}

#[test]
fn user_sync_installs_both_package_layouts_and_audits_in_global_apm_directory() -> TestResult {
    let Some(apm) = LiveApm::new()? else {
        return Ok(());
    };
    let version = apm
        .isolated(Command::new(&apm.binary))?
        .arg("--version")
        .output()?;
    assert!(version.status.success(), "real apm --version failed");
    eprintln!(
        "Live OpenAPM: {}",
        std::str::from_utf8(&version.stdout)?.trim()
    );
    apm.add_two_formulae()?;
    apm.sync_user()?;
    assert!(apm.root.join(LEDGER).is_file());
    for root in ["home/.claude/skills", "home/.agents/skills"] {
        apm.assert_skill(root, "alpha")?;
        apm.assert_skill(root, "beta")?;
    }
    let trace = apm.trace()?;
    let install = trace
        .lines()
        .find(|line| line.contains("|install -g "))
        .ok_or("global OpenAPM install not traced")?;
    assert!(
        install.contains("brew/opt/alpha/share/alpha/apm/alpha"),
        "{install}"
    );
    assert!(install.contains("cache/aitools-skills/"), "{install}");
    assert!(install.ends_with(" --target claude,codex"), "{install}");
    apm.audit_user(&["--backend", "apm"])
}

#[test]
fn reconciling_real_apm_targets_preserves_comment_and_symlinks_antigravity() -> TestResult {
    let Some(apm) = LiveApm::new()? else {
        return Ok(());
    };
    apm.add_two_formulae()?;
    apm.sync_user()?;
    let path = apm.root.join(MANIFEST);
    let original = fs::read_to_string(&path)?;
    let comment = "# user custom comment";
    fs::write(&path, format!("{comment}\n{original}"))?;
    apm.run(
        &[
            "sync",
            "--backend",
            "auto",
            "--target",
            "claude,codex,kiro,antigravity",
        ],
        0,
    )?;
    assert!(
        fs::read_to_string(&path)?
            .lines()
            .any(|line| line == comment),
        "user comment was lost"
    );
    assert_eq!(
        apm.targets()?,
        BTreeSet::from(["claude".to_owned(), "codex".to_owned(), "kiro".to_owned()])
    );
    for formula in ["alpha", "beta"] {
        apm.assert_skill("home/.kiro/skills", formula)?;
        let skill = format!("{formula}-skill");
        let agy_link = fs::read_link(
            apm.root
                .join("home/.gemini/antigravity-cli/skills")
                .join(&skill),
        )?;
        assert!(
            agy_link.starts_with(apm.root.join("brew/opt").join(formula)),
            "{agy_link:?}"
        );
        apm.assert_skill("home/.gemini/antigravity-cli/skills", formula)?;
    }
    apm.audit_user(&[])
}

#[test]
fn narrowing_real_apm_targets_succeeds_under_ci_env_with_lockfile() -> TestResult {
    let Some(apm) = LiveApm::new()? else {
        return Ok(());
    };
    apm.add_two_formulae()?;
    apm.sync_user()?;
    assert!(
        apm.root.join("home/.apm/apm.lock.yaml").is_file()
            || apm.root.join("home/.apm/apm.lock.yml").is_file(),
        "expected APM lockfile after initial user sync"
    );

    // OpenAPM 0.39+ auto-enables `--frozen` when `CI` is set and a lockfile exists;
    // `ApmBackend::run` must strip `CI` so target narrowing still succeeds.
    let mut cmd = apm.cli()?;
    cmd.env("CI", "true");
    run_json(
        cmd,
        &[
            "sync",
            "--backend",
            "auto",
            "--target",
            "claude,codex",
            "--legacy-skill-paths",
        ],
        0,
    )?;
    assert_eq!(apm.targets()?, BTreeSet::from(["claude".to_owned()]));
    assert!(!apm.root.join("home/.agents/skills/alpha-skill").exists());
    assert!(
        fs::read_link(apm.root.join("home/.codex/skills/alpha-skill"))?
            .starts_with(apm.root.join("brew/opt/alpha"))
    );
    apm.assert_skill("home/.claude/skills", "alpha")?;
    apm.audit_user(&[])
}

#[test]
fn legacy_codex_then_full_symlink_transition_tears_down_apm_before_linking() -> TestResult {
    let Some(apm) = LiveApm::new()? else {
        return Ok(());
    };
    apm.add_two_formulae()?;
    apm.sync_user()?;
    apm.run(
        &[
            "sync",
            "--backend",
            "auto",
            "--target",
            "claude,codex",
            "--legacy-skill-paths",
        ],
        0,
    )?;
    assert_eq!(apm.targets()?, BTreeSet::from(["claude".to_owned()]));
    assert_eq!(
        fs::read_link(apm.root.join("home/.codex/skills/alpha-skill"))?,
        apm.root
            .join("brew/opt/alpha/share/alpha/apm/alpha/skills/alpha-skill")
    );
    assert!(!apm.root.join("home/.agents/skills/alpha-skill").exists());
    assert!(
        !apm.root
            .join("home/.claude/skills/alpha-skill")
            .is_symlink()
    );
    apm.assert_skill("home/.claude/skills", "alpha")?;
    apm.audit_user(&[])?;

    let before = apm.trace()?;
    apm.run(
        &["sync", "--backend", "symlink", "--target", "claude,codex"],
        0,
    )?;
    assert!(apm.targets()?.is_empty());
    let after = apm.trace()?;
    let transition = after
        .strip_prefix(&before)
        .ok_or("APM trace was replaced")?;
    assert_eq!(
        transition
            .lines()
            .filter(|line| line.contains("|uninstall -g "))
            .count(),
        2
    );
    assert!(!transition.lines().any(|line| line.contains("|install ")));
    assert!(!after.contains("--legacy-skill-paths"));
    for formula in ["alpha", "beta"] {
        let skill = format!("{formula}-skill");
        for target in [".claude", ".agents"] {
            let link = fs::read_link(apm.root.join(format!("home/{target}/skills/{skill}")))?;
            assert!(
                link.starts_with(apm.root.join("brew/opt").join(formula)),
                "{link:?}"
            );
        }
        assert!(
            !apm.root
                .join("home/.codex/skills")
                .join(&skill)
                .is_symlink()
        );
    }
    apm.audit_user(&[])
}

#[test]
fn offline_blocks_remote_dependency_sections_before_any_apm_install() -> TestResult {
    // These credentials are inert test data. Never render raw output from this case.
    const USERINFO: &str = "user:secret";
    for section in ["dependencies", "devDependencies"] {
        let Some(apm) = LiveApm::new()? else {
            return Ok(());
        };
        apm.add_formula("alpha", "alpha-skill", true)?;
        let path = apm.root.join(MANIFEST);
        fs::create_dir_all(apm.root.join("home/.apm"))?;
        let yaml = format!(
            "name: user\nversion: 1.0.0\ntargets: [claude]\n{section}:\n  apm:\n    - https://{USERINFO}@example.com/org/repo\n"
        );
        fs::write(&path, &yaml)?;
        // Only the version probe reaches real OpenAPM. The trap guarantees no
        // operational call can contact the remote fixture even if the guard regresses.
        fs::write(
            apm.root.join("bin/apm"),
            r#"#!/bin/sh
bin_dir=${0%/*}
if [ "$#" = 1 ] && [ "$1" = "--version" ]; then
    IFS= read -r real_apm < "$bin_dir/real-apm-path" || exit 98
    exec "$real_apm" "$@"
fi
printf '%s\n' attempted > "$bin_dir/../apm.trace"
exit 99
"#,
        )?;
        let output = apm
            .cli()?
            .args([
                "sync",
                "--backend",
                "apm",
                "--offline",
                "--target",
                "claude",
                "--json",
            ])
            .output()?;
        for text in [&output.stdout, &output.stderr] {
            let text = std::str::from_utf8(text)?;
            assert!(
                !text.contains(USERINFO),
                "{section} leaked dependency userinfo"
            );
        }
        assert_eq!(output.status.code(), Some(1), "{section}");
        let report: Value = serde_json::from_slice(&output.stdout)?;
        let diagnostics = report["diagnostics"]
            .as_array()
            .ok_or("missing diagnostics")?;
        assert!(
            diagnostics.iter().any(|diag| {
                diag["code"] == "offline-remote-deps"
                    && diag["message"]
                        .as_str()
                        .is_some_and(|msg| msg.contains(section))
            }),
            "missing offline-remote-deps diagnostic for {section}"
        );
        assert!(
            !apm.root.join("apm.trace").exists(),
            "{section} attempted operational APM call"
        );
        assert!(
            fs::read_to_string(&path)? == yaml,
            "{section} manifest changed"
        );
        assert!(!apm.root.join(LEDGER).exists());
        assert!(!apm.root.join("home/.claude/skills").exists());
    }
    Ok(())
}

#[test]
fn project_sync_and_audit_run_real_apm_in_the_project() -> TestResult {
    let Some(apm) = LiveApm::new()? else {
        return Ok(());
    };
    apm.add_formula("alpha", "alpha-skill", true)?;
    let repo = apm.root.join("project with spaces");
    fs::create_dir(&repo)?;
    let project_command = || -> TestResult<Command> {
        let mut command = apm.cli()?;
        command
            .args(["--scope", "project", "--project-dir"])
            .arg(&repo);
        Ok(command)
    };
    run_json(
        project_command()?,
        &["sync", "--backend", "apm", "--target", "claude"],
        0,
    )?;
    assert!(repo.join("apm.yml").is_file());
    apm.assert_skill("project with spaces/.claude/skills", "alpha")?;
    assert!(!apm.root.join(MANIFEST).exists());
    let report = run_json(project_command()?, &["audit"], 0)?;
    let trace = apm.trace()?;
    assert_audit_on_disk(&report, &repo, &trace)?;
    assert!(!trace.lines().any(|line| line.contains("|install -g ")));
    assert!(!apm.root.join(MANIFEST).exists());
    Ok(())
}

#[test]
fn real_prune_and_uninstall_remove_only_tracked_skills() -> TestResult {
    let Some(apm) = LiveApm::new()? else {
        return Ok(());
    };
    apm.add_two_formulae()?;
    apm.sync_user()?;
    let custom = apm.root.join("home/.claude/skills/user-custom");
    fs::create_dir_all(&custom)?;
    fs::write(custom.join("SKILL.md"), b"User's own skill\n")?;
    fs::remove_file(apm.root.join("brew/opt/alpha"))?;
    let before = apm.trace()?;
    apm.run(&["prune"], 0)?;
    let after = apm.trace()?;
    let pruned = after
        .strip_prefix(&before)
        .ok_or("APM trace was replaced")?;
    let uninstalls: Vec<_> = pruned
        .lines()
        .filter(|line| line.contains("|uninstall -g "))
        .collect();
    assert_eq!(uninstalls.len(), 1);
    assert!(uninstalls[0].contains("brew/opt/alpha/share/alpha/apm/alpha"));
    for root in ["home/.claude/skills", "home/.agents/skills"] {
        assert!(!apm.root.join(root).join("alpha-skill").exists());
        apm.assert_skill(root, "beta")?;
    }
    assert_eq!(fs::read(custom.join("SKILL.md"))?, b"User's own skill\n");

    apm.run(&["uninstall", "--all"], 0)?;
    let end = apm.trace()?;
    let removed = end.strip_prefix(&after).ok_or("APM trace was replaced")?;
    assert_eq!(
        removed
            .lines()
            .filter(|line| line.contains("|uninstall -g "))
            .count(),
        1
    );
    assert!(removed.contains("cache/aitools-skills/"));
    for root in ["home/.claude/skills", "home/.agents/skills"] {
        assert!(!apm.root.join(root).join("beta-skill").exists());
    }
    assert_eq!(fs::read(custom.join("SKILL.md"))?, b"User's own skill\n");
    Ok(())
}
