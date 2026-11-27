#![cfg(unix)]

use assert_cmd::{Command, cargo::cargo_bin_cmd};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;
use walkdir::WalkDir;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TAP: &str = "artagon/aitools";
const LEDGER: &str = "state/aitools-skills/ledger-user.json";

struct Brew {
    _tmp: TempDir,
    root: PathBuf,
}

impl Brew {
    fn new() -> TestResult<Self> {
        let tmp = TempDir::new()?;
        let root = tmp.path().canonicalize()?;
        fs::create_dir(root.join("home"))?;
        fs::create_dir_all(root.join("brew/opt"))?;
        Ok(Self { _tmp: tmp, root })
    }

    fn add_formula(&self, formula: &str, version: &str, tap: &str) -> TestResult<PathBuf> {
        let keg = self.root.join("brew/Cellar").join(formula).join(version);
        let share = keg.join("share").join(formula);
        fs::create_dir_all(&share)?;
        fs::write(
            keg.join("INSTALL_RECEIPT.json"),
            serde_json::to_vec(&json!({"source": {"tap": tap, "versions": {"stable": version}}}))?,
        )?;
        let opt = self.root.join("brew/opt").join(formula);
        if opt.is_symlink() {
            fs::remove_file(&opt)?;
        }
        symlink(Path::new("../Cellar").join(formula).join(version), opt)?;
        Ok(share)
    }

    fn add_skill(&self, formula: &str, name: &str, body: &str) -> TestResult {
        let share = self.add_formula(formula, "1.0.0", TAP)?;
        write_skill(&share.join("skills").join(name), name, body)
    }

    fn source(&self, formula: &str, name: &str) -> PathBuf {
        self.root
            .join(format!("brew/opt/{formula}/share/{formula}/skills/{name}"))
    }

    fn dest(&self, name: &str) -> PathBuf {
        self.root.join("home/.claude/skills").join(name)
    }

    fn cli(&self) -> Command {
        let mut command = cargo_bin_cmd!("aitools-skills");
        command
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("PATH", self.root.join("bin"))
            .env("HOMEBREW_PREFIX", self.root.join("brew"))
            .env("NO_COLOR", "1")
            .current_dir(&self.root)
            .timeout(Duration::from_secs(15));
        command
    }

    fn run(&self, args: &[&str], exit_code: i32) -> TestResult<Value> {
        let mut command = self.cli();
        command.args(["--backend", "symlink", "--target", "claude"]);
        run_json(command, args, exit_code)
    }

    fn apm_stub(&self, script: &str) -> TestResult {
        let bin = self.root.join("bin");
        fs::create_dir_all(&bin)?;
        let apm = bin.join("apm");
        fs::write(&apm, script)?;
        fs::set_permissions(apm, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }
}

fn write_skill(dir: &Path, name: &str, body: &str) -> TestResult {
    fs::create_dir_all(dir)?;
    fs::write(
        dir.join("SKILL.md"),
        format!("---\nname: {name}\ndescription: Integration fixture\n---\n\n{body}\n"),
    )?;
    Ok(())
}

fn run_json(mut cmd: Command, args: &[&str], exit_code: i32) -> TestResult<Value> {
    let output = cmd.arg("--json").args(args).output()?;
    assert_eq!(
        output.status.code(),
        Some(exit_code),
        "{args:?}: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], args[0]);
    assert_eq!(report["exit_code"], exit_code);
    Ok(report)
}

fn assert_diagnostic(report: &Value, code: &str, severity: &str) {
    assert!(
        report["diagnostics"].as_array().is_some_and(|diagnostics| {
            diagnostics
                .iter()
                .any(|diag| diag["code"] == code && diag["severity"] == severity)
        }),
        "missing {severity} {code}: {report}"
    );
}

#[test]
fn tap_filter_and_passive_hooks_are_read_only_and_links_follow_keg_upgrades() -> TestResult {
    let brew = Brew::new()?;
    let share = brew.add_formula("alpha", "1.0.0", TAP)?;
    write_skill(
        &share.join("skills/alpha-skill"),
        "alpha-skill",
        "First keg",
    )?;
    fs::create_dir(share.join("hooks"))?;
    fs::write(share.join("hooks/passive.sh"), b"exit 99\n")?;
    let core = brew.add_formula("external", "1.0.0", "homebrew/core")?;
    write_skill(&core.join("skills/core-skill"), "core-skill", "Other tap")?;
    let before = snapshot(&brew.root)?;

    let list = brew.run(&["list", "--assets"], 0)?;
    let formulae = list["data"]["formulae"]
        .as_array()
        .ok_or("missing formulae")?;
    assert_eq!(formulae.len(), 1);
    assert_eq!(formulae[0]["name"], "alpha");
    assert_eq!(formulae[0]["version"], "1.0.0");
    let assets = formulae[0]["passive_assets"]
        .as_array()
        .ok_or("missing assets")?;
    assert_eq!(assets.len(), 1);
    assert_eq!(assets[0]["kind"], "hook");
    assert_eq!(assets[0]["name"], "passive.sh");
    assert_eq!(snapshot(&brew.root)?, before);

    brew.run(&["sync"], 0)?;
    let deployed = brew.dest("alpha-skill");
    let expected = brew.source("alpha", "alpha-skill");
    assert_eq!(fs::read_link(&deployed)?, expected);
    assert!(fs::read_to_string(deployed.join("SKILL.md"))?.contains("First keg"));
    assert!(!brew.dest("core-skill").exists());
    assert!(!brew.root.join("home/.claude/hooks").exists());

    let ledger_before = fs::read(brew.root.join(LEDGER))?;
    let new_share = brew.add_formula("alpha", "2.0.0", TAP)?;
    write_skill(
        &new_share.join("skills/alpha-skill"),
        "alpha-skill",
        "Second keg",
    )?;
    let status = brew.run(&["status"], 0)?;
    assert_eq!(status["data"]["entries"][0]["version"], "2.0.0");
    assert_eq!(status["data"]["entries"][0]["state"], "in-sync");
    assert_eq!(fs::read_link(&deployed)?, expected);
    assert!(fs::read_to_string(deployed.join("SKILL.md"))?.contains("Second keg"));
    assert_eq!(fs::read(brew.root.join(LEDGER))?, ledger_before);
    Ok(())
}

#[test]
fn generic_skills_are_gated_and_strict_promotes_the_warning() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "setup", "Generic fixture")?;

    let preview = brew.run(&["sync", "--dry-run"], 0)?;
    assert_diagnostic(&preview, "generic-bundle-skipped", "warning");
    let strict = brew.run(&["sync", "--dry-run", "--strict"], 1)?;
    assert_diagnostic(&strict, "generic-bundle-skipped", "warning");
    assert!(!brew.dest("setup").is_symlink());

    let skipped = brew.run(&["sync"], 0)?;
    assert_diagnostic(&skipped, "generic-bundle-skipped", "warning");
    assert!(!brew.dest("setup").is_symlink());
    brew.run(&["sync", "--include-generic"], 0)?;
    assert_eq!(
        fs::read_link(brew.dest("setup"))?,
        brew.source("alpha", "setup")
    );
    Ok(())
}

#[test]
fn unresolved_collision_fails_closed_without_writes() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "shared-skill", "One")?;
    brew.add_skill("beta", "shared-skill", "Two")?;
    let before = snapshot(&brew.root)?;
    let blocked = brew.run(&["sync"], 1)?;
    assert_diagnostic(&blocked, "skill-collision", "error");
    assert!(
        !brew.root.join("state").exists(),
        "collision created XDG state"
    );
    assert_eq!(snapshot(&brew.root)?, before);
    Ok(())
}

#[test]
fn preference_and_identical_deduplication_resolve_collisions() -> TestResult {
    for (option, beta_body, winner) in [
        (&["--prefer", "beta"][..], "Different", "beta"),
        (&["--dedupe-identical"][..], "Same", "alpha"),
    ] {
        let brew = Brew::new()?;
        brew.add_skill("alpha", "shared-skill", "Same")?;
        brew.add_skill("beta", "shared-skill", beta_body)?;
        let mut args = vec!["sync"];
        args.extend_from_slice(option);
        brew.run(&args, 0)?;
        assert_eq!(
            fs::read_link(brew.dest("shared-skill"))?,
            brew.source(winner, "shared-skill")
        );
    }
    Ok(())
}

#[test]
fn force_cannot_overwrite_foreign_links_or_regular_files() -> TestResult {
    for is_link in [true, false] {
        let brew = Brew::new()?;
        brew.add_skill("alpha", "alpha-skill", "From tap")?;
        let dest = brew.dest("alpha-skill");
        fs::create_dir_all(brew.dest(""))?;
        let foreign = brew.root.join("foreign-skill");
        if is_link {
            write_skill(&foreign, "alpha-skill", "Foreign")?;
            symlink(&foreign, &dest)?;
        } else {
            fs::write(&dest, b"user file")?;
        }
        let home_before = snapshot(&brew.root.join("home"))?;
        for args in [&["sync"][..], &["sync", "--force"]] {
            let blocked = brew.run(args, 1)?;
            let code = if is_link {
                "foreign-symlink-conflict"
            } else {
                "unmanaged-dir-conflict"
            };
            assert_diagnostic(&blocked, code, "error");
            assert_eq!(snapshot(&brew.root.join("home"))?, home_before);
            assert!(!brew.root.join(LEDGER).exists());
        }
        if is_link {
            assert!(fs::read_to_string(foreign.join("SKILL.md"))?.contains("Foreign"));
        }
    }
    Ok(())
}

#[test]
fn force_replaces_an_unmanaged_directory_and_homebrew_links_can_be_migrated() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "alpha-skill", "Desired source")?;
    let dest = brew.dest("alpha-skill");
    write_skill(&dest, "alpha-skill", "User directory")?;
    let blocked = brew.run(&["sync"], 1)?;
    assert_diagnostic(&blocked, "unmanaged-dir-conflict", "error");
    assert!(fs::read_to_string(dest.join("SKILL.md"))?.contains("User directory"));
    brew.run(&["sync", "--force"], 0)?;
    assert_eq!(fs::read_link(&dest)?, brew.source("alpha", "alpha-skill"));

    let migration = Brew::new()?;
    migration.add_skill("alpha", "alpha-skill", "Desired source")?;
    migration.add_formula("beta", "1.0.0", TAP)?;
    let old_source = migration.source("beta", "old-skill");
    write_skill(&old_source, "old-skill", "Previous source")?;
    fs::create_dir_all(migration.dest(""))?;
    let dest = migration.dest("alpha-skill");
    symlink(&old_source, &dest)?;
    migration.run(&["sync"], 0)?;
    assert_eq!(
        fs::read_link(dest)?,
        migration.source("alpha", "alpha-skill")
    );
    assert!(old_source.join("SKILL.md").is_file());
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Dir,
    File(Vec<u8>),
    Link(PathBuf),
}

fn snapshot(root: &Path) -> TestResult<Vec<(PathBuf, Entry)>> {
    WalkDir::new(root)
        .sort_by_file_name()
        .into_iter()
        .map(|entry| {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type();
            let content = if kind.is_symlink() {
                Entry::Link(fs::read_link(path)?)
            } else if kind.is_dir() {
                Entry::Dir
            } else {
                Entry::File(fs::read(path)?)
            };
            Ok((path.strip_prefix(root)?.to_path_buf(), content))
        })
        .collect()
}

#[test]
fn dry_run_and_diff_never_write_or_execute_apm() -> TestResult {
    let mut offenders = Vec::new();
    for backend in ["auto", "apm", "symlink"] {
        for args in [&["sync", "--dry-run"][..], &["diff"][..]] {
            let brew = Brew::new()?;
            brew.add_skill("alpha", "alpha-skill", "Offline plan")?;
            brew.apm_stub("#!/bin/sh\nprintf '%s\\n' invoked > \"$HOME/apm-invoked\"\nexit 99\n")?;
            let before = snapshot(&brew.root)?;
            let mut command = brew.cli();
            command.args(["--backend", backend, "--target", "claude"]);
            let report = run_json(command, args, 0)?;
            assert_eq!(report["dry_run"], true);
            for path in ["state", "cache", "home/.claude/skills", "home/.apm"] {
                assert!(!brew.root.join(path).exists(), "{backend} {args:?}: {path}");
            }
            let marker = brew.root.join("home/apm-invoked");
            if marker.exists() {
                offenders.push((backend, args));
                fs::remove_file(marker)?;
            }
            assert_eq!(snapshot(&brew.root)?, before);
        }
    }
    assert!(offenders.is_empty(), "apm invoked by: {offenders:?}");
    Ok(())
}

#[test]
fn symlink_lifecycle_preserves_unmanaged_skills_and_corrupt_receipts_block_prune() -> TestResult {
    let brew = Brew::new()?;
    for name in ["alpha", "beta", "gamma"] {
        brew.add_skill(name, &format!("{name}-skill"), name)?;
    }
    let unmanaged = brew.dest("my-custom-skill");
    write_skill(&unmanaged, "my-custom-skill", "User's skill")?;
    let user_before = fs::read(unmanaged.join("SKILL.md"))?;

    brew.run(&["sync"], 0)?;
    let status = brew.run(&["status"], 0)?;
    assert_eq!(status["data"]["summary"]["in_sync"], 3);
    let audit = brew.run(&["audit"], 0)?;
    assert_eq!(audit["data"]["summary"]["symlink_checks_failed"], 0);

    let receipt = brew.root.join("brew/opt/beta/INSTALL_RECEIPT.json");
    let valid = fs::read(&receipt)?;
    fs::write(&receipt, b"{broken JSON")?;
    fs::remove_file(brew.root.join("brew/opt/gamma"))?;
    let before = snapshot(&brew.root)?;
    let blocked = brew.run(&["prune"], 1)?;
    assert_diagnostic(&blocked, "invalid-package-manifest", "error");
    assert_eq!(snapshot(&brew.root)?, before);
    fs::write(&receipt, valid)?;

    let status = brew.run(&["status"], 0)?;
    assert_diagnostic(&status, "orphan-ledger-entry", "warning");
    let strict = brew.run(&["status", "--strict"], 1)?;
    assert_diagnostic(&strict, "orphan-ledger-entry", "warning");
    assert_eq!(
        fs::read_link(brew.dest("gamma-skill"))?,
        brew.source("gamma", "gamma-skill")
    );
    brew.run(&["prune"], 0)?;
    assert!(!brew.dest("gamma-skill").is_symlink());
    assert_eq!(
        fs::read_link(brew.dest("alpha-skill"))?,
        brew.source("alpha", "alpha-skill")
    );
    assert_eq!(
        fs::read_link(brew.dest("beta-skill"))?,
        brew.source("beta", "beta-skill")
    );
    assert_eq!(fs::read(unmanaged.join("SKILL.md"))?, user_before);

    brew.run(&["uninstall", "alpha"], 0)?;
    assert!(!brew.dest("alpha-skill").is_symlink());
    assert!(brew.dest("beta-skill").is_symlink());
    assert_eq!(fs::read(unmanaged.join("SKILL.md"))?, user_before);
    brew.run(&["uninstall", "--all"], 0)?;
    assert!(!brew.dest("beta-skill").is_symlink());
    assert_eq!(fs::read(unmanaged.join("SKILL.md"))?, user_before);
    brew.run(&["doctor"], 0)?;
    Ok(())
}

#[test]
fn status_and_audit_detect_a_hand_edited_apm_copy() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "alpha-skill", "Original")?;
    brew.apm_stub(
        r#"#!/bin/sh
case "$1" in
    --version) printf 'APM CLI version 0.35.0\n' ;;
    install)
        /bin/mkdir -p "$HOME/.apm" "$HOME/.claude/skills/alpha-skill" || exit 1
        /bin/cp "$3/skills/alpha-skill/SKILL.md" "$HOME/.claude/skills/alpha-skill/" || exit 1
        printf 'name: user\ntargets: [claude]\ndependencies:\n  apm:\n    - %s\n' "$3" > "$HOME/.apm/apm.yml"
        ;;
    audit) test "$2" = "--ci" && test -f apm.yml ;;
    *) exit 99 ;;
esac
"#,
    )?;
    let run = |args, exit_code| {
        let mut command = brew.cli();
        command.args(["--backend", "apm", "--target", "claude"]);
        run_json(command, args, exit_code)
    };
    run(&["sync"], 0)?;
    let deployed = brew.dest("alpha-skill");
    assert!(!deployed.is_symlink());
    assert_eq!(
        fs::read(deployed.join("SKILL.md"))?,
        fs::read(brew.source("alpha", "alpha-skill").join("SKILL.md"))?
    );
    assert_eq!(run(&["status"], 0)?["data"]["summary"]["in_sync"], 1);
    write_skill(&deployed, "alpha-skill", "Hand edited")?;
    for (args, code) in [
        (&["status"][..], 0),
        (&["status", "--strict"][..], 1),
        (&["audit"][..], 0),
    ] {
        let report = run(args, code)?;
        assert_diagnostic(&report, "hand-edited-skill", "warning");
    }
    Ok(())
}

#[test]
fn project_scope_deploys_to_project_but_keeps_ledger_in_xdg_state() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "alpha-skill", "Project fixture")?;
    let repo = brew.root.join("project with spaces");
    fs::create_dir(&repo)?;
    let mut command = brew.cli();
    command
        .args([
            "--backend",
            "symlink",
            "--target",
            "claude",
            "--scope",
            "project",
            "--project-dir",
        ])
        .arg(&repo);
    let sync = run_json(command, &["sync"], 0)?;
    let ledger: PathBuf = serde_json::from_value(sync["data"]["ledger_path"].clone())?;
    assert_eq!(
        ledger.parent(),
        Some(brew.root.join("state/aitools-skills/projects").as_path())
    );
    let digest = format!("{:x}", Sha256::digest(repo.as_os_str().as_encoded_bytes()));
    assert_eq!(
        ledger.file_name().and_then(|name| name.to_str()),
        Some(format!("{}.json", &digest[..16]).as_str())
    );
    assert!(ledger.is_file());
    assert!(!brew.root.join(LEDGER).exists());
    assert!(!brew.dest("").exists());
    let source = brew.source("alpha", "alpha-skill");
    assert_eq!(
        snapshot(&repo)?,
        vec![
            (PathBuf::new(), Entry::Dir),
            (PathBuf::from(".claude"), Entry::Dir),
            (PathBuf::from(".claude/skills"), Entry::Dir),
            (
                PathBuf::from(".claude/skills/alpha-skill"),
                Entry::Link(source)
            ),
        ]
    );
    Ok(())
}

#[test]
fn local_non_tap_formula_does_not_block_list_doctor_sync_or_prune() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "alpha-skill", "Tap skill")?;

    // Realistic Homebrew receipt for a formula installed from a local `.rb` file (`source.tap: null`).
    let local_keg = brew.root.join("brew/Cellar/protobuf241/2.4.1");
    let local_share = local_keg.join("share/protobuf241");
    fs::create_dir_all(&local_share)?;
    write_skill(
        &local_share.join("skills/local-only"),
        "local-only",
        "Non-tap local skill",
    )?;
    let local_receipt = local_keg.join("INSTALL_RECEIPT.json");
    fs::write(
        &local_receipt,
        serde_json::to_vec(&json!({
            "homebrew_version": "4.4.26",
            "source": {
                "tap": null,
                "tap_git_head": null,
                "spec": "stable",
                "path": "/Users/example/local/protobuf241.rb",
                "versions": {
                    "stable": "2.4.1",
                    "head": null,
                    "version_scheme": 0
                }
            }
        }))?,
    )?;
    symlink(
        Path::new("../Cellar/protobuf241/2.4.1"),
        brew.root.join("brew/opt/protobuf241"),
    )?;

    let list = brew.run(&["list"], 0)?;
    assert_eq!(list["diagnostics"], json!([]));
    let formulae = list["data"]["formulae"]
        .as_array()
        .ok_or("missing formulae")?;
    assert_eq!(formulae.len(), 1);
    assert_eq!(formulae[0]["name"], "alpha");

    let doctor = brew.run(&["doctor"], 0)?;
    assert_eq!(doctor["data"]["summary"]["errors"], 0);
    assert_eq!(doctor["data"]["brew"]["formulae"], 1);

    let sync = brew.run(&["sync"], 0)?;
    assert_eq!(sync["data"]["summary"]["errors"], 0);
    assert_eq!(
        fs::read_link(brew.dest("alpha-skill"))?,
        brew.source("alpha", "alpha-skill")
    );
    assert!(!brew.dest("local-only").exists());

    fs::remove_file(brew.root.join("brew/opt/alpha"))?;
    let prune = brew.run(&["prune"], 0)?;
    assert_eq!(prune["data"]["summary"]["errors"], 0);
    assert!(!brew.dest("alpha-skill").is_symlink());

    // Corrupt receipts must still fail closed across list, doctor, sync, and prune.
    for corrupt in [
        r#"{}"#,
        r#"{"source":{}}"#,
        r#"{"source":{"tap":""}}"#,
        r#"{"source":{"tap":123}}"#,
        "{not valid json",
    ] {
        fs::write(&local_receipt, corrupt)?;
        for command in ["list", "doctor", "sync", "prune"] {
            let blocked = brew.run(&[command], 1)?;
            assert_diagnostic(&blocked, "invalid-package-manifest", "error");
        }
    }
    Ok(())
}

#[test]
fn apm_narrowing_reconcile_strips_ci_env_while_audit_preserves_it() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "alpha-skill", "Original")?;
    let ci_log = brew.root.join("ci.log");
    brew.apm_stub(&format!(
        r#"#!/bin/sh
case "$1" in
    --version) printf 'APM CLI version 0.39.1\n' ;;
    install)
        if [ -n "${{CI:-}}" ]; then
            printf 'error: CI must be stripped for mutating apm install\n' >&2
            exit 91
        fi
        printf 'install:%s\n' "${{CI:-<unset>}}" >> '{}'
        /bin/mkdir -p "$HOME/.apm" "$HOME/.claude/skills/alpha-skill" || exit 1
        if [ "$#" -ge 3 ]; then
            /bin/cp "$3/skills/alpha-skill/SKILL.md" "$HOME/.claude/skills/alpha-skill/" || exit 1
            printf 'name: user\ntargets:\n  - claude\n  - codex\ndependencies:\n  apm:\n    - %s\n' "$3" > "$HOME/.apm/apm.yml"
        fi
        ;;
    audit)
        printf 'audit:%s\n' "${{CI:-<unset>}}" >> '{}'
        test "$2" = "--ci" && test -f apm.yml
        ;;
    *) exit 99 ;;
esac
"#,
        ci_log.display(),
        ci_log.display(),
    ))?;

    let run_with_ci = |args: &[&str]| -> TestResult<Value> {
        let mut command = brew.cli();
        command.env("CI", "true");
        run_json(command, args, 0)
    };

    run_with_ci(&["sync", "--backend", "apm", "--target", "claude,codex"])?;
    // Narrowing from claude,codex -> claude triggers bare `apm install -g` under CI=true.
    run_with_ci(&[
        "sync",
        "--backend",
        "auto",
        "--target",
        "claude,codex",
        "--legacy-skill-paths",
    ])?;
    run_with_ci(&["audit", "--backend", "apm"])?;

    let logged = fs::read_to_string(&ci_log)?;
    let lines: Vec<&str> = logged.lines().collect();
    assert!(lines.contains(&"install:<unset>"), "{logged}");
    assert!(lines.contains(&"audit:true"), "{logged}");
    assert!(
        lines
            .iter()
            .filter(|line| line.starts_with("install:"))
            .all(|line| *line == "install:<unset>"),
        "{logged}"
    );
    Ok(())
}

#[test]
fn legacy_antigravity_in_apm_manifest_is_stripped_even_when_unselected() -> TestResult {
    let brew = Brew::new()?;
    brew.add_skill("alpha", "alpha-skill", "Original")?;
    brew.apm_stub(
        r#"#!/bin/sh
case "$1" in
    --version) printf 'APM CLI version 0.39.1\n' ;;
    install)
        /bin/mkdir -p "$HOME/.claude/skills/alpha-skill" || exit 1
        if [ "$#" -ge 3 ]; then
            /bin/cp "$3/skills/alpha-skill/SKILL.md" "$HOME/.claude/skills/alpha-skill/" || exit 1
        fi
        ;;
    *) exit 99 ;;
esac
"#,
    )?;

    let manifest = brew.root.join("home/.apm/apm.yml");
    fs::create_dir_all(brew.root.join("home/.apm"))?;
    fs::write(
        &manifest,
        format!(
            "name: user\ntargets:\n  - claude\n  - antigravity\ndependencies:\n  apm:\n    - {}\n",
            brew.root
                .join("cache/aitools-skills/packages/alpha")
                .display()
        ),
    )?;

    let run_apm = |args: &[&str]| -> TestResult<Value> {
        let mut cmd = brew.cli();
        cmd.args(["--backend", "apm", "--target", "claude"]);
        run_json(cmd, args, 0)
    };

    let diff = run_apm(&["diff"])?;
    assert_eq!(diff["dry_run"], true);
    assert!(
        diff["data"]["unified_diffs"]
            .as_array()
            .is_some_and(|diffs| diffs.iter().any(|entry| {
                entry["kind"] == "apm-manifest"
                    && entry["diff"]
                        .as_str()
                        .is_some_and(|text| text.contains("-  - antigravity"))
            })),
        "expected unified diff removing legacy antigravity target: {diff}"
    );

    let preview = run_apm(&["sync", "--dry-run"])?;
    assert_eq!(preview["dry_run"], true);
    assert!(fs::read_to_string(&manifest)?.contains("antigravity"));

    run_apm(&["sync"])?;
    let updated = fs::read_to_string(&manifest)?;
    assert!(updated.contains("claude"), "{updated}");
    assert!(!updated.contains("antigravity"), "{updated}");
    Ok(())
}
