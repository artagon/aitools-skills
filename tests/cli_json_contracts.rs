use assert_cmd::{Command, cargo::cargo_bin_cmd};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Output, time::Duration};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const BREW_UPGRADE: &str = "brew upgrade artagon/aitools/aitools-skills";

fn cli(root: &Path) -> Command {
    let mut command = cargo_bin_cmd!("aitools-skills");
    command
        .env_clear()
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PATH", root.join("bin"))
        .env("HOMEBREW_PREFIX", root.join("brew"))
        .env("NO_COLOR", "1")
        .current_dir(root)
        .timeout(Duration::from_secs(15));
    command
}

fn envelope(
    output: &Output,
    command: &str,
    exit_code: i32,
    dry_run: bool,
) -> Result<Value, Box<dyn std::error::Error>> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(exit_code),
        "{command}: stdout={stdout}, stderr={stderr}"
    );
    let value: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["command"], command);
    assert_eq!(value["ok"], exit_code == 0);
    assert_eq!(value["exit_code"], exit_code);
    assert_eq!(value["dry_run"], dry_run);
    assert!(value["data"].is_object(), "{value}");
    assert!(value["diagnostics"].is_array(), "{value}");
    assert!(
        stderr.is_empty() || stderr.lines().all(|line| line.starts_with("[verbose] ")),
        "unexpected stderr: {stderr}"
    );
    Ok(value)
}

fn add_skill(root: &Path, formula: &str, name: &str) -> TestResult {
    let opt = root.join("brew/opt").join(formula);
    let skill = opt.join("share").join(formula).join("skills").join(name);
    fs::create_dir_all(&skill)?;
    fs::write(
        opt.join("INSTALL_RECEIPT.json"),
        br#"{"source":{"tap":"artagon/aitools","versions":{"stable":"1.0.0"}}}"#,
    )?;
    fs::write(skill.join("SKILL.md"), format!("# Skill from {formula}\n"))?;
    Ok(())
}

fn assert_diagnostic(value: &Value, code: &str, severity: &str) {
    assert!(
        value["diagnostics"].as_array().is_some_and(|items| {
            items
                .iter()
                .any(|item| item["code"] == code && item["severity"] == severity)
        }),
        "missing {severity} {code}: {value}"
    );
}

#[test]
fn commands_emit_one_json_v1_envelope_and_read_commands_are_deterministic() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    add_skill(root, "contract-fixture", "sample-skill")?;
    for (command, options, dry_run) in [
        ("list", &[][..], false),
        ("status", &[], false),
        ("diff", &[], true),
        ("sync", &["--dry-run"], true),
        ("sync", &[], false),
        ("prune", &[], false),
        ("uninstall", &["--all"], false),
        ("audit", &[], false),
        ("doctor", &[], false),
    ] {
        let run = || {
            cli(root)
                .args([
                    "--json",
                    "--verbose",
                    "--backend",
                    "symlink",
                    "--target",
                    "claude",
                ])
                .arg(command)
                .args(options)
                .output()
        };
        let first = run()?;
        envelope(&first, command, 0, dry_run)?;
        if matches!(command, "list" | "status" | "diff") {
            let second = run()?;
            envelope(&second, command, 0, dry_run)?;
            assert_eq!(first.stdout, second.stdout, "{command}");
        }
    }
    Ok(())
}

#[test]
fn preflight_conflicts_and_strict_warnings_emit_exit_one_envelopes() -> TestResult {
    let sync = |root: &Path| {
        let mut command = cli(root);
        command.args([
            "sync",
            "--json",
            "--backend",
            "symlink",
            "--target",
            "claude",
        ]);
        command
    };
    for code in [
        "unmanaged-dir-conflict",
        "skill-collision",
        #[cfg(unix)]
        "foreign-symlink-conflict",
    ] {
        let tmp = TempDir::new()?;
        let root = tmp.path();
        add_skill(root, "first", "sample-skill")?;
        let dest_root = root.join("home/.claude/skills");
        let dest = dest_root.join("sample-skill");
        match code {
            "unmanaged-dir-conflict" => fs::create_dir_all(&dest)?,
            "skill-collision" => add_skill(root, "second", "sample-skill")?,
            #[cfg(unix)]
            "foreign-symlink-conflict" => {
                let foreign = root.join("foreign-source");
                fs::create_dir_all(&foreign)?;
                fs::create_dir_all(&dest_root)?;
                std::os::unix::fs::symlink(foreign, &dest)?;
            }
            _ => return Err(format!("unknown fixture {code}").into()),
        }
        let output = sync(root).output()?;
        assert_diagnostic(&envelope(&output, "sync", 1, false)?, code, "error");
    }

    let tmp = TempDir::new()?;
    let root = tmp.path();
    add_skill(root, "first", "setup")?;
    let normal = sync(root).arg("--dry-run").output()?;
    let strict = sync(root).args(["--dry-run", "--strict"]).output()?;
    for (output, code) in [(normal, 0), (strict, 1)] {
        let value = envelope(&output, "sync", code, true)?;
        assert_diagnostic(&value, "generic-bundle-skipped", "warning");
    }
    Ok(())
}

#[test]
fn blocked_updates_and_usage_errors_exit_two_without_writing() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    for command in ["update", "self-update", "upgrade"] {
        let human = cli(root).arg(command).output()?;
        assert_eq!(human.status.code(), Some(2));
        assert!(human.stdout.is_empty());
        assert!(String::from_utf8_lossy(&human.stderr).contains(BREW_UPGRADE));

        let output = cli(root).args([command, "--json"]).output()?;
        let value = envelope(&output, command, 2, false)?;
        assert!(
            value["data"]["error"]
                .as_str()
                .is_some_and(|msg| msg.contains(BREW_UPGRADE))
        );
    }
    for args in [
        &["sync", "--target", "not-a-target"][..],
        &["sync", "--target", "all"],
        &["uninstall"],
    ] {
        let output = cli(root).arg("--json").args(args).output()?;
        envelope(&output, args[0], 2, false)?;
    }
    let invalid = cli(root).args(["list", "--invalid-cli-flag"]).output()?;
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--invalid-cli-flag"));
    assert_eq!(fs::read_dir(root)?.count(), 0);
    Ok(())
}

#[test]
fn cli_overrides_environment_and_config_and_an_absent_default_is_write_free() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    let default = cli(root).args(["list", "--json"]).output()?;
    assert_eq!(
        envelope(&default, "list", 0, false)?["data"]["tap"],
        "artagon/aitools"
    );
    assert!(default.stderr.is_empty());
    assert_eq!(fs::read_dir(root)?.count(), 0);

    let config = root.join("explicit.toml");
    let missing = cli(root)
        .args(["list", "--json", "--config"])
        .arg(&config)
        .output()?;
    let value = envelope(&missing, "list", 1, false)?;
    assert!(
        value["data"]["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("explicit config file does not exist"))
    );
    assert_eq!(fs::read_dir(root)?.count(), 0);

    fs::write(
        &config,
        "schema_version = 1\ntap = 'config/tap'\ntargets = ['claude']\n",
    )?;
    for (environment, flags, tap, target) in [
        (None, &[][..], "config/tap", "claude"),
        (Some(("env/tap", "codex")), &[], "env/tap", "codex"),
        (
            Some(("env/tap", "codex")),
            &["--tap", "cli/tap", "--target", "kimi"],
            "cli/tap",
            "kimi",
        ),
    ] {
        let mut command = cli(root);
        command
            .args(["list", "--json", "--config"])
            .arg(&config)
            .args(flags);
        if let Some((env_tap, env_target)) = environment {
            command
                .env("HOMEBREW_AITOOLS_TAP", env_tap)
                .env("HOMEBREW_AITOOLS_TARGETS", env_target);
        }
        let output = command.output()?;
        let value = envelope(&output, "list", 0, false)?;
        assert_eq!(value["data"]["tap"], tap);
        let targets = value["data"]["targets"]
            .as_array()
            .ok_or("missing target array")?;
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0]["id"], target);
    }
    assert_eq!(fs::read_dir(root)?.count(), 1);
    Ok(())
}

#[test]
fn generates_raw_completions_and_only_visible_manpages() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    for (shell, marker) in [
        ("bash", "complete "),
        ("zsh", "#compdef"),
        ("fish", "complete -c"),
    ] {
        let output = cli(root).args(["completions", shell]).output()?;
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let script = std::str::from_utf8(&output.stdout)?;
        assert!(
            script.contains(marker) && script.contains("aitools-skills"),
            "{shell}"
        );
        assert_eq!(fs::read_dir(root)?.count(), 0);
    }

    let out_dir = root.join("man/man1");
    let man = || {
        let mut command = cli(root);
        command
            .args(["__generate_man", "--json", "--out-dir"])
            .arg(&out_dir);
        command
    };
    let preview = man().arg("--dry-run").output()?;
    let planned = envelope(&preview, "__generate_man", 0, true)?;
    assert_eq!(fs::read_dir(root)?.count(), 0);

    let written = envelope(&man().output()?, "__generate_man", 0, false)?;
    assert_eq!(planned["data"], written["data"]);
    let mut expected = vec!["aitools-skills.1".to_owned()];
    expected.extend(
        [
            "audit",
            "completions",
            "diff",
            "doctor",
            "list",
            "prune",
            "status",
            "sync",
            "uninstall",
        ]
        .map(|sub| format!("aitools-skills-{sub}.1")),
    );
    expected.sort();
    let mut actual = fs::read_dir(&out_dir)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<Vec<_>>>()?;
    actual.sort();
    assert_eq!(expected, actual);
    let mut reported: Vec<String> = serde_json::from_value(written["data"]["files"].clone())?;
    reported.sort();
    let expected_paths = expected
        .iter()
        .map(|file| out_dir.join(file))
        .collect::<Vec<_>>();
    assert_eq!(json!(reported), json!(expected_paths));
    for name in actual {
        let page = fs::read_to_string(out_dir.join(name))?;
        assert!(page.lines().any(|line| line.starts_with(".TH ")));
    }
    Ok(())
}
