use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use tempfile::TempDir;

#[test]
fn blocked_update_subcommands_exit_2_with_homebrew_guidance() {
    for sub in ["update", "self-update", "upgrade"] {
        let mut cmd = cargo_bin_cmd!("aitools-skills");
        cmd.arg(sub)
            .assert()
            .code(2)
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains(
                "brew upgrade artagon/aitools/aitools-skills",
            ));
    }
}

#[test]
fn blocked_update_in_json_mode_emits_valid_v1_envelope_and_exits_2()
-> Result<(), Box<dyn std::error::Error>> {
    for sub in ["update", "self-update", "upgrade"] {
        let mut cmd = cargo_bin_cmd!("aitools-skills");
        let assert = cmd
            .args(["--json", sub])
            .assert()
            .code(2)
            .stderr(predicate::str::is_empty());

        let stdout = String::from_utf8(assert.get_output().stdout.clone())?;
        let parsed: serde_json::Value = serde_json::from_str(&stdout)?;
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["command"], sub);
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["exit_code"], 2);
        let err_msg = parsed["data"]["error"].as_str().unwrap_or("");
        assert!(err_msg.contains("brew upgrade artagon/aitools/aitools-skills"));
    }
    Ok(())
}

#[test]
fn absent_explicit_config_exits_1_without_creating_files() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let missing_cfg = tmp.path().join("missing.toml");

    let mut cmd = cargo_bin_cmd!("aitools-skills");
    cmd.env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", tmp.path().join("xdg-config"))
        .args([
            "--json",
            "--config",
            missing_cfg.to_string_lossy().as_ref(),
            "list",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::is_empty());

    assert!(!missing_cfg.exists());
    assert!(!tmp.path().join("xdg-config").exists());
    Ok(())
}

#[test]
fn cli_usage_error_exits_2() {
    let mut cmd = cargo_bin_cmd!("aitools-skills");
    cmd.arg("--definitely-not-a-valid-flag").assert().code(2);
}

#[test]
fn env_var_json_applies_to_blocked_update_command() -> Result<(), Box<dyn std::error::Error>> {
    let mut cmd = cargo_bin_cmd!("aitools-skills");
    let assert = cmd
        .env("HOMEBREW_AITOOLS_JSON", "1")
        .arg("self-update")
        .assert()
        .code(2)
        .stderr(predicate::str::is_empty());

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;
    let parsed: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["command"], "self-update");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["exit_code"], 2);
    Ok(())
}

#[test]
fn help_and_version_exit_0() {
    let mut help = cargo_bin_cmd!("aitools-skills");
    help.arg("--help")
        .assert()
        .code(0)
        .stdout(predicate::str::contains("list"))
        .stdout(predicate::str::contains("sync"))
        .stdout(predicate::str::contains("HOMEBREW_AITOOLS_"));

    let mut version = cargo_bin_cmd!("aitools-skills");
    version
        .arg("--version")
        .assert()
        .code(0)
        .stdout(predicate::str::contains("aitools-skills"));
}
