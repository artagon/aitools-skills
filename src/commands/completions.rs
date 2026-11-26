use std::fs;
use std::path::Path;

use clap::CommandFactory;
use clap_mangen::Man;
use serde_json::{json, to_value};

use crate::cli::{Cli, CompletionsArgs, GenerateManArgs};
use crate::commands::AppContext;
use crate::error::AppError;
use crate::output::CommandReport;

const BIN_NAME: &str = "aitools-skills";
const MAN_COMMAND: &str = "__generate_man";

/// Execute `aitools-skills completions <shell>`.
pub fn run_completions(
    _ctx: &AppContext,
    args: &CompletionsArgs,
) -> Result<CommandReport, AppError> {
    let mut buf = Vec::new();
    clap_complete::generate(args.shell, &mut Cli::command(), BIN_NAME, &mut buf);
    raw_report("completions", buf)
}

/// Execute hidden `aitools-skills __generate_man [--out-dir <DIR>]`.
pub fn run_generate_man(
    ctx: &AppContext,
    args: &GenerateManArgs,
) -> Result<CommandReport, AppError> {
    let mut cmd = Cli::command().disable_help_subcommand(true);
    cmd.build();
    let root = Man::new(cmd.clone());
    let Some(dir) = &args.out_dir else {
        let mut buf = Vec::new();
        root.render(&mut buf)
            .map_err(|err| AppError::io(root.get_filename(), err))?;
        return raw_report(MAN_COMMAND, buf);
    };

    let mut pages = vec![root];
    pages.extend(
        cmd.get_subcommands()
            .filter(|sub| !sub.is_hide_set())
            .cloned()
            .map(Man::new),
    );
    let files: Vec<_> = pages
        .iter()
        .map(|page| dir.join(page.get_filename()))
        .collect();
    let dry_run = ctx.config.dry_run;
    let mut report = CommandReport::new(
        MAN_COMMAND,
        dry_run,
        json!({ "out_dir": to_value(dir)?, "files": to_value(&files)? }),
    );
    if !dry_run {
        fs::create_dir_all(dir).map_err(|err| AppError::io(dir, err))?;
        for (page, path) in pages.iter().zip(&files) {
            write_manpage(page, dir, path)?;
        }
    }

    let summary = if dry_run {
        "Manpages to generate"
    } else {
        "Generated manpages"
    };
    report.human_lines.push(summary.to_owned());
    report.human_lines.extend(
        files
            .iter()
            .map(|path| format!("  {}", path.to_string_lossy().escape_debug())),
    );
    Ok(report)
}

fn raw_report(command: &str, buf: Vec<u8>) -> Result<CommandReport, AppError> {
    let content = String::from_utf8(buf).map_err(|err| AppError::Operational {
        command: command.to_owned(),
        message: err.to_string(),
        diagnostics: Vec::new(),
    })?;
    Ok(CommandReport::raw_stdout(command, content))
}

fn write_manpage(page: &Man, dir: &Path, path: &Path) -> Result<(), AppError> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".man-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        builder.permissions(fs::Permissions::from_mode(0o644));
    }
    let mut file = builder
        .tempfile_in(dir)
        .map_err(|err| AppError::io(dir, err))?;
    page.render(file.as_file_mut())
        .map_err(|err| AppError::io(path, err))?;
    file.persist(path)
        .map_err(|err| AppError::io(path, err.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap_complete::Shell;
    use tempfile::TempDir;

    use super::*;
    use crate::cli::{Command, GlobalArgs};
    use crate::error::ExitCode;
    use crate::paths::{EnvSource, MapEnv};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn execute(root: &Path, command: Command, dry_run: bool) -> Result<CommandReport, AppError> {
        let env = EnvSource::Map(
            MapEnv::new()
                .with("HOME", root.join("home"))
                .with("XDG_STATE_HOME", root.join("state"))
                .with("PATH", root.join("bin")),
        );
        let cli = Cli {
            global: GlobalArgs {
                brew_prefix: Some(root.join("brew")),
                project_dir: Some(root.to_path_buf()),
                json: true,
                dry_run,
                ..GlobalArgs::default()
            },
            command,
        };
        crate::execute_with_env(&cli, &env)
    }

    #[test]
    fn emits_static_completions_for_bash_zsh_and_fish() -> TestResult {
        let tmp = TempDir::new()?;
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let report = execute(
                tmp.path(),
                Command::Completions(CompletionsArgs { shell }),
                false,
            )?;
            assert_eq!(report.command, "completions");
            assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
            assert!(report.data.is_null());
            let script = report.raw_stdout.as_deref().unwrap_or_default();
            for word in [BIN_NAME, "sync", "list", "doctor"] {
                assert!(script.contains(word), "{shell:?} script lacks {word}");
            }
        }
        assert!(fs::read_dir(tmp.path())?.next().is_none());
        Ok(())
    }

    #[test]
    fn renders_root_manpage_on_stdout_without_writes() -> TestResult {
        let tmp = TempDir::new()?;
        let report = execute(
            tmp.path(),
            Command::GenerateMan(GenerateManArgs::default()),
            false,
        )?;
        assert_eq!(report.command, MAN_COMMAND);
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert!(report.data.is_null());
        let roff = report.raw_stdout.as_deref().unwrap_or_default();
        assert!(roff.lines().any(|line| line.starts_with(".TH ")));
        assert!(roff.contains(".SH NAME"));
        assert!(fs::read_dir(tmp.path())?.next().is_none());
        Ok(())
    }

    #[test]
    fn writes_root_and_only_visible_subcommand_manpages() -> TestResult {
        let tmp = TempDir::new()?;
        let out_dir = tmp.path().join("share/man/man1");
        let command = Command::GenerateMan(GenerateManArgs {
            out_dir: Some(out_dir.clone()),
        });
        let report = execute(tmp.path(), command.clone(), false)?;
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert!(!report.dry_run);
        assert!(report.raw_stdout.is_none());
        assert_eq!(report.data["out_dir"], to_value(&out_dir)?);

        let files: Vec<PathBuf> = serde_json::from_value(report.data["files"].clone())?;
        let expected: Vec<_> = [
            "aitools-skills.1",
            "aitools-skills-list.1",
            "aitools-skills-status.1",
            "aitools-skills-diff.1",
            "aitools-skills-sync.1",
            "aitools-skills-prune.1",
            "aitools-skills-uninstall.1",
            "aitools-skills-audit.1",
            "aitools-skills-doctor.1",
            "aitools-skills-completions.1",
        ]
        .into_iter()
        .map(|name| out_dir.join(name))
        .collect();
        assert_eq!(files, expected);
        let existing: Vec<_> = fs::read_dir(&out_dir)?.collect::<std::io::Result<_>>()?;
        assert_eq!(existing.len(), files.len());
        for path in &files {
            let roff = fs::read_to_string(path)?;
            assert!(roff.lines().any(|line| line.starts_with(".TH ")));
        }

        let root_page = &files[0];
        let original = fs::read(root_page)?;
        fs::write(root_page, b"old contents")?;
        let rerun = execute(tmp.path(), command, false)?;
        assert_eq!(rerun.data, report.data);
        assert_eq!(fs::read(root_page)?, original);
        Ok(())
    }

    #[test]
    fn directory_mode_dry_run_leaves_output_absent() -> TestResult {
        let tmp = TempDir::new()?;
        let out_dir = tmp.path().join("missing/man1");
        let report = execute(
            tmp.path(),
            Command::GenerateMan(GenerateManArgs {
                out_dir: Some(out_dir.clone()),
            }),
            true,
        )?;
        assert!(report.dry_run);
        assert_eq!(
            report.data["files"][0],
            to_value(out_dir.join("aitools-skills.1"))?
        );
        assert_eq!(report.effective_exit_code(false), ExitCode::Ok);
        assert!(fs::read_dir(tmp.path())?.next().is_none());
        Ok(())
    }

    #[test]
    fn failed_publish_reports_io_error_and_removes_temporary_file() -> TestResult {
        let tmp = TempDir::new()?;
        let out_dir = tmp.path().join("man1");
        let blocked_path = out_dir.join("aitools-skills.1");
        fs::create_dir_all(&blocked_path)?;
        fs::write(blocked_path.join("existing"), b"preserve this")?;
        let err = execute(
            tmp.path(),
            Command::GenerateMan(GenerateManArgs {
                out_dir: Some(out_dir.clone()),
            }),
            false,
        )
        .err()
        .ok_or("expected directory conflict to fail")?;
        assert_eq!(err.exit_code(), ExitCode::OperationalError);
        assert!(matches!(err, AppError::Io { path, .. } if path == blocked_path));
        assert_eq!(fs::read(blocked_path.join("existing"))?, b"preserve this");
        let paths: Vec<_> = fs::read_dir(&out_dir)?.collect::<std::io::Result<_>>()?;
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].path(), blocked_path);
        Ok(())
    }
}
