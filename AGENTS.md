# `aitools-skills` Crate Rules

- **Pure-Rust, offline, zero-C policy:** Keep `aitools-skills` 100% synchronous pure Rust (`edition = "2024"`, `rust-version = "1.88"`) with zero network crates, zero C/OpenSSL system libraries, zero async runtimes, and zero interactive TUI dependencies. Every build must succeed offline via `cargo fetch --locked` + `cargo build --offline --locked --release` for Homebrew `deny_network_access!` 3-OS bottling.
- **Compiler & Clippy gates:** `unsafe_code = "forbid"`. Deny `unwrap_used`, `expect_used`, `dbg_macro`, `todo`, `print_stdout`, and `print_stderr`. Only `src/output/*` (and `#[cfg(test)]`) may allow `print_stdout`/`print_stderr`. Never emit unstructured text to `stdout`; keep diagnostics/logs on `stderr` so `--json` v1 payloads remain machine-parseable.
- **External `CARGO_TARGET_DIR` for parallel workers:** Always run Cargo commands with an isolated target directory outside the checkout (for example `CARGO_TARGET_DIR="${TMPDIR:-/tmp}/ats-target-<worker>"`) and `--locked` flags (`cargo clippy --locked`, `cargo test --locked`) to prevent lockfile or `target/` contention.
- **Blocked self-updater:** `update`, `self-update`, and `upgrade` must always fail natively with exit code `2`, directing users to `brew upgrade artagon/aitools/aitools-skills`.
- **Relocatable Homebrew & XDG path safety:** Honor `HOME`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, and `XDG_DATA_HOME` via `src/paths.rs`. Resolve `HOMEBREW_PREFIX` with strict precedence (`--brew-prefix` > `HOMEBREW_PREFIX` env > `current_exe()` ancestor containing `opt/` > `brew --prefix` > well-known prefixes). Never dereference `opt/<formula>` symlinks to versioned `Cellar/<formula>/<version>/` paths.
- **OpenAPM & symlink safety invariants:**
  - `--dry-run` and `diff` must be 100% write-free and must NEVER invoke `apm`.
  - Never pass `--legacy-skill-paths` or bare `--target all` to `apm`. Route `--legacy-skill-paths`, `antigravity`, `antigravity-ide`, `kimi`, `qwen`, and custom-`XDG_CONFIG_HOME` `opencode` strictly through the native `opt_pkgshare` symlink backend.
  - Schedule APM teardown (`PruneApm` / `ReconcileApmTargets`) strictly BEFORE symlink creation (`ApplySymlinks`) on `apm -> symlink` transitions so prior APM-copied directories never trigger `unmanaged-dir-conflict`.
  - When 0 tap formulae or 0 APM targets remain, prune stale ledger-tracked APM entries and skip `apm install`.
  - Non-Homebrew symlinks ALWAYS fail closed (`exit 1`) even when `--force` is set.
  - Project-scope `audit` runs `apm audit --ci` in `<project_dir>`; user-scope `audit` runs in `~/.apm`.
  - Never modify live user dotfiles (`~/.claude*`, `~/.codex*`, `~/.gemini*`, `~/.agents*`, `~/.apm*`, `~/.config/*`) during unit or integration tests; isolate all tests in `tempfile::TempDir`.
- **Verification gate:**
  ```sh
  CARGO_TARGET_DIR="${TMPDIR:-/tmp}/ats-target-check" cargo fmt --check \
    && CARGO_TARGET_DIR="${TMPDIR:-/tmp}/ats-target-check" cargo clippy --locked --all-targets -- -D warnings \
    && CARGO_TARGET_DIR="${TMPDIR:-/tmp}/ats-target-check" cargo test --locked
  ```
