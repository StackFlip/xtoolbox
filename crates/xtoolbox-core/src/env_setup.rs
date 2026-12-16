//! Shell environment snippets, optional bare `Shim` toggling, and safe `uninstall`
//! (backward-compatible alias: `implode`) (ADR-001 & ADR-002).

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::apple_auth::{KeyringBackend, validate_keyring_account};
use crate::atomic::{read_bounded, write_atomic};
use crate::config::{CONFIG_BYTES_MAX, ShimPolicy, ToolboxConfig};
use crate::doctor::find_executable_in_os_path;
use crate::manifest::ComponentId;
use crate::paths::ToolboxPaths;
use crate::store::ComponentStore;
use crate::swift::{IsolatedSwiftlyProvider, run_command_bounded};
use crate::xsim::ENV_XSIM_CONFIG_DIR;

/// Opening fence line for managed shell profile blocks.
pub const ENV_FENCE_START: &str = "# >>> xtoolbox env >>>";

/// Closing fence line for managed shell profile blocks.
pub const ENV_FENCE_END: &str = "# <<< xtoolbox env <<<";

/// Maximum shell profile size read into memory (1 MiB).
pub const PROFILE_BYTES_MAX: u64 = 1_048_576;

/// Maximum `CONFIG/desktop.toml` size inspected during uninstall (16 KiB).
const DESKTOP_PREFS_BYTES_MAX: u64 = 16_384;

/// Maximum container IDs collected per OCI engine during uninstall.
pub const UNINSTALL_CONTAINERS_MAX: usize = 256;

/// Maximum OCI image lines inspected per engine during `--purge-images`.
pub const UNINSTALL_IMAGES_MAX: usize = 256;

/// Maximum saved Apple Account identifiers collected for keyring cleanup.
pub const UNINSTALL_KEYRING_ACCOUNTS_MAX: usize = 16;

/// Bounded timeout in seconds for best-effort uninstall subprocesses.
pub const UNINSTALL_CMD_TIMEOUT_SECS: u64 = 30;

/// Bounded timeout in seconds for `podman unshare rm -rf` fallback removal.
pub const UNINSTALL_UNSHARE_TIMEOUT_SECS: u64 = 60;

const DESKTOP_ENTRY_REL_PATH: &str = "applications/dev.stackflip.xtoolbox.desktop";
const DESKTOP_ICON_REL_PATH: &str = "icons/hicolor/scalable/apps/dev.stackflip.xtoolbox.svg";
const DEFAULT_SHELL_PROFILES: [&str; 5] = [
    ".bashrc",
    ".zshrc",
    ".bash_profile",
    ".profile",
    ".config/fish/config.fish",
];
const EXTERNAL_BIN_SYMLINK_NAMES: [&str; 3] = ["xtoolbox", "xdev", "xsim"];
const OCI_ENGINE_NAMES: [&str; 2] = ["podman", "docker"];

/// Supported shell syntax families for environment snippets and profile blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShellKind {
    /// `POSIX` `sh`, `bash`, and `zsh`.
    Posix,
    /// `fish` shell.
    Fish,
}

impl ShellKind {
    /// Parses a shell name (`posix`, `sh`, `bash`, `zsh`, `fish`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "posix" | "sh" | "bash" | "zsh" => Some(Self::Posix),
            "fish" => Some(Self::Fish),
            _ => None,
        }
    }

    /// Infers shell syntax from an explicit profile file path.
    #[must_use]
    pub fn infer_from_profile_path(path: &Path) -> Self {
        let is_fish = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("fish"));
        if is_fish { Self::Fish } else { Self::Posix }
    }
}

/// Generated shell environment snippet locations under `CONFIG`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSnippetPaths {
    /// Path to `CONFIG/env` (`POSIX` `sh`/`bash`/`zsh`).
    pub posix_env: PathBuf,
    /// Path to `CONFIG/env.fish` (`fish`).
    pub fish_env: PathBuf,
    /// `DATA/bin` directory added to `PATH` by the snippets.
    pub bin_dir: PathBuf,
}

/// Options controlling `env setup`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EnvSetupOptions {
    /// Force snippet regeneration and re-synchronize `DATA/bin` symlinks.
    pub refresh: bool,
    /// Optional explicit shell profile file to update with a fenced source block.
    pub profile_path: Option<PathBuf>,
    /// Explicit shell syntax override for `profile_path`.
    pub shell: Option<ShellKind>,
}

/// Outcome returned by [`setup_env`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSetupOutcome {
    /// Written snippet paths.
    pub snippets: EnvSnippetPaths,
    /// Whether `DATA/bin` symlinks were re-synchronized during this call.
    pub shims_synced: bool,
    /// Current `bare_shims` setting from `CONFIG/config.toml`.
    pub bare_shims: bool,
    /// Profile path updated with a fenced source block, if requested.
    pub updated_profile: Option<PathBuf>,
}

/// Outcome returned by [`set_bare_shims`] (`xtoolbox env on|off`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvShimOutcome {
    /// Resulting `bare_shims` setting.
    pub bare_shims: bool,
    /// `DATA/bin` directory containing the active shims.
    pub bin_dir: PathBuf,
    /// Refreshed shell snippet paths.
    pub snippets: EnvSnippetPaths,
}

/// Output captured from a bounded external command executed during [`uninstall`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UninstallCommandOutput {
    /// Whether the command exited with status 0 and did not time out.
    pub success: bool,
    /// Process exit code when available.
    pub exit_code: Option<i32>,
    /// Bounded captured standard output.
    pub stdout: String,
    /// Bounded captured standard error.
    pub stderr: String,
    /// Whether the subprocess timed out and was terminated.
    pub timed_out: bool,
}

/// Injectable process seam for [`uninstall_with_hooks`] so unit tests remain 100% offline.
pub trait UninstallCommandRunner: fmt::Debug {
    /// Locates an executable by bare name (for example `"podman"` or `"docker"`).
    fn find_executable(&self, name: &str) -> Option<PathBuf>;

    /// Executes `program` with `args`, optional environment pairs, and a hard timeout.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] if spawning or waiting on the subprocess fails.
    fn run_command(
        &self,
        program: &Path,
        args: &[String],
        envs: &[(&str, PathBuf)],
        timeout_secs: u64,
    ) -> Result<UninstallCommandOutput, CoreError>;
}

/// Production [`UninstallCommandRunner`] backed by bounded OS subprocesses.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SystemUninstallRunner {
    path_env: Option<OsString>,
}

impl SystemUninstallRunner {
    /// Constructs a system runner searching only the explicit `path_env`.
    #[must_use]
    pub const fn new(path_env: Option<OsString>) -> Self {
        Self { path_env }
    }
}

impl UninstallCommandRunner for SystemUninstallRunner {
    fn find_executable(&self, name: &str) -> Option<PathBuf> {
        find_executable_in_os_path(name, self.path_env.as_deref())
    }

    fn run_command(
        &self,
        program: &Path,
        args: &[String],
        envs: &[(&str, PathBuf)],
        timeout_secs: u64,
    ) -> Result<UninstallCommandOutput, CoreError> {
        let mut command = Command::new(program);
        command.args(args);
        for (key, value) in envs {
            command.env(key, value);
        }
        let output = run_command_bounded(&mut command, timeout_secs)?;
        Ok(UninstallCommandOutput {
            success: output.success,
            exit_code: output.exit_code,
            stdout: output.stdout,
            stderr: output.stderr,
            timed_out: output.timed_out,
        })
    }
}

/// Process environment snapshot captured once at the CLI boundary for [`uninstall`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UninstallEnv {
    /// `HOME` directory path.
    pub home: Option<PathBuf>,
    /// `PATH` used for `podman`/`docker` discovery.
    pub path_env: Option<OsString>,
    /// `XDG_DATA_HOME` directory path.
    pub xdg_data_home: Option<PathBuf>,
    /// `XTOOLBOX_INSTALL_BIN_DIR` directory path.
    pub install_bin_dir: Option<PathBuf>,
}

impl UninstallEnv {
    /// Captures uninstall-related environment variables once at the process boundary.
    #[expect(
        clippy::disallowed_methods,
        reason = "process-boundary snapshot of uninstall environment variables"
    )]
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            home: std::env::var_os("HOME").map(PathBuf::from),
            path_env: std::env::var_os("PATH"),
            xdg_data_home: std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
            install_bin_dir: std::env::var_os("XTOOLBOX_INSTALL_BIN_DIR")
                .filter(|val| !val.is_empty())
                .map(PathBuf::from),
        }
    }
}

/// Options controlling [`uninstall`] (and backward-compatible alias [`implode`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UninstallOptions {
    /// Must be `true` or [`uninstall`] refuses to delete any directories.
    pub confirmed: bool,
    /// Explicit user home directory guard (protects `$HOME`, `.config/xtool`, `.swiftpm`)
    /// and base for default shell profile and desktop entry discovery.
    pub user_home_guard: Option<PathBuf>,
    /// Explicit shell profile files from which `# >>> xtoolbox env >>>` blocks are stripped.
    /// When empty and `user_home_guard` is set, standard default profiles are auto-detected.
    pub profile_paths: Vec<PathBuf>,
    /// Remove `xsim-runtime` OCI images (`ghcr.io/stackflip/xsim-runtime` and
    /// `localhost/xsim-runtime`) via `podman`/`docker`. Disabled by default.
    pub purge_images: bool,
    /// Keep saved Apple Account entries in the OS keyring instead of clearing them.
    pub keep_keyring: bool,
    /// Optional `PATH` value used to locate `podman` and `docker`.
    pub path_env: Option<OsString>,
    /// Optional `XDG_DATA_HOME` path used to locate user desktop launcher/icon files.
    pub xdg_data_home: Option<PathBuf>,
    /// Optional `XTOOLBOX_INSTALL_BIN_DIR` path inspected for `DATA`-pointing symlinks.
    pub install_bin_dir: Option<PathBuf>,
}

/// Backward-compatible alias for [`UninstallOptions`].
pub type ImplodeOptions = UninstallOptions;

/// Summary of OS keyring cleanup performed during [`uninstall`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyringCleanupOutcome {
    /// Whether `--keep-keyring` preserved OS keyring entries.
    pub kept: bool,
    /// Saved Apple Account identifiers cleared from the OS keyring (non-secret labels).
    pub cleared_accounts: Vec<String>,
    /// Whether a service-wide OS keyring sweep succeeded.
    pub cleared_service: bool,
}

/// Summary of directories, sessions, containers, images, profiles, keyring entries,
/// desktop launchers, and external symlinks cleaned by [`uninstall`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallOutcome {
    /// `xtoolbox`-owned root directories deleted.
    pub removed_dirs: Vec<PathBuf>,
    /// Validated directories removed via rootless `podman unshare rm -rf` fallback.
    pub podman_unshare_dirs: Vec<PathBuf>,
    /// Shell profile files from which fenced `xtoolbox` blocks were removed.
    pub cleaned_profiles: Vec<PathBuf>,
    /// Whether `<DATA>/tools/xsim/.../xsim simctl shutdown all` was attempted.
    pub xsim_shutdown_attempted: bool,
    /// Container IDs matching `xsim-*` removed via `podman`/`docker`.
    pub removed_containers: Vec<String>,
    /// Number of `xsim-*` containers removed (`removed_containers.len()`).
    pub removed_container_count: u64,
    /// Whether `--purge-images` was requested.
    pub purge_images_requested: bool,
    /// `xsim-runtime` OCI image references removed when `--purge-images` was requested.
    pub removed_images: Vec<String>,
    /// OS keyring cleanup summary (never contains cookies or secrets).
    pub keyring: KeyringCleanupOutcome,
    /// User desktop launcher and icon files removed.
    pub removed_desktop_files: Vec<PathBuf>,
    /// External `XTOOLBOX_INSTALL_BIN_DIR` symlinks pointing into `DATA` that were removed.
    pub removed_external_symlinks: Vec<PathBuf>,
    /// Non-fatal best-effort warnings encountered during uninstall.
    pub warnings: Vec<String>,
}

/// Backward-compatible alias for [`UninstallOutcome`].
pub type ImplodeOutcome = UninstallOutcome;

/// Escapes `raw` as a single-quoted `POSIX` shell string.
#[must_use]
pub fn escape_posix_single_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(4));
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Escapes `raw` as a single-quoted `fish` shell string.
#[must_use]
pub fn escape_fish_single_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(4));
    out.push('\'');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

/// Renders the idempotent `POSIX` `CONFIG/env` snippet prepending `bin_dir` to `PATH`.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `bin_dir` is not valid UTF-8.
pub fn render_posix_env_snippet(bin_dir: &Path) -> Result<String, CoreError> {
    let raw = path_to_utf8(bin_dir, "bin_dir")?;
    let escaped = escape_posix_single_quoted(raw);
    Ok(format!(
        "# Managed by xtoolbox. Do not edit by hand; run 'xtoolbox env setup --refresh' to regenerate.\n\
         case \":${{PATH:-}}:\" in\n\
         \x20   *:{escaped}:*) ;;\n\
         \x20   *) export PATH={escaped}${{PATH:+\":$PATH\"}} ;;\n\
         esac\n"
    ))
}

/// Renders the idempotent `fish` `CONFIG/env.fish` snippet prepending `bin_dir` to `PATH`.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `bin_dir` is not valid UTF-8.
pub fn render_fish_env_snippet(bin_dir: &Path) -> Result<String, CoreError> {
    let raw = path_to_utf8(bin_dir, "bin_dir")?;
    let escaped = escape_fish_single_quoted(raw);
    Ok(format!(
        "# Managed by xtoolbox. Do not edit by hand; run 'xtoolbox env setup --refresh' to regenerate.\n\
         if not contains -- {escaped} $PATH\n\
         \x20   set -gx PATH {escaped} $PATH\n\
         end\n"
    ))
}

/// Atomically writes `CONFIG/env` and `CONFIG/env.fish` for `paths`.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] or [`CoreError::Io`] on failure.
pub fn write_env_snippets(paths: &ToolboxPaths) -> Result<EnvSnippetPaths, CoreError> {
    let bin_dir = paths.bin_dir();
    let posix_env = paths.env_sh_path();
    let fish_env = paths.env_fish_path();

    let posix_body = render_posix_env_snippet(&bin_dir)?;
    let fish_body = render_fish_env_snippet(&bin_dir)?;
    write_atomic(&posix_env, posix_body.as_bytes())?;
    write_atomic(&fish_env, fish_body.as_bytes())?;

    Ok(EnvSnippetPaths {
        posix_env,
        fish_env,
        bin_dir,
    })
}

/// Renders the fenced shell profile block sourcing `CONFIG/env` or `CONFIG/env.fish`.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if the snippet path is not valid UTF-8.
pub fn render_profile_block(paths: &ToolboxPaths, shell: ShellKind) -> Result<String, CoreError> {
    match shell {
        ShellKind::Posix => {
            let env_path = paths.env_sh_path();
            let escaped = escape_posix_single_quoted(path_to_utf8(&env_path, "env path")?);
            Ok(format!(
                "{ENV_FENCE_START}\n[ -f {escaped} ] && . {escaped}\n{ENV_FENCE_END}\n"
            ))
        }
        ShellKind::Fish => {
            let env_path = paths.env_fish_path();
            let escaped = escape_fish_single_quoted(path_to_utf8(&env_path, "env.fish path")?);
            Ok(format!(
                "{ENV_FENCE_START}\nif test -f {escaped}\n    source {escaped}\nend\n{ENV_FENCE_END}\n"
            ))
        }
    }
}

/// Maximum number of top-level entries inspected when verifying `implode` directory ownership.
pub const IMPLODE_OWNERSHIP_SCAN_MAX: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootKind {
    Data,
    Cache,
    Config,
    State,
}

/// Validates `# >>> xtoolbox env >>>` / `# <<< xtoolbox env <<<` fence markers.
///
/// Rejects unmatched, reversed, or duplicate fences with [`CoreError::ConfigInvalid`].
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] when fence markers are malformed.
pub fn validate_fence_structure(lines: &[&str]) -> Result<Option<(usize, usize)>, CoreError> {
    let mut start_indices = Vec::new();
    let mut end_indices = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_end();
        if trimmed == ENV_FENCE_START {
            start_indices.push(idx);
        } else if trimmed == ENV_FENCE_END {
            end_indices.push(idx);
        }
    }

    if start_indices.len() > 1 || end_indices.len() > 1 {
        return Err(CoreError::ConfigInvalid {
            message: String::from(
                "shell profile contains duplicate xtoolbox env fence blocks; resolve manually",
            ),
        });
    }

    match (start_indices.first().copied(), end_indices.first().copied()) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(CoreError::ConfigInvalid {
            message: String::from(
                "shell profile contains an unclosed xtoolbox env fence block; resolve manually",
            ),
        }),
        (Some(start_idx), Some(end_idx)) => {
            if end_idx <= start_idx {
                return Err(CoreError::ConfigInvalid {
                    message: String::from(
                        "shell profile has closing xtoolbox env fence before opening fence",
                    ),
                });
            }
            Ok(Some((start_idx, end_idx)))
        }
    }
}

/// Idempotently inserts or replaces the `# >>> xtoolbox env >>>` block in `existing`.
///
/// # Panics
///
/// Panics only if an internal fence-presence postcondition is violated.
#[must_use]
pub fn upsert_fenced_block(existing: &str, block: &str) -> String {
    let lines: Vec<&str> = existing.lines().collect();
    let bounds = find_fence_bounds(&lines);
    let rendered = render_upserted_lines(lines, block, bounds);
    assert!(rendered.contains(ENV_FENCE_START));
    assert!(rendered.contains(ENV_FENCE_END));
    rendered
}

/// Inserts or replaces the fenced block after validating existing fence integrity.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `existing` has malformed, unclosed,
/// or duplicate `xtoolbox env` fences.
pub fn upsert_fenced_block_checked(existing: &str, block: &str) -> Result<String, CoreError> {
    let lines: Vec<&str> = existing.lines().collect();
    let bounds = validate_fence_structure(&lines)?;
    Ok(render_upserted_lines(lines, block, bounds))
}

fn render_upserted_lines(lines: Vec<&str>, block: &str, bounds: Option<(usize, usize)>) -> String {
    let block_lines: Vec<&str> = block.lines().collect();
    let mut out = if let Some((start_idx, end_idx)) = bounds {
        let mut rebuilt = Vec::with_capacity(lines.len().saturating_add(block_lines.len()));
        rebuilt.extend_from_slice(lines.get(..start_idx).unwrap_or(&[]));
        rebuilt.extend_from_slice(&block_lines);
        rebuilt.extend_from_slice(lines.get(end_idx.saturating_add(1)..).unwrap_or(&[]));
        rebuilt
    } else {
        let mut appended = lines;
        if !appended.is_empty() && appended.last().is_some_and(|line| !line.is_empty()) {
            appended.push("");
        }
        appended.extend_from_slice(&block_lines);
        appended
    };

    let mut rendered = out.join("\n");
    if !rendered.is_empty() {
        rendered.push('\n');
    }
    out.clear();
    rendered
}

/// Removes well-formed `# >>> xtoolbox env >>>` blocks from `existing`.
///
/// Returns `(updated_text, changed)`. Unclosed fences are left untouched so user
/// profile content is never truncated accidentally.
#[must_use]
pub fn strip_fenced_block(existing: &str) -> (String, bool) {
    let mut lines: Vec<&str> = existing.lines().collect();
    let mut changed = false;

    for _ in 0..16 {
        let Some((start_idx, end_idx)) = find_fence_bounds(&lines) else {
            break;
        };
        lines = strip_fence_range(&lines, start_idx, end_idx);
        changed = true;
    }

    finish_stripped_lines(existing, &lines, changed)
}

/// Validates fence integrity and removes a well-formed `# >>> xtoolbox env >>>` block.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] if `existing` has malformed, unclosed,
/// or duplicate `xtoolbox env` fences.
pub fn strip_fenced_block_checked(existing: &str) -> Result<(String, bool), CoreError> {
    let lines: Vec<&str> = existing.lines().collect();
    let Some((start_idx, end_idx)) = validate_fence_structure(&lines)? else {
        return Ok((existing.to_owned(), false));
    };
    let updated = strip_fence_range(&lines, start_idx, end_idx);
    Ok(finish_stripped_lines(existing, &updated, true))
}

fn strip_fence_range<'a>(lines: &[&'a str], start_idx: usize, end_idx: usize) -> Vec<&'a str> {
    let mut before = lines.get(..start_idx).unwrap_or(&[]).to_vec();
    let mut after = lines
        .get(end_idx.saturating_add(1)..)
        .unwrap_or(&[])
        .to_vec();

    if after.is_empty() && before.last().is_some_and(|line| line.is_empty()) {
        let _ = before.pop();
    } else if before.is_empty() && after.first().is_some_and(|line| line.is_empty()) {
        after.remove(0);
    }
    before.extend(after);
    before
}

fn finish_stripped_lines(existing: &str, lines: &[&str], changed: bool) -> (String, bool) {
    if !changed {
        return (existing.to_owned(), false);
    }
    if lines.is_empty() {
        return (String::new(), true);
    }
    let mut rendered = lines.join("\n");
    rendered.push('\n');
    (rendered, true)
}

/// Writes/refreshes `CONFIG/env*`, optionally resyncs shims, and updates an explicit profile.
///
/// # Errors
///
/// Returns [`CoreError`] on config, UTF-8, bounded read, or atomic write errors.
pub fn setup_env(
    paths: &ToolboxPaths,
    options: &EnvSetupOptions,
) -> Result<EnvSetupOutcome, CoreError> {
    let config = ToolboxConfig::load(paths)?;
    let snippets = write_env_snippets(paths)?;

    let mut shims_synced = false;
    if options.refresh {
        sync_store_shims(paths, config.shim_policy())?;
        shims_synced = true;
    }

    let updated_profile = if let Some(profile) = &options.profile_path {
        let shell = options
            .shell
            .unwrap_or_else(|| ShellKind::infer_from_profile_path(profile));
        let block = render_profile_block(paths, shell)?;
        upsert_profile_file(profile, &block)?;
        Some(profile.clone())
    } else {
        None
    };

    Ok(EnvSetupOutcome {
        snippets,
        shims_synced,
        bare_shims: config.bare_shims,
        updated_profile,
    })
}

/// Persists `config.bare_shims = enabled`, updates `DATA/bin` symlinks, and refreshes snippets.
///
/// # Errors
///
/// Returns [`CoreError`] on config, symlink, or snippet write failure.
pub fn set_bare_shims(paths: &ToolboxPaths, enabled: bool) -> Result<EnvShimOutcome, CoreError> {
    let mut config = ToolboxConfig::load(paths)?;
    config.bare_shims = enabled;
    config.save(paths)?;

    sync_store_shims(paths, config.shim_policy())?;
    let snippets = write_env_snippets(paths)?;

    Ok(EnvShimOutcome {
        bare_shims: enabled,
        bin_dir: paths.bin_dir(),
        snippets,
    })
}

/// Removes `xtoolbox`-owned `DATA`, `CACHE`, `CONFIG`, and `STATE` directories safely,
/// stopping `xsim` sessions/containers, cleaning shell profiles, keyring entries,
/// desktop launchers, and external bin symlinks.
///
/// Refuses without `options.confirmed == true` or if any target path resolves to
/// `/`, `$HOME`, `$HOME/.config/xtool`, or `$HOME/.swiftpm` (or an ancestor thereof).
///
/// # Errors
///
/// Returns [`CoreError::ImplodeRefused`] on unconfirmed or unsafe targets, or
/// [`CoreError::Io`] / [`CoreError::FileTooLarge`] on profile/filesystem failure.
pub fn uninstall(
    paths: &ToolboxPaths,
    options: &UninstallOptions,
) -> Result<UninstallOutcome, CoreError> {
    let runner = SystemUninstallRunner::new(options.path_env.clone());
    uninstall_with_hooks(paths, options, &runner, None)
}

/// Backward-compatible alias for [`uninstall`].
///
/// # Errors
///
/// Propagates all errors from [`uninstall`].
pub fn implode(
    paths: &ToolboxPaths,
    options: &ImplodeOptions,
) -> Result<ImplodeOutcome, CoreError> {
    uninstall(paths, options)
}

/// Executes [`uninstall`] using injected command runner and optional OS keyring seams.
///
/// # Errors
///
/// Returns [`CoreError::ImplodeRefused`] on unconfirmed or unsafe targets, or
/// [`CoreError::Io`] / [`CoreError::FileTooLarge`] / [`CoreError::ConfigInvalid`]
/// on explicit profile or filesystem failure.
pub fn uninstall_with_hooks(
    paths: &ToolboxPaths,
    options: &UninstallOptions,
    runner: &dyn UninstallCommandRunner,
    keyring: Option<&dyn KeyringBackend>,
) -> Result<UninstallOutcome, CoreError> {
    if !options.confirmed {
        return Err(CoreError::ImplodeRefused {
            message: String::from(
                "destructive operation requires explicit confirmation (pass -y or --yes)",
            ),
        });
    }

    let targets = collect_implode_targets(paths);
    for (kinds, target) in &targets {
        validate_implode_target(target, kinds, options.user_home_guard.as_deref())?;
    }

    let mut warnings = Vec::new();
    let cleaned_profiles = if options.profile_paths.is_empty() {
        clean_default_profile_files(options.user_home_guard.as_deref(), &mut warnings)
    } else {
        clean_profile_files(&options.profile_paths)?
    };

    let saved_accounts = collect_saved_apple_accounts(paths);
    let canon_data_dir = canonicalize_best_effort(paths.data_dir());

    let xsim_shutdown_attempted = stop_xsim_sessions(paths, &canon_data_dir, runner, &mut warnings);
    let removed_containers = remove_xsim_containers(runner, &mut warnings);
    let removed_container_count = u64::try_from(removed_containers.len()).unwrap_or(u64::MAX);
    let removed_images = if options.purge_images {
        purge_xsim_images(runner, &mut warnings)
    } else {
        Vec::new()
    };

    let keyring_outcome = if options.keep_keyring {
        KeyringCleanupOutcome {
            kept: true,
            ..KeyringCleanupOutcome::default()
        }
    } else {
        clean_keyring_entries(&saved_accounts, keyring, &mut warnings)
    };

    let removed_external_symlinks = clean_external_bin_symlinks(
        options.install_bin_dir.as_deref(),
        paths.data_dir(),
        &canon_data_dir,
        options.user_home_guard.as_deref(),
        &mut warnings,
    );
    let removed_desktop_files = clean_desktop_entries(
        options.xdg_data_home.as_deref(),
        options.user_home_guard.as_deref(),
        &mut warnings,
    );

    let (removed_dirs, podman_unshare_dirs) =
        remove_validated_targets(targets, options.user_home_guard.as_deref(), runner)?;

    Ok(UninstallOutcome {
        removed_dirs,
        podman_unshare_dirs,
        cleaned_profiles,
        xsim_shutdown_attempted,
        removed_containers,
        removed_container_count,
        purge_images_requested: options.purge_images,
        removed_images,
        keyring: keyring_outcome,
        removed_desktop_files,
        removed_external_symlinks,
        warnings,
    })
}

fn sync_store_shims(paths: &ToolboxPaths, policy: ShimPolicy) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        ComponentStore::new(paths).sync_shims_with_policy(policy)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (paths, policy);
    }
    Ok(())
}

fn upsert_profile_file(profile: &Path, block: &str) -> Result<(), CoreError> {
    let existing = if profile.exists() {
        let raw = read_bounded(profile, PROFILE_BYTES_MAX)?;
        String::from_utf8(raw).map_err(|err| CoreError::ConfigInvalid {
            message: format!(
                "shell profile '{}' is not valid UTF-8: {err}",
                profile.display()
            ),
        })?
    } else {
        String::new()
    };

    let updated = upsert_fenced_block_checked(&existing, block)?;
    if !profile.exists() || updated != existing {
        write_atomic(profile, updated.as_bytes())?;
    }
    Ok(())
}

fn clean_profile_files(profile_paths: &[PathBuf]) -> Result<Vec<PathBuf>, CoreError> {
    let mut cleaned = Vec::new();
    for profile in profile_paths {
        if !profile.is_file() {
            continue;
        }
        let raw = read_bounded(profile, PROFILE_BYTES_MAX)?;
        let text = String::from_utf8(raw).map_err(|err| CoreError::ConfigInvalid {
            message: format!(
                "shell profile '{}' is not valid UTF-8: {err}",
                profile.display()
            ),
        })?;
        let (updated, changed) = strip_fenced_block_checked(&text)?;
        if changed {
            write_atomic(profile, updated.as_bytes())?;
            cleaned.push(profile.clone());
        }
    }
    Ok(cleaned)
}

fn clean_default_profile_files(
    user_home: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let Some(home) = user_home.filter(|path| path.is_absolute()) else {
        return Vec::new();
    };
    let mut cleaned = Vec::new();
    for rel in DEFAULT_SHELL_PROFILES {
        let candidate = home.join(rel);
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let raw = match read_bounded(&candidate, PROFILE_BYTES_MAX) {
            Ok(bytes) => bytes,
            Err(err) => {
                warnings.push(format!(
                    "skipped shell profile '{}': {err}",
                    candidate.display()
                ));
                continue;
            }
        };
        let Ok(text) = String::from_utf8(raw) else {
            warnings.push(format!(
                "skipped non-UTF-8 shell profile '{}'",
                candidate.display()
            ));
            continue;
        };
        let (updated, changed) = match strip_fenced_block_checked(&text) {
            Ok(res) => res,
            Err(err) => {
                warnings.push(format!(
                    "skipped shell profile '{}': {err}",
                    candidate.display()
                ));
                continue;
            }
        };
        if changed {
            match write_atomic(&candidate, updated.as_bytes()) {
                Ok(()) => cleaned.push(candidate),
                Err(err) => warnings.push(format!(
                    "failed to update shell profile '{}': {err}",
                    candidate.display()
                )),
            }
        }
    }
    cleaned
}

fn collect_saved_apple_accounts(paths: &ToolboxPaths) -> Vec<String> {
    let mut accounts = Vec::new();
    let files = [
        (
            paths.config_dir().join("desktop.toml"),
            DESKTOP_PREFS_BYTES_MAX,
        ),
        (paths.config_file_path(), CONFIG_BYTES_MAX),
    ];
    for (file_path, limit_bytes) in files {
        let Ok(meta) = fs::symlink_metadata(&file_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(raw) = read_bounded(&file_path, limit_bytes) else {
            continue;
        };
        let Ok(text) = String::from_utf8(raw) else {
            continue;
        };
        let Ok(table) = text.parse::<toml::Table>() else {
            continue;
        };
        extract_account_from_toml(&table, &mut accounts);
    }
    accounts
}

fn extract_account_from_toml(table: &toml::Table, accounts: &mut Vec<String>) {
    if accounts.len() >= UNINSTALL_KEYRING_ACCOUNTS_MAX {
        return;
    }
    let Some(raw) = table.get("apple_account").and_then(toml::Value::as_str) else {
        return;
    };
    let trimmed = raw.trim();
    if validate_keyring_account(trimmed).is_ok()
        && !accounts.iter().any(|existing| existing == trimmed)
    {
        accounts.push(trimmed.to_owned());
    }
}

fn stop_xsim_sessions(
    paths: &ToolboxPaths,
    canon_data_dir: &Path,
    runner: &dyn UninstallCommandRunner,
    warnings: &mut Vec<String>,
) -> bool {
    let Some(xsim_bin) = resolve_managed_xsim_for_uninstall(paths, canon_data_dir) else {
        return false;
    };
    let contract = paths.xsim_env_contract();
    let mut envs: Vec<(&str, PathBuf)> = contract
        .as_env_pairs()
        .into_iter()
        .map(|(k, v)| (k, v.to_path_buf()))
        .collect();
    envs.push((ENV_XSIM_CONFIG_DIR, paths.xsim_config_dir()));
    let args = vec![
        String::from("simctl"),
        String::from("shutdown"),
        String::from("all"),
    ];
    match runner.run_command(&xsim_bin, &args, &envs, UNINSTALL_CMD_TIMEOUT_SECS) {
        Ok(output) if output.success => {}
        Ok(output) if output.timed_out => {
            warnings.push(String::from(
                "xsim simctl shutdown all timed out; continuing uninstall",
            ));
        }
        Ok(output) => {
            warnings.push(format!(
                "xsim simctl shutdown all exited with status {:?}; continuing uninstall",
                output.exit_code
            ));
        }
        Err(err) => {
            warnings.push(format!(
                "failed to run xsim simctl shutdown all: {err}; continuing uninstall"
            ));
        }
    }
    true
}

fn resolve_managed_xsim_for_uninstall(
    paths: &ToolboxPaths,
    canon_data_dir: &Path,
) -> Option<PathBuf> {
    let mut candidates = vec![
        paths.data_dir().join("tools/xsim/current/xsim"),
        paths.data_dir().join("tools/xsim/current/bin/xsim"),
    ];
    if let Ok(Some(active_bin)) = ComponentStore::new(paths)
        .active_executable_path(ComponentId::Xsim, &IsolatedSwiftlyProvider)
    {
        candidates.push(active_bin);
    }
    for candidate in candidates {
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if let Ok(canon_cand) = fs::canonicalize(&candidate)
            && canon_cand.starts_with(canon_data_dir)
        {
            return Some(candidate);
        }
    }
    None
}

fn remove_xsim_containers(
    runner: &dyn UninstallCommandRunner,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut removed = Vec::new();
    for engine in OCI_ENGINE_NAMES {
        let Some(engine_bin) = runner.find_executable(engine) else {
            continue;
        };
        let ps_args = vec![
            String::from("ps"),
            String::from("-aq"),
            String::from("--filter"),
            String::from("name=xsim-"),
        ];
        let ps_out =
            match runner.run_command(&engine_bin, &ps_args, &[], UNINSTALL_CMD_TIMEOUT_SECS) {
                Ok(out) if out.success => out,
                Ok(out) => {
                    warnings.push(format!(
                        "{engine} ps for xsim-* containers failed (exit {:?}); skipping",
                        out.exit_code
                    ));
                    continue;
                }
                Err(err) => {
                    warnings.push(format!(
                        "failed to query {engine} for xsim-* containers: {err}"
                    ));
                    continue;
                }
            };
        let ids = parse_container_ids(&ps_out.stdout);
        if ids.is_empty() {
            continue;
        }
        let mut rm_args = Vec::with_capacity(ids.len().saturating_add(2));
        rm_args.push(String::from("rm"));
        rm_args.push(String::from("-f"));
        rm_args.extend(ids.iter().cloned());
        match runner.run_command(&engine_bin, &rm_args, &[], UNINSTALL_CMD_TIMEOUT_SECS) {
            Ok(out) if out.success => {
                for id in ids {
                    if !removed.contains(&id) {
                        removed.push(id);
                    }
                }
            }
            Ok(out) => warnings.push(format!(
                "{engine} rm -f failed for xsim-* containers (exit {:?})",
                out.exit_code
            )),
            Err(err) => warnings.push(format!(
                "failed to remove {engine} xsim-* containers: {err}"
            )),
        }
    }
    removed
}

fn parse_container_ids(stdout: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in stdout.lines().take(UNINSTALL_CONTAINERS_MAX) {
        let trimmed = line.trim();
        if is_safe_oci_token(trimmed) && !ids.iter().any(|seen| seen == trimmed) {
            ids.push(trimmed.to_owned());
        }
    }
    ids
}

fn is_safe_oci_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && !token.starts_with('-')
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
}

fn purge_xsim_images(
    runner: &dyn UninstallCommandRunner,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut removed = Vec::new();
    for engine in OCI_ENGINE_NAMES {
        let Some(engine_bin) = runner.find_executable(engine) else {
            continue;
        };
        let list_args = vec![
            String::from("images"),
            String::from("--format"),
            String::from("{{.Repository}}\t{{.Tag}}\t{{.ID}}"),
        ];
        let list_out =
            match runner.run_command(&engine_bin, &list_args, &[], UNINSTALL_CMD_TIMEOUT_SECS) {
                Ok(out) if out.success => out,
                Ok(out) => {
                    warnings.push(format!(
                        "{engine} images query failed (exit {:?}); skipping image purge",
                        out.exit_code
                    ));
                    continue;
                }
                Err(err) => {
                    warnings.push(format!("failed to query {engine} images: {err}"));
                    continue;
                }
            };
        let refs = parse_xsim_runtime_images(&list_out.stdout);
        if refs.is_empty() {
            continue;
        }
        let mut rmi_args = Vec::with_capacity(refs.len().saturating_add(1));
        rmi_args.push(String::from("rmi"));
        rmi_args.extend(refs.iter().cloned());
        match runner.run_command(&engine_bin, &rmi_args, &[], UNINSTALL_CMD_TIMEOUT_SECS) {
            Ok(out) if out.success => {
                for image in refs {
                    if !removed.contains(&image) {
                        removed.push(image);
                    }
                }
            }
            Ok(out) => warnings.push(format!(
                "{engine} rmi failed for xsim-runtime images (exit {:?})",
                out.exit_code
            )),
            Err(err) => warnings.push(format!(
                "failed to remove {engine} xsim-runtime images: {err}"
            )),
        }
    }
    removed
}

fn parse_xsim_runtime_images(stdout: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for line in stdout.lines().take(UNINSTALL_IMAGES_MAX) {
        let mut parts = line.split('\t');
        let Some(repo) = parts.next().map(str::trim) else {
            continue;
        };
        let tag = parts.next().map_or("", str::trim);
        let id = parts.next().map_or("", str::trim);
        if !is_xsim_runtime_image_repo(repo) {
            continue;
        }
        let candidate = if !tag.is_empty() && tag != "<none>" {
            format!("{repo}:{tag}")
        } else {
            id.to_owned()
        };
        if is_safe_oci_token(&candidate) && !refs.contains(&candidate) {
            refs.push(candidate);
        }
    }
    refs
}

fn is_xsim_runtime_image_repo(repo: &str) -> bool {
    let normalized = repo.trim().to_ascii_lowercase();
    normalized == "ghcr.io/stackflip/xsim-runtime"
        || normalized.starts_with("ghcr.io/stackflip/xsim-runtime/")
        || normalized == "localhost/xsim-runtime"
        || normalized.starts_with("localhost/xsim-runtime/")
}

fn clean_keyring_entries(
    saved_accounts: &[String],
    keyring: Option<&dyn KeyringBackend>,
    warnings: &mut Vec<String>,
) -> KeyringCleanupOutcome {
    let Some(backend) = keyring else {
        return KeyringCleanupOutcome::default();
    };
    if !backend.availability().available {
        return KeyringCleanupOutcome::default();
    }
    let mut cleared_accounts = Vec::new();
    for account in saved_accounts {
        match backend.clear_session(account) {
            Ok(()) => cleared_accounts.push(account.clone()),
            Err(_) => warnings.push(format!(
                "could not clear OS keyring entry for Apple Account '{account}'"
            )),
        }
    }
    let cleared_service = if let Ok(done) = backend.clear_all_sessions() {
        done
    } else {
        warnings.push(String::from(
            "could not sweep OS keyring service entries for xtoolbox",
        ));
        false
    };
    KeyringCleanupOutcome {
        kept: false,
        cleared_accounts,
        cleared_service,
    }
}

fn clean_external_bin_symlinks(
    install_bin_dir: Option<&Path>,
    data_dir: &Path,
    canon_data_dir: &Path,
    user_home_guard: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let Some(bin_dir) = install_bin_dir.filter(|path| path.is_absolute()) else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    for name in EXTERNAL_BIN_SYMLINK_NAMES {
        let link = bin_dir.join(name);
        if is_inside_tool_owned_dirs(&link, user_home_guard) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&link) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Ok(raw_target) = fs::read_link(&link) else {
            continue;
        };
        let resolved = if raw_target.is_absolute() {
            raw_target
        } else {
            bin_dir.join(raw_target)
        };
        let points_into_data = resolved.starts_with(data_dir)
            || canonicalize_best_effort(&resolved).starts_with(canon_data_dir);
        if !points_into_data {
            continue;
        }
        match fs::remove_file(&link) {
            Ok(()) => removed.push(link),
            Err(err) => warnings.push(format!(
                "failed to remove external symlink '{}': {err}",
                link.display()
            )),
        }
    }
    removed
}

fn clean_desktop_entries(
    xdg_data_home: Option<&Path>,
    user_home_guard: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let data_root = if let Some(xdg) = xdg_data_home.filter(|path| path.is_absolute()) {
        xdg.to_path_buf()
    } else if let Some(home) = user_home_guard.filter(|path| path.is_absolute()) {
        home.join(".local/share")
    } else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    for rel in [DESKTOP_ENTRY_REL_PATH, DESKTOP_ICON_REL_PATH] {
        let candidate = data_root.join(rel);
        if candidate
            .components()
            .any(|component| matches!(component, Component::ParentDir))
            || is_inside_tool_owned_dirs(&candidate, user_home_guard)
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            continue;
        }
        match fs::remove_file(&candidate) {
            Ok(()) => removed.push(candidate),
            Err(err) => warnings.push(format!(
                "failed to remove desktop file '{}': {err}",
                candidate.display()
            )),
        }
    }
    removed
}

fn is_inside_tool_owned_dirs(path: &Path, user_home_guard: Option<&Path>) -> bool {
    let Some(home) = user_home_guard else {
        return false;
    };
    let xtool_dir = home.join(".config").join("xtool");
    let swiftpm_dir = home.join(".swiftpm");
    let c_path = canonicalize_best_effort(path);
    for tool_owned in [&xtool_dir, &swiftpm_dir] {
        let c_owned = canonicalize_best_effort(tool_owned);
        if path.starts_with(tool_owned) || c_path.starts_with(&c_owned) {
            return true;
        }
    }
    false
}

fn collect_implode_targets(paths: &ToolboxPaths) -> Vec<(Vec<RootKind>, PathBuf)> {
    let candidates = [
        (RootKind::Data, paths.data_dir()),
        (RootKind::Cache, paths.cache_dir()),
        (RootKind::Config, paths.config_dir()),
        (RootKind::State, paths.state_dir()),
    ];
    let mut unique: Vec<(Vec<RootKind>, PathBuf)> = Vec::with_capacity(candidates.len());
    for (kind, candidate) in candidates {
        let existing_idx = unique.iter().position(|(_, seen)| {
            seen == candidate
                || canonicalize_best_effort(seen) == canonicalize_best_effort(candidate)
        });
        if let Some(idx) = existing_idx {
            if let Some((kinds, _)) = unique.get_mut(idx) {
                kinds.push(kind);
            }
        } else {
            unique.push((vec![kind], candidate.to_path_buf()));
        }
    }
    unique
}

fn validate_implode_target(
    target: &Path,
    kinds: &[RootKind],
    user_home_guard: Option<&Path>,
) -> Result<(), CoreError> {
    if !target.is_absolute() {
        return Err(CoreError::ImplodeRefused {
            message: format!("refusing relative target path '{}'", target.display()),
        });
    }
    if target
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ImplodeRefused {
            message: format!("refusing traversal path '{}'", target.display()),
        });
    }
    let normal_segments = target
        .components()
        .filter(|component| matches!(component, Component::Normal(_)))
        .count();
    if normal_segments < 2 {
        return Err(CoreError::ImplodeRefused {
            message: format!("refusing shallow root path '{}'", target.display()),
        });
    }

    if let Some(home) = user_home_guard {
        guard_against_protected_paths(target, home)?;
    }
    validate_implode_ownership(target, kinds)
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix_parts = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        let Some(parent) = cursor.parent() else {
            break;
        };
        suffix_parts.push(name.to_os_string());
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut rebuilt = canon_parent;
            for part in suffix_parts.into_iter().rev() {
                rebuilt.push(part);
            }
            return rebuilt;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

fn guard_against_protected_paths(target: &Path, home: &Path) -> Result<(), CoreError> {
    let config_dir = home.join(".config");
    let local_dir = home.join(".local");
    let local_share_dir = local_dir.join("share");
    let local_state_dir = local_dir.join("state");
    let cache_dir = home.join(".cache");
    let xtool_dir = config_dir.join("xtool");
    let swiftpm_dir = home.join(".swiftpm");

    let protected = [
        home,
        config_dir.as_path(),
        local_dir.as_path(),
        local_share_dir.as_path(),
        local_state_dir.as_path(),
        cache_dir.as_path(),
        xtool_dir.as_path(),
        swiftpm_dir.as_path(),
    ];
    let c_target = canonicalize_best_effort(target);
    for prot in protected {
        if prot.starts_with(target) || target == prot {
            return Err(CoreError::ImplodeRefused {
                message: format!(
                    "target '{}' overlaps protected directory '{}'",
                    target.display(),
                    prot.display()
                ),
            });
        }
        let c_prot = canonicalize_best_effort(prot);
        if c_prot.starts_with(&c_target) || c_target == c_prot {
            return Err(CoreError::ImplodeRefused {
                message: format!(
                    "target '{}' resolves over protected directory '{}'",
                    target.display(),
                    prot.display()
                ),
            });
        }
    }

    for tool_owned in [&xtool_dir, &swiftpm_dir] {
        let c_owned = canonicalize_best_effort(tool_owned);
        if target.starts_with(tool_owned) || c_target.starts_with(&c_owned) {
            return Err(CoreError::ImplodeRefused {
                message: format!(
                    "target '{}' lies inside tool-owned directory '{}'",
                    target.display(),
                    tool_owned.display()
                ),
            });
        }
    }
    Ok(())
}

fn validate_implode_ownership(target: &Path, kinds: &[RootKind]) -> Result<(), CoreError> {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return Ok(());
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Ok(());
    }
    let entries = fs::read_dir(target)
        .map_err(|err| CoreError::io("inspect implode directory", target, &err))?;
    let mut seen: usize = 0;
    for entry_res in entries {
        seen = seen.saturating_add(1);
        if seen > IMPLODE_OWNERSHIP_SCAN_MAX {
            return Err(CoreError::ImplodeRefused {
                message: format!(
                    "target '{}' contains more than {IMPLODE_OWNERSHIP_SCAN_MAX} top-level entries",
                    target.display()
                ),
            });
        }
        let entry = entry_res.map_err(|err| CoreError::io("read implode entry", target, &err))?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(CoreError::ImplodeRefused {
                message: format!(
                    "target '{}' contains non-UTF-8 entry unrelated to xtoolbox",
                    target.display()
                ),
            });
        };
        if !is_allowed_root_entry(name, kinds) {
            return Err(CoreError::ImplodeRefused {
                message: format!(
                    "target '{}' contains non-toolbox entry '{name}'",
                    target.display()
                ),
            });
        }
    }
    Ok(())
}

fn is_allowed_root_entry(name: &str, kinds: &[RootKind]) -> bool {
    const DATA_ENTRIES: &[&str] = &[
        "bin",
        "current",
        "active.json",
        "previous.json",
        "versions",
        "tools",
        "apple",
        "apple-store",
        "runtimes",
        "sdk",
        "sdk-free",
        "darwin.artifactbundle",
        "sf-symbols",
        "fonts",
        ".install-complete.json",
    ];
    const CONFIG_ENTRIES: &[&str] = &[
        "completions",
        "config.toml",
        "desktop.toml",
        "env",
        "env.fish",
        "xsim",
        "sdk-mode.json",
    ];
    const CACHE_ENTRIES: &[&str] = &[
        "manifest.json",
        "manifest.json.minisig",
        "update-check.json",
        "downloads",
        "lldb-ios",
        "screenshots",
    ];
    const STATE_ENTRIES: &[&str] = &[
        "locks",
        "setup.json",
        "setup-state.json",
        "xsim",
        "logs",
        "rpc.sock",
        "hub",
    ];

    kinds.iter().any(|kind| match kind {
        RootKind::Data => DATA_ENTRIES.contains(&name),
        RootKind::Config => CONFIG_ENTRIES.contains(&name),
        RootKind::Cache => CACHE_ENTRIES.contains(&name),
        RootKind::State => STATE_ENTRIES.contains(&name),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetRemovalStatus {
    NotPresent,
    RemovedDirect,
    RemovedViaPodmanUnshare,
}

fn remove_validated_targets(
    targets: Vec<(Vec<RootKind>, PathBuf)>,
    user_home_guard: Option<&Path>,
    runner: &dyn UninstallCommandRunner,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), CoreError> {
    let mut removed_dirs = Vec::new();
    let mut podman_unshare_dirs = Vec::new();
    for (kinds, target) in targets {
        match remove_target_root_with_op(&target, &kinds, user_home_guard, runner, |path| {
            fs::remove_dir_all(path)
        })? {
            TargetRemovalStatus::NotPresent => {}
            TargetRemovalStatus::RemovedDirect => removed_dirs.push(target),
            TargetRemovalStatus::RemovedViaPodmanUnshare => {
                podman_unshare_dirs.push(target.clone());
                removed_dirs.push(target);
            }
        }
    }
    Ok((removed_dirs, podman_unshare_dirs))
}

fn remove_target_root_with_op<F>(
    target: &Path,
    kinds: &[RootKind],
    user_home_guard: Option<&Path>,
    runner: &dyn UninstallCommandRunner,
    remove_dir_op: F,
) -> Result<TargetRemovalStatus, CoreError>
where
    F: FnOnce(&Path) -> std::io::Result<()>,
{
    let meta = match fs::symlink_metadata(target) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(TargetRemovalStatus::NotPresent);
        }
        Err(err) => return Err(CoreError::io("stat uninstall root", target, &err)),
    };
    if meta.file_type().is_symlink() {
        fs::remove_file(target)
            .map_err(|err| CoreError::io("remove symlink root", target, &err))?;
        return Ok(TargetRemovalStatus::RemovedDirect);
    }
    if !meta.is_dir() {
        fs::remove_file(target).map_err(|err| CoreError::io("remove file root", target, &err))?;
        return Ok(TargetRemovalStatus::RemovedDirect);
    }
    match remove_dir_op(target) {
        Ok(()) => Ok(TargetRemovalStatus::RemovedDirect),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            remove_dir_via_podman_unshare(target, kinds, user_home_guard, runner, &err)
        }
        Err(err) => Err(CoreError::io("remove directory tree", target, &err)),
    }
}

fn remove_dir_via_podman_unshare(
    target: &Path,
    kinds: &[RootKind],
    user_home_guard: Option<&Path>,
    runner: &dyn UninstallCommandRunner,
    original_err: &std::io::Error,
) -> Result<TargetRemovalStatus, CoreError> {
    // Re-verify every safety invariant immediately before invoking podman unshare.
    validate_implode_target(target, kinds, user_home_guard)?;
    let meta = fs::symlink_metadata(target)
        .map_err(|err| CoreError::io("re-stat uninstall root", target, &err))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::ImplodeRefused {
            message: format!(
                "refusing podman unshare on non-directory or symlink '{}'",
                target.display()
            ),
        });
    }
    assert!(target.is_absolute());
    let target_str = path_to_utf8(target, "uninstall target")?;
    let Some(podman_bin) = runner.find_executable("podman") else {
        return Err(CoreError::io("remove directory tree", target, original_err));
    };
    let args = vec![
        String::from("unshare"),
        String::from("rm"),
        String::from("-rf"),
        String::from("--"),
        target_str.to_owned(),
    ];
    let output = runner.run_command(&podman_bin, &args, &[], UNINSTALL_UNSHARE_TIMEOUT_SECS)?;
    if !output.success {
        return Err(CoreError::Io {
            operation: "remove directory via podman unshare",
            path: target.to_path_buf(),
            message: format!(
                "podman unshare rm -rf failed (exit {:?}, timed_out={})",
                output.exit_code, output.timed_out
            ),
        });
    }
    if fs::symlink_metadata(target).is_ok() {
        return Err(CoreError::Io {
            operation: "remove directory via podman unshare",
            path: target.to_path_buf(),
            message: String::from("directory still present after podman unshare rm -rf"),
        });
    }
    Ok(TargetRemovalStatus::RemovedViaPodmanUnshare)
}

fn find_fence_bounds(lines: &[&str]) -> Option<(usize, usize)> {
    let start_idx = lines
        .iter()
        .position(|line| line.trim_end() == ENV_FENCE_START)?;
    let rel_end = lines
        .get(start_idx.saturating_add(1)..)?
        .iter()
        .position(|line| line.trim_end() == ENV_FENCE_END)?;
    Some((
        start_idx,
        start_idx.saturating_add(1).saturating_add(rel_end),
    ))
}

fn path_to_utf8<'a>(path: &'a Path, label: &str) -> Result<&'a str, CoreError> {
    path.to_str().ok_or_else(|| CoreError::ConfigInvalid {
        message: format!("{label} '{}' is not valid UTF-8", path.display()),
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::paths::EnvSnapshot;

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn posix_and_fish_snippets_escape_special_chars_and_are_idempotent() {
        let dir = TempDir::new().unwrap();
        let tricky = dir.path().join("xtool's \"[bin]\" \\ $HOME");
        fs::create_dir_all(&tricky).unwrap();

        let posix = render_posix_env_snippet(&tricky).unwrap();
        let fish = render_fish_env_snippet(&tricky).unwrap();
        assert!(fish.contains("\\\\"));
        assert!(fish.contains("\\'"));

        let snippet_path = dir.path().join("env");
        write_atomic(&snippet_path, posix.as_bytes()).unwrap();

        let script = format!(
            "PATH=/usr/bin; . '{p}'; . '{p}'; printf '%s' \"$PATH\"",
            p = snippet_path.display()
        );
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .output()
            .unwrap();
        assert!(out.status.success());
        let expected = format!("{}:/usr/bin", tricky.display());
        assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);

        let empty_script = format!(
            "unset PATH; . '{}'; printf '%s' \"$PATH\"",
            snippet_path.display()
        );
        let out_empty = Command::new("/bin/sh")
            .arg("-c")
            .arg(&empty_script)
            .output()
            .unwrap();
        assert!(out_empty.status.success());
        assert_eq!(
            String::from_utf8(out_empty.stdout).unwrap(),
            tricky.display().to_string()
        );
    }

    #[cfg(unix)]
    #[test]
    fn setup_env_and_bare_shims_are_idempotent() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let profile = dir.path().join(".zshrc");
        write_atomic(&profile, b"export EDITOR=vim\n").unwrap();

        let opts = EnvSetupOptions {
            refresh: false,
            profile_path: Some(profile.clone()),
            shell: Some(ShellKind::Posix),
        };
        let first = setup_env(&paths, &opts).unwrap();
        assert!(!first.shims_synced);
        assert!(first.snippets.posix_env.is_file());
        assert!(first.snippets.fish_env.is_file());

        let after_first = fs::read_to_string(&profile).unwrap();
        assert!(after_first.starts_with("export EDITOR=vim\n"));
        assert_eq!(after_first.matches(ENV_FENCE_START).count(), 1);

        let second = setup_env(&paths, &opts).unwrap();
        assert_eq!(second.updated_profile.as_deref(), Some(profile.as_path()));
        assert_eq!(fs::read_to_string(&profile).unwrap(), after_first);

        let on = set_bare_shims(&paths, true).unwrap();
        assert!(on.bare_shims);
        assert!(paths.shim_path("xtoolbox").is_symlink());
        assert!(paths.shim_path("xdev").is_symlink());
        assert!(paths.shim_path("xsim").is_symlink());
        assert!(paths.shim_path("xtool").is_symlink());
        assert!(paths.shim_path("swift").is_symlink());
        assert!(paths.shim_path("simctl").is_symlink());

        let refresh = setup_env(
            &paths,
            &EnvSetupOptions {
                refresh: true,
                ..EnvSetupOptions::default()
            },
        )
        .unwrap();
        assert!(refresh.shims_synced);
        assert!(refresh.bare_shims);

        let off = set_bare_shims(&paths, false).unwrap();
        assert!(!off.bare_shims);
        assert!(paths.shim_path("xtoolbox").is_symlink());
        assert!(paths.shim_path("xdev").is_symlink());
        assert!(paths.shim_path("xsim").is_symlink());
        assert!(!paths.shim_path("xtool").exists());
        assert!(!paths.shim_path("swift").exists());
        assert!(!paths.shim_path("simctl").exists());

        let mut cfg = ToolboxConfig::load(&paths).unwrap();
        cfg.xdev_shim = false;
        cfg.save(&paths).unwrap();
        let bare_again = set_bare_shims(&paths, true).unwrap();
        assert!(bare_again.bare_shims);
        assert!(!paths.shim_path("xdev").exists());
        assert!(paths.shim_path("xsim").is_symlink());
        assert!(paths.shim_path("xtool").is_symlink());
    }

    #[test]
    fn implode_refuses_unconfirmed_and_unsafe_paths_but_preserves_siblings() {
        let root = TempDir::new().unwrap();
        let fake_home = root.path().join("home");
        let xt_home = fake_home.join("xtoolbox-isolated");
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(xt_home),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let xtool_cfg = fake_home.join(".config/xtool/config.json");
        let swiftpm_state = fake_home.join(".swiftpm/configuration");
        write_atomic(&xtool_cfg, b"{\"team\":\"ABC\"}").unwrap();
        write_atomic(&swiftpm_state, b"ok").unwrap();
        write_atomic(&paths.data_dir().join("active.json"), b"{}").unwrap();
        write_atomic(&paths.cache_dir().join("update-check.json"), b"{}").unwrap();
        write_atomic(&paths.state_dir().join("setup.json"), b"{}").unwrap();

        let profile = fake_home.join(".profile");
        write_atomic(&profile, b"export LANG=C\n").unwrap();
        setup_env(
            &paths,
            &EnvSetupOptions {
                profile_path: Some(profile.clone()),
                ..EnvSetupOptions::default()
            },
        )
        .unwrap();

        assert!(matches!(
            implode(&paths, &ImplodeOptions::default()),
            Err(CoreError::ImplodeRefused { .. })
        ));

        let unsafe_paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(fake_home.clone()),
            xtoolbox_config_dir: Some(fake_home.join(".config")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        assert!(matches!(
            implode(
                &unsafe_paths,
                &ImplodeOptions {
                    confirmed: true,
                    user_home_guard: Some(fake_home.clone()),
                    profile_paths: Vec::new(),
                    ..ImplodeOptions::default()
                }
            ),
            Err(CoreError::ImplodeRefused { .. })
        ));

        let outcome = implode(
            &paths,
            &ImplodeOptions {
                confirmed: true,
                user_home_guard: Some(fake_home),
                profile_paths: vec![profile.clone()],
                ..ImplodeOptions::default()
            },
        )
        .unwrap();
        assert_eq!(outcome.removed_dirs.len(), 4);
        assert_eq!(outcome.cleaned_profiles, vec![profile.clone()]);
        assert!(!paths.data_dir().exists());
        assert!(!paths.config_dir().exists());
        assert_eq!(fs::read_to_string(&profile).unwrap(), "export LANG=C\n");
        assert_eq!(
            fs::read_to_string(&xtool_cfg).unwrap(),
            "{\"team\":\"ABC\"}"
        );
        assert_eq!(fs::read_to_string(&swiftpm_state).unwrap(), "ok");
    }

    #[test]
    fn malformed_fences_are_refused_without_mutating_profile() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let unclosed = dir.path().join(".zshrc");
        let original_unclosed = format!("export PATH=/usr/bin\n{ENV_FENCE_START}\nexport FOO=1\n");
        write_atomic(&unclosed, original_unclosed.as_bytes()).unwrap();
        let err = setup_env(
            &paths,
            &EnvSetupOptions {
                profile_path: Some(unclosed.clone()),
                shell: Some(ShellKind::Posix),
                ..EnvSetupOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::ConfigInvalid { .. }));
        assert_eq!(fs::read_to_string(&unclosed).unwrap(), original_unclosed);

        let block = render_profile_block(&paths, ShellKind::Posix).unwrap();
        let dup_body = format!("{block}\n{block}");
        assert!(matches!(
            upsert_fenced_block_checked(&dup_body, &block),
            Err(CoreError::ConfigInvalid { .. })
        ));
        assert!(matches!(
            strip_fenced_block_checked(&dup_body),
            Err(CoreError::ConfigInvalid { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn implode_refuses_xdg_parents_symlinks_and_unknown_files() {
        let root = TempDir::new().unwrap();
        let real_home = root.path().join("real-home");
        let sym_home = root.path().join("sym-home");
        fs::create_dir_all(real_home.join(".config")).unwrap();
        std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();

        let bad_cfg_paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(root.path().join("xt")),
            xtoolbox_config_dir: Some(real_home.join(".config")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let err_xdg = implode(
            &bad_cfg_paths,
            &ImplodeOptions {
                confirmed: true,
                user_home_guard: Some(sym_home.clone()),
                profile_paths: Vec::new(),
                ..ImplodeOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err_xdg, CoreError::ImplodeRefused { .. }));

        let xt_paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(root.path().join("xt-owned")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let user_file = xt_paths.data_dir().join("my_project.txt");
        write_atomic(&user_file, b"keep me").unwrap();
        let err_unknown = implode(
            &xt_paths,
            &ImplodeOptions {
                confirmed: true,
                user_home_guard: Some(sym_home),
                profile_paths: Vec::new(),
                ..ImplodeOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err_unknown, CoreError::ImplodeRefused { .. }));
        assert!(user_file.exists());
    }

    #[derive(Debug, Default)]
    struct RecordedCall {
        program: PathBuf,
        args: Vec<String>,
        envs: Vec<(String, PathBuf)>,
    }

    #[derive(Debug, Default)]
    struct MockRunner {
        engines: Vec<(String, PathBuf)>,
        calls: std::sync::Mutex<Vec<RecordedCall>>,
        podman_ps: String,
        docker_ps: String,
        podman_images: String,
        docker_images: String,
        fail_docker_ps: bool,
        remove_on_unshare: bool,
    }

    impl MockRunner {
        fn recorded_calls(&self) -> Vec<RecordedCall> {
            let guard = self.calls.lock().unwrap();
            guard
                .iter()
                .map(|c| RecordedCall {
                    program: c.program.clone(),
                    args: c.args.clone(),
                    envs: c.envs.clone(),
                })
                .collect()
        }
    }

    impl UninstallCommandRunner for MockRunner {
        fn find_executable(&self, name: &str) -> Option<PathBuf> {
            self.engines
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, p)| p.clone())
        }

        fn run_command(
            &self,
            program: &Path,
            args: &[String],
            envs: &[(&str, PathBuf)],
            _timeout_secs: u64,
        ) -> Result<UninstallCommandOutput, CoreError> {
            self.calls.lock().unwrap().push(RecordedCall {
                program: program.to_path_buf(),
                args: args.to_vec(),
                envs: envs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), v.clone()))
                    .collect(),
            });
            let name = program
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let first = args.first().map_or_default(String::as_str);
            if name == "podman" && first == "unshare" {
                if self.remove_on_unshare
                    && let Some(target) = args.last()
                    && let Err(_err) = fs::remove_dir_all(target)
                {}
                return Ok(UninstallCommandOutput {
                    success: true,
                    exit_code: Some(0),
                    ..UninstallCommandOutput::default()
                });
            }
            if first == "ps" {
                if name == "docker" && self.fail_docker_ps {
                    return Ok(UninstallCommandOutput {
                        success: false,
                        exit_code: Some(1),
                        stderr: String::from("Cannot connect to the Docker daemon"),
                        ..UninstallCommandOutput::default()
                    });
                }
                let stdout = if name == "podman" {
                    self.podman_ps.clone()
                } else {
                    self.docker_ps.clone()
                };
                return Ok(UninstallCommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout,
                    ..UninstallCommandOutput::default()
                });
            }
            if first == "images" {
                let stdout = if name == "podman" {
                    self.podman_images.clone()
                } else {
                    self.docker_images.clone()
                };
                return Ok(UninstallCommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout,
                    ..UninstallCommandOutput::default()
                });
            }
            Ok(UninstallCommandOutput {
                success: true,
                exit_code: Some(0),
                ..UninstallCommandOutput::default()
            })
        }
    }

    #[derive(Debug)]
    struct MockKeyring {
        available: bool,
        cleared_accounts: std::sync::Mutex<Vec<String>>,
        cleared_all: std::sync::Mutex<bool>,
    }

    impl MockKeyring {
        fn new(available: bool) -> Self {
            Self {
                available,
                cleared_accounts: std::sync::Mutex::new(Vec::new()),
                cleared_all: std::sync::Mutex::new(false),
            }
        }
    }

    impl KeyringBackend for MockKeyring {
        fn availability(&self) -> crate::apple_auth::KeyringAvailability {
            crate::apple_auth::KeyringAvailability {
                available: self.available,
                backend: if self.available { "mock" } else { "none" },
                reason: String::from("mock keyring"),
            }
        }

        fn store_session(
            &self,
            _account: &str,
            _cookies: &crate::apple_auth::AppleSessionCookies,
        ) -> Result<(), CoreError> {
            Ok(())
        }

        fn load_session(
            &self,
            _account: &str,
        ) -> Result<Option<crate::apple_auth::AppleSessionCookies>, CoreError> {
            Ok(None)
        }

        fn clear_session(&self, account: &str) -> Result<(), CoreError> {
            self.cleared_accounts
                .lock()
                .unwrap()
                .push(account.to_owned());
            Ok(())
        }

        fn clear_all_sessions(&self) -> Result<bool, CoreError> {
            *self.cleared_all.lock().unwrap() = true;
            Ok(true)
        }
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_auto_detects_default_profiles_and_skips_symlinks() {
        let root = TempDir::new().unwrap();
        let fake_home = root.path().join("home");
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(fake_home.join("xt")),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let posix_block = render_profile_block(&paths, ShellKind::Posix).unwrap();
        let fish_block = render_profile_block(&paths, ShellKind::Fish).unwrap();

        for rel in [".bashrc", ".zshrc", ".bash_profile", ".profile"] {
            write_atomic(
                &fake_home.join(rel),
                format!("export KEEP=1\n\n{posix_block}").as_bytes(),
            )
            .unwrap();
        }
        write_atomic(
            &fake_home.join(".config/fish/config.fish"),
            format!("set -gx KEEP 1\n\n{fish_block}").as_bytes(),
        )
        .unwrap();

        // Replace .zshrc with a symlink to ensure auto-detection skips symlinked dotfiles.
        let external_zshrc = root.path().join("dotfiles-zshrc");
        write_atomic(
            &external_zshrc,
            format!("export SYM=1\n\n{posix_block}").as_bytes(),
        )
        .unwrap();
        fs::remove_file(fake_home.join(".zshrc")).unwrap();
        std::os::unix::fs::symlink(&external_zshrc, fake_home.join(".zshrc")).unwrap();

        let runner = MockRunner::default();
        let outcome = uninstall_with_hooks(
            &paths,
            &UninstallOptions {
                confirmed: true,
                user_home_guard: Some(fake_home.clone()),
                ..UninstallOptions::default()
            },
            &runner,
            None,
        )
        .unwrap();

        assert_eq!(outcome.cleaned_profiles.len(), 4);
        assert!(!outcome.cleaned_profiles.contains(&fake_home.join(".zshrc")));
        assert!(
            fs::read_to_string(&external_zshrc)
                .unwrap()
                .contains(ENV_FENCE_START)
        );
        assert_eq!(
            fs::read_to_string(fake_home.join(".bashrc")).unwrap(),
            "export KEEP=1\n"
        );
        assert_eq!(
            fs::read_to_string(fake_home.join(".config/fish/config.fish")).unwrap(),
            "set -gx KEEP 1\n"
        );
    }

    #[cfg(unix)]
    fn seed_full_allowlisted_layout(paths: &ToolboxPaths) -> PathBuf {
        let xsim_bin = paths.data_dir().join("tools/xsim/current/xsim");
        write_atomic(&xsim_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        write_atomic(&paths.data_dir().join("active.json"), b"{}").unwrap();
        write_atomic(&paths.data_dir().join("previous.json"), b"{}").unwrap();
        write_atomic(&paths.data_dir().join(".install-complete.json"), b"{}").unwrap();
        for dir_name in [
            "bin",
            "versions",
            "apple",
            "apple-store",
            "runtimes",
            "sdk",
            "sdk-free",
            "darwin.artifactbundle",
            "sf-symbols",
            "fonts",
        ] {
            fs::create_dir_all(paths.data_dir().join(dir_name)).unwrap();
        }
        write_atomic(
            &paths.config_dir().join("desktop.toml"),
            b"apple_account = \"dev@example.com\"\n",
        )
        .unwrap();
        write_atomic(&paths.config_dir().join("sdk-mode.json"), b"{}").unwrap();
        fs::create_dir_all(paths.xsim_config_dir()).unwrap();
        fs::create_dir_all(paths.cache_dir().join("lldb-ios")).unwrap();
        fs::create_dir_all(paths.cache_dir().join("screenshots")).unwrap();
        write_atomic(&paths.state_dir().join("rpc.sock"), b"").unwrap();
        fs::create_dir_all(paths.state_dir().join("hub")).unwrap();
        fs::create_dir_all(paths.state_dir().join("xsim")).unwrap();
        xsim_bin
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_stops_xsim_cleans_containers_images_keyring_desktop_and_symlinks() {
        let root = TempDir::new().unwrap();
        let fake_home = root.path().join("home");
        let xdg_data = root.path().join("xdg-data");
        let ext_bin = root.path().join("usr-local-bin");
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(fake_home.join("xt")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        let xsim_bin = seed_full_allowlisted_layout(&paths);

        let desktop_file = xdg_data.join(DESKTOP_ENTRY_REL_PATH);
        let icon_file = xdg_data.join(DESKTOP_ICON_REL_PATH);
        write_atomic(&desktop_file, b"[Desktop Entry]\n").unwrap();
        write_atomic(&icon_file, b"<svg/>\n").unwrap();

        fs::create_dir_all(&ext_bin).unwrap();
        let ext_xtoolbox = ext_bin.join("xtoolbox");
        std::os::unix::fs::symlink(paths.bin_dir().join("xtoolbox"), &ext_xtoolbox).unwrap();
        let ext_xsim_outside = ext_bin.join("xsim");
        let outside_bin = root.path().join("outside-xsim");
        write_atomic(&outside_bin, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside_bin, &ext_xsim_outside).unwrap();
        let ext_xdev_regular = ext_bin.join("xdev");
        write_atomic(&ext_xdev_regular, b"regular-keep").unwrap();

        let xtool_cfg = fake_home.join(".config/xtool/auth.json");
        let swiftpm_file = fake_home.join(".swiftpm/state");
        write_atomic(&xtool_cfg, b"keep").unwrap();
        write_atomic(&swiftpm_file, b"keep").unwrap();

        let runner = MockRunner {
            engines: vec![
                (String::from("podman"), PathBuf::from("/usr/bin/podman")),
                (String::from("docker"), PathBuf::from("/usr/bin/docker")),
            ],
            podman_ps: String::from("abc123\ndef456\n"),
            podman_images: String::from(
                "ghcr.io/stackflip/xsim-runtime\tv1.0\timg1\n\
                 localhost/xsim-runtime\tdev\timg2\n\
                 localhost/xsim-runtime-other\tdev\timg3\n\
                 docker.io/library/ubuntu\tlatest\timg4\n",
            ),
            fail_docker_ps: true,
            ..MockRunner::default()
        };
        let keyring = MockKeyring::new(true);
        let outcome = uninstall_with_hooks(
            &paths,
            &UninstallOptions {
                confirmed: true,
                user_home_guard: Some(fake_home),
                purge_images: true,
                xdg_data_home: Some(xdg_data),
                install_bin_dir: Some(ext_bin),
                ..UninstallOptions::default()
            },
            &runner,
            Some(&keyring),
        )
        .unwrap();

        assert_full_uninstall_outcome(
            &outcome,
            &runner,
            &xsim_bin,
            &desktop_file,
            &icon_file,
            &ext_xtoolbox,
        );
        assert!(fs::symlink_metadata(&ext_xsim_outside).is_ok());
        assert!(ext_xdev_regular.is_file());
        assert!(xtool_cfg.is_file());
        assert!(swiftpm_file.is_file());
    }

    #[cfg(unix)]
    fn assert_full_uninstall_outcome(
        outcome: &UninstallOutcome,
        runner: &MockRunner,
        xsim_bin: &Path,
        desktop_file: &Path,
        icon_file: &Path,
        ext_xtoolbox: &Path,
    ) {
        assert!(outcome.xsim_shutdown_attempted);
        assert_eq!(outcome.removed_containers, vec!["abc123", "def456"]);
        assert_eq!(outcome.removed_container_count, 2);
        assert!(outcome.purge_images_requested);
        assert_eq!(
            outcome.removed_images,
            vec![
                "ghcr.io/stackflip/xsim-runtime:v1.0",
                "localhost/xsim-runtime:dev"
            ]
        );
        assert!(!outcome.keyring.kept);
        assert_eq!(outcome.keyring.cleared_accounts, vec!["dev@example.com"]);
        assert!(outcome.keyring.cleared_service);
        assert_eq!(
            outcome.removed_desktop_files,
            vec![desktop_file.to_path_buf(), icon_file.to_path_buf()]
        );
        assert_eq!(
            outcome.removed_external_symlinks,
            vec![ext_xtoolbox.to_path_buf()]
        );
        assert!(!desktop_file.exists());
        assert!(!icon_file.exists());
        assert!(fs::symlink_metadata(ext_xtoolbox).is_err());
        assert_eq!(outcome.removed_dirs.len(), 4);
        assert_ne!(outcome.warnings, [] as [String; 0]);
        let calls = runner.recorded_calls();
        assert!(
            calls
                .iter()
                .any(|c| c.program == xsim_bin && c.args == ["simctl", "shutdown", "all"])
        );
        assert!(calls.iter().any(|c| {
            c.program == Path::new("/usr/bin/podman") && c.args == ["rm", "-f", "abc123", "def456"]
        }));
    }

    #[test]
    fn uninstall_defaults_preserve_images_and_keep_keyring_skips_keyring_clear() {
        let root = TempDir::new().unwrap();
        let fake_home = root.path().join("home");
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(fake_home.join("xt")),
            ..EnvSnapshot::default()
        })
        .unwrap();
        write_atomic(
            &paths.config_dir().join("desktop.toml"),
            b"apple_account = \"keep@example.com\"\n",
        )
        .unwrap();

        let runner = MockRunner {
            engines: vec![(String::from("podman"), PathBuf::from("/usr/bin/podman"))],
            podman_images: String::from("ghcr.io/stackflip/xsim-runtime\tv1\timg1\n"),
            ..MockRunner::default()
        };
        let keyring = MockKeyring::new(true);

        let outcome = uninstall_with_hooks(
            &paths,
            &UninstallOptions {
                confirmed: true,
                user_home_guard: Some(fake_home),
                purge_images: false,
                keep_keyring: true,
                ..UninstallOptions::default()
            },
            &runner,
            Some(&keyring),
        )
        .unwrap();

        assert!(!outcome.purge_images_requested);
        assert_eq!(outcome.removed_images, [] as [String; 0]);
        assert!(outcome.keyring.kept);
        assert_eq!(outcome.keyring.cleared_accounts, [] as [String; 0]);
        assert!(!outcome.keyring.cleared_service);
        assert!(keyring.cleared_accounts.lock().unwrap().is_empty());
        assert!(!*keyring.cleared_all.lock().unwrap());
        assert!(
            !runner
                .recorded_calls()
                .iter()
                .any(|c| { matches!(c.args.first().map(String::as_str), Some("images" | "rmi")) })
        );
    }

    #[cfg(unix)]
    #[test]
    fn podman_unshare_fallback_removes_validated_dir() {
        let root = TempDir::new().unwrap();
        let fake_home = root.path().join("home");
        let state_dir = fake_home.join("xt/state");
        fs::create_dir_all(state_dir.join("xsim")).unwrap();

        let runner = MockRunner {
            engines: vec![(String::from("podman"), PathBuf::from("/usr/bin/podman"))],
            remove_on_unshare: true,
            ..MockRunner::default()
        };
        let status = remove_target_root_with_op(
            &state_dir,
            &[RootKind::State],
            Some(&fake_home),
            &runner,
            |_| Err(std::io::Error::from(ErrorKind::PermissionDenied)),
        )
        .unwrap();
        assert_eq!(status, TargetRemovalStatus::RemovedViaPodmanUnshare);
        assert!(!state_dir.exists());
        let calls = runner.recorded_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, Path::new("/usr/bin/podman"));
        assert_eq!(
            calls[0].args,
            vec!["unshare", "rm", "-rf", "--", state_dir.to_str().unwrap()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn podman_unshare_never_runs_on_protected_unknown_or_symlink_targets() {
        let root = TempDir::new().unwrap();
        let fake_home = root.path().join("home");
        let xt_root = fake_home.join("xt");
        fs::create_dir_all(fake_home.join(".config/xtool")).unwrap();
        fs::create_dir_all(fake_home.join(".swiftpm")).unwrap();
        fs::create_dir_all(fake_home.join(".local/share")).unwrap();
        let unknown_dir = xt_root.join("data-unknown");
        write_atomic(&unknown_dir.join("user-notes.txt"), b"important").unwrap();
        let real_target = root.path().join("real-target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_target = xt_root.join("sym-state");
        std::os::unix::fs::symlink(&real_target, &sym_target).unwrap();

        let guard_runner = MockRunner {
            engines: vec![(String::from("podman"), PathBuf::from("/usr/bin/podman"))],
            remove_on_unshare: true,
            ..MockRunner::default()
        };
        let unsafe_cases = [
            (fake_home.clone(), RootKind::Data),
            (fake_home.join(".config/xtool"), RootKind::Config),
            (fake_home.join(".swiftpm"), RootKind::Data),
            (fake_home.join(".config"), RootKind::Config),
            (fake_home.join(".local/share"), RootKind::Data),
            (unknown_dir.clone(), RootKind::Data),
            (PathBuf::from("relative/xtoolbox"), RootKind::State),
            (PathBuf::from("/tmp"), RootKind::State),
            (sym_target.clone(), RootKind::State),
        ];
        for (bad_target, kind) in unsafe_cases {
            let err = remove_dir_via_podman_unshare(
                &bad_target,
                &[kind],
                Some(&fake_home),
                &guard_runner,
                &std::io::Error::from(ErrorKind::PermissionDenied),
            )
            .unwrap_err();
            assert!(
                matches!(err, CoreError::ImplodeRefused { .. }),
                "{bad_target:?}"
            );
        }

        let sym_status = remove_target_root_with_op(
            &sym_target,
            &[RootKind::State],
            Some(&fake_home),
            &guard_runner,
            |_| Err(std::io::Error::from(ErrorKind::PermissionDenied)),
        )
        .unwrap();
        assert_eq!(sym_status, TargetRemovalStatus::RemovedDirect);
        assert!(real_target.is_dir());
        assert!(guard_runner.recorded_calls().is_empty());
        assert!(unknown_dir.join("user-notes.txt").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_refuses_symlinked_xsim_and_rejects_flag_like_oci_tokens() {
        let root = TempDir::new().unwrap();
        let fake_home = root.path().join("home");
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(fake_home.join("xt")),
            ..EnvSnapshot::default()
        })
        .unwrap();

        // Symlinked xsim binary under DATA/tools/xsim/current/xsim must never be executed.
        let outside = root.path().join("evil-xsim");
        write_atomic(&outside, b"#!/bin/sh\nexit 0\n").unwrap();
        let xsim_link = paths.data_dir().join("tools/xsim/current/xsim");
        fs::create_dir_all(xsim_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &xsim_link).unwrap();

        let runner = MockRunner {
            engines: vec![(String::from("podman"), PathBuf::from("/usr/bin/podman"))],
            podman_ps: String::from("-rf\n--all\nvalid_id_1\nvalid;bad\n"),
            ..MockRunner::default()
        };
        let outcome = uninstall_with_hooks(
            &paths,
            &UninstallOptions {
                confirmed: true,
                user_home_guard: Some(fake_home),
                ..UninstallOptions::default()
            },
            &runner,
            None,
        )
        .unwrap();

        assert!(!outcome.xsim_shutdown_attempted);
        assert_eq!(outcome.removed_containers, vec!["valid_id_1"]);
        assert_eq!(outcome.removed_container_count, 1);
        assert!(
            !runner
                .recorded_calls()
                .iter()
                .any(|c| c.program == xsim_link || c.program == outside)
        );
    }
}
