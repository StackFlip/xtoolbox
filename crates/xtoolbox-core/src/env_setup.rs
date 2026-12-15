//! Shell environment snippets, optional bare `Shim` toggling, and safe `implode`
//! (ADR-001 & ADR-002).

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::atomic::{read_bounded, write_atomic};
use crate::config::ToolboxConfig;
use crate::paths::ToolboxPaths;
use crate::store::ComponentStore;

/// Opening fence line for managed shell profile blocks.
pub const ENV_FENCE_START: &str = "# >>> xtoolbox env >>>";

/// Closing fence line for managed shell profile blocks.
pub const ENV_FENCE_END: &str = "# <<< xtoolbox env <<<";

/// Maximum shell profile size read into memory (1 MiB).
pub const PROFILE_BYTES_MAX: u64 = 1_048_576;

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

/// Options controlling [`implode`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImplodeOptions {
    /// Must be `true` or [`implode`] refuses to delete any directories.
    pub confirmed: bool,
    /// Explicit user home directory guard (protects `$HOME`, `.config/xtool`, `.swiftpm`).
    pub user_home_guard: Option<PathBuf>,
    /// Explicit shell profile files from which `# >>> xtoolbox env >>>` blocks are stripped.
    pub profile_paths: Vec<PathBuf>,
}

/// Summary of directories and profile blocks removed by [`implode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImplodeOutcome {
    /// `xtoolbox`-owned root directories deleted.
    pub removed_dirs: Vec<PathBuf>,
    /// Shell profile files from which fenced `xtoolbox` blocks were removed.
    pub cleaned_profiles: Vec<PathBuf>,
}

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
        sync_store_shims(paths, config.bare_shims)?;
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

    sync_store_shims(paths, enabled)?;
    let snippets = write_env_snippets(paths)?;

    Ok(EnvShimOutcome {
        bare_shims: enabled,
        bin_dir: paths.bin_dir(),
        snippets,
    })
}

/// Removes `xtoolbox`-owned `DATA`, `CACHE`, `CONFIG`, and `STATE` directories safely.
///
/// Refuses without `options.confirmed == true` or if any target path resolves to
/// `/`, `$HOME`, `$HOME/.config/xtool`, or `$HOME/.swiftpm` (or an ancestor thereof).
///
/// # Errors
///
/// Returns [`CoreError::ImplodeRefused`] on unconfirmed or unsafe targets, or
/// [`CoreError::Io`] / [`CoreError::FileTooLarge`] on profile/filesystem failure.
pub fn implode(
    paths: &ToolboxPaths,
    options: &ImplodeOptions,
) -> Result<ImplodeOutcome, CoreError> {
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

    let cleaned_profiles = clean_profile_files(&options.profile_paths)?;
    let mut removed_dirs = Vec::new();
    for (_, target) in targets {
        if remove_target_root(&target)? {
            removed_dirs.push(target);
        }
    }

    Ok(ImplodeOutcome {
        removed_dirs,
        cleaned_profiles,
    })
}

fn sync_store_shims(paths: &ToolboxPaths, bare_shims: bool) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        ComponentStore::new(paths).sync_shims(bare_shims)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (paths, bare_shims);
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
        ".install-complete.json",
    ];
    const CONFIG_ENTRIES: &[&str] = &[
        "completions",
        "config.toml",
        "desktop.toml",
        "env",
        "env.fish",
    ];
    const CACHE_ENTRIES: &[&str] = &[
        "manifest.json",
        "manifest.json.minisig",
        "update-check.json",
        "downloads",
    ];
    const STATE_ENTRIES: &[&str] = &["locks", "setup.json", "setup-state.json", "xsim", "logs"];

    kinds.iter().any(|kind| match kind {
        RootKind::Data => DATA_ENTRIES.contains(&name),
        RootKind::Config => CONFIG_ENTRIES.contains(&name),
        RootKind::Cache => CACHE_ENTRIES.contains(&name),
        RootKind::State => STATE_ENTRIES.contains(&name),
    })
}

fn remove_target_root(target: &Path) -> Result<bool, CoreError> {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() {
        fs::remove_file(target)
            .map_err(|err| CoreError::io("remove symlink root", target, &err))?;
    } else if meta.is_dir() {
        fs::remove_dir_all(target)
            .map_err(|err| CoreError::io("remove directory tree", target, &err))?;
    } else {
        fs::remove_file(target).map_err(|err| CoreError::io("remove file root", target, &err))?;
    }
    Ok(true)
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
    use std::process::Command;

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
            },
        )
        .unwrap_err();
        assert!(matches!(err_unknown, CoreError::ImplodeRefused { .. }));
        assert!(user_file.exists());
    }
}
