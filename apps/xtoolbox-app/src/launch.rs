//! Boundary-isolated CLI flag parsing and sandboxed `XTOOLBOX_HOME` resolution.

use std::env;
use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};

use xtoolbox_core::CoreError;
use xtoolbox_core::paths::{EnvSnapshot, ToolboxPaths};

/// Product name shared by the window and desktop entry.
pub const DISPLAY_NAME: &str = "xtoolbox";

/// Default Wayland/desktop application identifier when `GPUI_APP_ID` is unset.
pub const DEFAULT_APP_ID: &str = "dev.stackflip.xtoolbox";

/// Wayland/desktop `app_id` used by `--float` so floating WM rules (such as `^float\.`) match.
pub const FLOATING_APP_ID: &str = "float.xtoolbox";

/// Requested CLI execution mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// Launch the interactive desktop GUI.
    #[default]
    Gui,
    /// Probe local daemon connectivity and exit without opening a window.
    DryRun,
    /// Print CLI usage and exit cleanly.
    Help,
    /// Print the desktop version and exit cleanly.
    Version,
}

/// Requested typography & icon preset passed via CLI flags.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TypographyPreset {
    /// Bundled Linux open-source stack (`Inter` + `Geist Mono` + Phosphor MIT).
    #[default]
    Bundled,
    /// Opt-in local Apple dev/test preview (`--sf`).
    AppleSf,
}

impl TypographyPreset {
    /// Returns `true` when Apple `SF Pro` / `SF Mono` / local SF Symbols were requested.
    #[must_use]
    pub const fn is_apple_sf(self) -> bool {
        matches!(self, Self::AppleSf)
    }
}

/// Initial Setup Assistant vs. Workspace launch routing requested via CLI flags.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum EntryMode {
    /// Auto-route from `<CONFIG>/desktop.toml` (`setup_dismissed`) and `STATE/setup.json`.
    #[default]
    Auto,
    /// Always open the Setup Assistant at the Welcome Greeting (`--setup`).
    ForceSetup,
    /// Installer hand-off (`--from-installer`): resume at the earliest incomplete step.
    FromInstaller,
}

/// Parsed command-line options for `xtoolbox-app`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LaunchFlags {
    /// Selected execution mode.
    pub mode: LaunchMode,
    /// Initial Setup Assistant vs. Workspace routing flag.
    pub entry_mode: EntryMode,
    /// Optional explicit `XTOOLBOX_HOME` override (`--home <abs-path>`).
    pub home_override: Option<PathBuf>,
    /// Optional explicit `STATE/rpc.sock` override (`--socket <path>`).
    pub socket_override: Option<PathBuf>,
    /// Requested typography & icon preset (`--sf` opts into local Apple SF stack).
    pub typography_preset: TypographyPreset,
    /// Optional explicit UI font family override (`--ui-font <family>`).
    pub ui_font_override: Option<String>,
    /// Optional explicit monospace font family override (`--mono-font <family>`).
    pub mono_font_override: Option<String>,
    /// Optional explicit font directory override (`--font-dir <dir>`).
    pub font_dir_override: Option<PathBuf>,
    /// Optional explicit SF Symbols SVG directory override (`--sf-symbols <dir>`).
    pub icon_svg_dir_override: Option<PathBuf>,
    /// Emit machine-readable JSON during `--dry-run`.
    pub json: bool,
    /// Create and isolate inside a fresh per-run `0o700` sandbox directory.
    pub sandbox: bool,
    /// Request a floating `app_id` (`float.xtoolbox` unless `GPUI_APP_ID` already starts with `float.`).
    pub float_window: bool,
}

/// Process-environment inputs captured once at the binary entry point.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LaunchEnv {
    /// Core `xtoolbox` directory environment snapshot.
    pub env_snapshot: EnvSnapshot,
    /// Optional desktop `app_id` override (`GPUI_APP_ID`).
    pub gpui_app_id: Option<String>,
    /// Opt into dev/test Apple SF typography and local SVG search (`XTOOLBOX_DEV_SF`).
    pub dev_sf: bool,
    /// Optional runtime UI font family override (`XTOOLBOX_UI_FONT`).
    pub ui_font_override: Option<String>,
    /// Optional runtime monospace font family override (`XTOOLBOX_MONO_FONT`).
    pub mono_font_override: Option<String>,
    /// Optional `XTOOLBOX_FONT_DIR` override.
    pub font_dir: Option<PathBuf>,
    /// Optional runtime SVG icon directory override (`XTOOLBOX_ICON_SVG_DIR`).
    pub icon_svg_dir: Option<PathBuf>,
    /// Optional `XDG_RUNTIME_DIR` used as the parent for `--sandbox`.
    pub xdg_runtime_dir: Option<PathBuf>,
    /// Current executable path for sibling binary / fonts discovery.
    pub current_exe: Option<PathBuf>,
}

fn non_empty_trimmed(raw: Result<String, env::VarError>) -> Option<String> {
    raw.ok()
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
}

fn non_empty_path(raw: Option<std::ffi::OsString>) -> Option<PathBuf> {
    raw.map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

fn parse_bool_flag(raw: Result<String, env::VarError>) -> bool {
    matches!(
        non_empty_trimmed(raw)
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes")
    )
}

impl LaunchEnv {
    /// Captures process globals once at the CLI entry boundary.
    #[expect(
        clippy::disallowed_methods,
        reason = "single boundary seam capturing GUI app ID, font/icon overrides, runtime dir, and current_exe"
    )]
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            env_snapshot: EnvSnapshot::from_process(),
            gpui_app_id: non_empty_trimmed(env::var("GPUI_APP_ID")),
            dev_sf: parse_bool_flag(env::var("XTOOLBOX_DEV_SF")),
            ui_font_override: non_empty_trimmed(env::var("XTOOLBOX_UI_FONT")),
            mono_font_override: non_empty_trimmed(env::var("XTOOLBOX_MONO_FONT")),
            font_dir: non_empty_path(env::var_os("XTOOLBOX_FONT_DIR")),
            icon_svg_dir: non_empty_path(env::var_os("XTOOLBOX_ICON_SVG_DIR")),
            xdg_runtime_dir: non_empty_path(env::var_os("XDG_RUNTIME_DIR")),
            current_exe: env::current_exe().ok(),
        }
    }
}

/// Validated runtime configuration passed into the desktop application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLaunch {
    /// Resolved `DATA`, `CACHE`, `CONFIG`, and `STATE` directories.
    pub paths: ToolboxPaths,
    /// Requested Setup vs. Workspace entry override.
    pub entry_mode: EntryMode,
    /// Populated when isolated via `--sandbox`, `--home`, or `XTOOLBOX_HOME`; propagated to
    /// child processes as `XTOOLBOX_HOME`.
    pub sandbox_root: Option<PathBuf>,
    /// `true` only when `--sandbox` created a fresh per-run directory for `sandbox_root`;
    /// `false` for a `--home` or `XTOOLBOX_HOME` location the user chose themselves.
    pub is_ephemeral_sandbox: bool,
    /// Effective `STATE/rpc.sock` target for daemon communication.
    pub socket_path: PathBuf,
    /// Emit pure JSON in `--dry-run`.
    pub json: bool,
    /// Effective desktop `app_id`.
    pub app_id: String,
    /// Prefer locally installed Apple `SF Pro` / `SF Mono` + local SF Symbols SVGs.
    pub prefer_sf: bool,
    /// Optional runtime UI font family override (`--ui-font` / `XTOOLBOX_UI_FONT`).
    pub ui_font_override: Option<String>,
    /// Optional runtime monospace font family override (`--mono-font` / `XTOOLBOX_MONO_FONT`).
    pub mono_font_override: Option<String>,
    /// Optional explicit font directory override (`--font-dir` / `XTOOLBOX_FONT_DIR`).
    pub font_dir: Option<PathBuf>,
    /// Optional runtime SVG icon directory override (`--sf-symbols` / `XTOOLBOX_ICON_SVG_DIR`).
    pub icon_svg_dir: Option<PathBuf>,
    /// Executable path used to locate sibling `xtoolbox` and `fonts/`.
    pub current_exe: Option<PathBuf>,
}

impl ResolvedLaunch {
    /// Returns the per-run directory created by `--sandbox`, or `None` when the data root
    /// is the default location or one the user chose via `--home` / `XTOOLBOX_HOME`.
    #[must_use]
    pub fn ephemeral_sandbox_root(&self) -> Option<&Path> {
        self.is_ephemeral_sandbox
            .then_some(self.sandbox_root.as_deref())
            .flatten()
    }
}

/// Parses CLI arguments without consulting process globals.
///
/// # Errors
///
/// Returns an actionable usage error string for missing flag values or unknown flags.
pub fn parse_args(args: &[String]) -> Result<LaunchFlags, String> {
    let mut flags = LaunchFlags::default();
    let mut idx = 0_usize;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => {
                flags.mode = LaunchMode::Help;
                return Ok(flags);
            }
            "-V" | "--version" => {
                flags.mode = LaunchMode::Version;
                return Ok(flags);
            }
            "--dry-run" => flags.mode = LaunchMode::DryRun,
            "--setup" => flags.entry_mode = EntryMode::ForceSetup,
            "--from-installer" => flags.entry_mode = EntryMode::FromInstaller,
            "--json" => flags.json = true,
            "--float" => flags.float_window = true,
            "--sandbox" => flags.sandbox = true,
            "--sf" => flags.typography_preset = TypographyPreset::AppleSf,
            "--home" | "--socket" | "--ui-font" | "--mono-font" | "--font-dir" | "--sf-symbols"
            | "--icon-svg-dir" => {
                idx = idx.saturating_add(1);
                let val = args
                    .get(idx)
                    .map(String::as_str)
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                assign_flag_value(arg, val, &mut flags)?;
            }
            _ => parse_prefixed_arg(arg, &mut flags)?,
        }
        idx = idx.saturating_add(1);
    }
    Ok(flags)
}

fn non_empty_flag_path(raw: &str, flag: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    Ok(PathBuf::from(raw))
}

fn non_empty_flag_string(raw: &str, flag: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    Ok(trimmed.to_owned())
}

fn assign_flag_value(flag: &str, raw: &str, flags: &mut LaunchFlags) -> Result<(), String> {
    match flag {
        "--home" => flags.home_override = Some(non_empty_flag_path(raw, flag)?),
        "--socket" => flags.socket_override = Some(non_empty_flag_path(raw, flag)?),
        "--ui-font" => flags.ui_font_override = Some(non_empty_flag_string(raw, flag)?),
        "--mono-font" => flags.mono_font_override = Some(non_empty_flag_string(raw, flag)?),
        "--font-dir" => flags.font_dir_override = Some(non_empty_flag_path(raw, flag)?),
        "--sf-symbols" | "--icon-svg-dir" => {
            flags.icon_svg_dir_override = Some(non_empty_flag_path(raw, flag)?);
        }
        _ => return Err(format!("unknown option '{flag}'")),
    }
    Ok(())
}

fn parse_prefixed_arg(arg: &str, flags: &mut LaunchFlags) -> Result<(), String> {
    if let Some((flag, val)) = arg.split_once('=') {
        return assign_flag_value(flag, val, flags);
    }
    Err(format!("unknown option '{arg}'"))
}

/// Resolves the Wayland/desktop `app_id` respecting `--float` and `GPUI_APP_ID`.
#[must_use]
pub fn resolve_app_id(float_window: bool, gpui_app_id: Option<&str>) -> String {
    let trimmed = gpui_app_id.map(str::trim).filter(|id| !id.is_empty());
    if float_window {
        trimmed
            .filter(|id| id.starts_with("float."))
            .map_or_else(|| String::from(FLOATING_APP_ID), str::to_owned)
    } else {
        trimmed.map_or_else(|| String::from(DEFAULT_APP_ID), str::to_owned)
    }
}

/// Resolves [`ToolboxPaths`], `socket_path`, and optional `--sandbox` / `--home` isolation.
///
/// # Errors
///
/// Returns an error if `--home` or `--socket` is invalid, if creating the private
/// sandbox directory fails, or if [`ToolboxPaths::resolve`] rejects the environment.
pub fn resolve_launch(flags: &LaunchFlags, env: &LaunchEnv) -> Result<ResolvedLaunch, String> {
    let mut snapshot = env.env_snapshot.clone();
    let mut sandbox_root = snapshot.xtoolbox_home.clone();
    // `--home` wins over `--sandbox`, so only a directory this run created is ephemeral.
    let is_ephemeral_sandbox = flags.sandbox && flags.home_override.is_none();

    if let Some(home) = &flags.home_override {
        validate_abs_path(home, "--home")?;
        snapshot.xtoolbox_home = Some(home.clone());
        sandbox_root = Some(home.clone());
    } else if flags.sandbox {
        let dir = create_sandbox_dir(env.xdg_runtime_dir.as_deref())
            .map_err(|err| format!("failed to prepare sandbox directory: {err}"))?;
        snapshot.xtoolbox_home = Some(dir.clone());
        sandbox_root = Some(dir);
    }

    let paths = ToolboxPaths::resolve(&snapshot)
        .and_then(|paths| paths.with_configured_storage())
        .map_err(|err| err.to_string())?;
    let socket_path = match &flags.socket_override {
        Some(path) => {
            if path.as_os_str().is_empty() {
                return Err(String::from("--socket must not be empty"));
            }
            path.clone()
        }
        None => paths.rpc_socket_path(),
    };

    Ok(ResolvedLaunch {
        paths,
        entry_mode: flags.entry_mode,
        sandbox_root,
        is_ephemeral_sandbox,
        socket_path,
        json: flags.json,
        app_id: resolve_app_id(flags.float_window, env.gpui_app_id.as_deref()),
        prefer_sf: flags.typography_preset.is_apple_sf() || env.dev_sf,
        ui_font_override: flags
            .ui_font_override
            .clone()
            .or_else(|| env.ui_font_override.clone()),
        mono_font_override: flags
            .mono_font_override
            .clone()
            .or_else(|| env.mono_font_override.clone()),
        font_dir: flags
            .font_dir_override
            .clone()
            .or_else(|| env.font_dir.clone()),
        icon_svg_dir: flags
            .icon_svg_dir_override
            .clone()
            .or_else(|| env.icon_svg_dir.clone()),
        current_exe: env.current_exe.clone(),
    })
}

fn validate_abs_path(path: &Path, flag: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    if !path.is_absolute() {
        return Err(format!(
            "{flag} must be an absolute path, got '{}'",
            path.display()
        ));
    }
    Ok(())
}

fn create_sandbox_dir(xdg_runtime_dir: Option<&Path>) -> Result<PathBuf, CoreError> {
    let base = xdg_runtime_dir
        .filter(|dir| !dir.as_os_str().is_empty() && dir.is_absolute())
        .map_or_else(|| PathBuf::from("/tmp"), Path::to_path_buf);
    let pid = std::process::id();
    for attempt in 0_u32..32 {
        let candidate = base.join(format!("xtoolbox-app-sandbox-{pid}-{attempt}"));
        if fs::symlink_metadata(&candidate).is_ok() {
            continue;
        }
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&candidate)
            .map_err(|err| CoreError::io("create sandbox directory", &candidate, &err))?;
        return Ok(candidate);
    }
    Err(CoreError::ConfigInvalid {
        message: String::from("could not allocate unique sandbox directory"),
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn parse_args_handles_all_flags_and_errors() {
        assert_eq!(parse_args(&[]).unwrap(), LaunchFlags::default());
        assert_eq!(
            parse_args(&[String::from("--help")]).unwrap().mode,
            LaunchMode::Help
        );
        assert_eq!(
            parse_args(&[String::from("-V")]).unwrap().mode,
            LaunchMode::Version
        );
        let parsed = parse_args(&[
            String::from("--dry-run"),
            String::from("--json"),
            String::from("--float"),
            String::from("--sandbox"),
            String::from("--home=/tmp/custom-home"),
            String::from("--socket"),
            String::from("/tmp/custom.sock"),
        ])
        .unwrap();
        assert_eq!(parsed.mode, LaunchMode::DryRun);
        assert!(parsed.json);
        assert!(parsed.float_window);
        assert!(parsed.sandbox);
        assert_eq!(
            parsed.home_override,
            Some(PathBuf::from("/tmp/custom-home"))
        );
        assert_eq!(
            parsed.socket_override,
            Some(PathBuf::from("/tmp/custom.sock"))
        );

        assert!(parse_args(&[String::from("--home")]).is_err());
        assert!(parse_args(&[String::from("--socket=")]).is_err());
        assert!(parse_args(&[String::from("--ui-font=")]).is_err());
        assert!(parse_args(&[String::from("--mono-font"), String::from("   ")]).is_err());
        assert!(parse_args(&[String::from("--sf-symbols")]).is_err());
        assert!(parse_args(&[String::from("--bogus")]).is_err());
    }

    #[test]
    fn parse_args_handles_sf_and_font_icon_override_flags() {
        let parsed = parse_args(&[
            String::from("--sf"),
            String::from("--ui-font"),
            String::from("SF Pro Text"),
            String::from("--mono-font=SF Mono"),
            String::from("--font-dir=/tmp/local-fonts"),
            String::from("--sf-symbols"),
            String::from("/tmp/sf-svgs"),
        ])
        .unwrap();
        assert!(parsed.typography_preset.is_apple_sf());
        assert_eq!(parsed.ui_font_override.as_deref(), Some("SF Pro Text"));
        assert_eq!(parsed.mono_font_override.as_deref(), Some("SF Mono"));
        assert_eq!(
            parsed.font_dir_override,
            Some(PathBuf::from("/tmp/local-fonts"))
        );
        assert_eq!(
            parsed.icon_svg_dir_override,
            Some(PathBuf::from("/tmp/sf-svgs"))
        );

        let alt = parse_args(&[String::from("--icon-svg-dir=/tmp/alt-svgs")]).unwrap();
        assert!(!alt.typography_preset.is_apple_sf());
        assert_eq!(
            alt.icon_svg_dir_override,
            Some(PathBuf::from("/tmp/alt-svgs"))
        );

        let setup_flag = parse_args(&[String::from("--setup")]).unwrap();
        assert_eq!(setup_flag.entry_mode, EntryMode::ForceSetup);

        let installer_flag = parse_args(&[String::from("--from-installer")]).unwrap();
        assert_eq!(installer_flag.entry_mode, EntryMode::FromInstaller);
    }

    #[test]
    fn desktop_identity_matches_window_and_binary() {
        let metadata = include_str!("../../../packaging/linux/dev.stackflip.xtoolbox.desktop");
        for entry in [
            format!("Name={DISPLAY_NAME}"),
            format!("StartupWMClass={DEFAULT_APP_ID}"),
            format!("Exec={}", env!("CARGO_PKG_NAME")),
        ] {
            assert!(metadata.lines().any(|line| line == entry));
        }
    }

    #[test]
    fn resolve_app_id_handles_float_and_env_precedence() {
        assert_eq!(resolve_app_id(false, None), DEFAULT_APP_ID);
        assert_eq!(
            resolve_app_id(false, Some("custom.id")),
            String::from("custom.id")
        );
        assert_eq!(resolve_app_id(true, None), FLOATING_APP_ID);
        assert_eq!(resolve_app_id(true, Some("dev.other")), FLOATING_APP_ID);
        assert_eq!(
            resolve_app_id(true, Some("float.counter")),
            String::from("float.counter")
        );
    }

    #[test]
    fn resolve_launch_isolates_home_socket_and_creates_private_sandbox() {
        let dir = TempDir::new().unwrap();
        let runtime = dir.path().join("run");
        fs::create_dir_all(&runtime).unwrap();
        let env = LaunchEnv {
            env_snapshot: EnvSnapshot::default(),
            gpui_app_id: None,
            dev_sf: false,
            ui_font_override: None,
            mono_font_override: None,
            font_dir: None,
            icon_svg_dir: None,
            xdg_runtime_dir: Some(runtime),
            current_exe: None,
        };

        let sandbox_flags = LaunchFlags {
            mode: LaunchMode::Gui,
            sandbox: true,
            float_window: true,
            ..LaunchFlags::default()
        };
        let resolved_sandbox = resolve_launch(&sandbox_flags, &env).unwrap();
        assert_eq!(resolved_sandbox.app_id, FLOATING_APP_ID);
        assert!(!resolved_sandbox.prefer_sf);
        assert!(resolved_sandbox.is_ephemeral_sandbox);
        assert_eq!(
            resolved_sandbox.ephemeral_sandbox_root(),
            resolved_sandbox.sandbox_root.as_deref()
        );
        let root = resolved_sandbox.sandbox_root.unwrap();
        assert!(root.is_dir());
        assert_eq!(resolved_sandbox.paths.data_dir(), root.join("data"));
        assert_eq!(
            resolved_sandbox.socket_path,
            resolved_sandbox.paths.rpc_socket_path()
        );

        let custom_sock = dir.path().join("override.sock");
        let explicit_home = dir.path().join("explicit");
        let home_flags = LaunchFlags {
            mode: LaunchMode::DryRun,
            home_override: Some(explicit_home.clone()),
            socket_override: Some(custom_sock.clone()),
            json: true,
            ..LaunchFlags::default()
        };
        let resolved_home = resolve_launch(&home_flags, &env).unwrap();
        assert_eq!(resolved_home.app_id, DEFAULT_APP_ID);
        assert_eq!(resolved_home.sandbox_root, Some(explicit_home));
        assert_eq!(resolved_home.socket_path, custom_sock);
        assert!(resolved_home.json);

        let bad_rel = LaunchFlags {
            home_override: Some(PathBuf::from("relative/path")),
            ..LaunchFlags::default()
        };
        assert!(resolve_launch(&bad_rel, &env).is_err());
    }

    #[test]
    fn resolve_launch_applies_cli_sf_and_override_precedence() {
        let dir = TempDir::new().unwrap();
        let env = LaunchEnv {
            env_snapshot: EnvSnapshot {
                xtoolbox_home: Some(dir.path().to_path_buf()),
                ..EnvSnapshot::default()
            },
            dev_sf: false,
            ui_font_override: Some(String::from("SF Pro Text")),
            mono_font_override: Some(String::from("Menlo")),
            icon_svg_dir: Some(PathBuf::from("/tmp/svgs")),
            ..LaunchEnv::default()
        };

        let from_env = resolve_launch(&LaunchFlags::default(), &env).unwrap();
        assert!(!from_env.prefer_sf);
        assert_eq!(from_env.ui_font_override.as_deref(), Some("SF Pro Text"));
        assert_eq!(from_env.mono_font_override.as_deref(), Some("Menlo"));

        let cli_flags = LaunchFlags {
            typography_preset: TypographyPreset::AppleSf,
            ui_font_override: Some(String::from("SF Pro Display")),
            mono_font_override: Some(String::from("SF Mono")),
            font_dir_override: Some(PathBuf::from("/tmp/cli-fonts")),
            icon_svg_dir_override: Some(PathBuf::from("/tmp/cli-svgs")),
            ..LaunchFlags::default()
        };
        let from_cli = resolve_launch(&cli_flags, &env).unwrap();
        assert!(from_cli.prefer_sf);
        assert_eq!(from_cli.ui_font_override.as_deref(), Some("SF Pro Display"));
        assert_eq!(from_cli.mono_font_override.as_deref(), Some("SF Mono"));
        assert_eq!(from_cli.font_dir, Some(PathBuf::from("/tmp/cli-fonts")));
        assert_eq!(from_cli.icon_svg_dir, Some(PathBuf::from("/tmp/cli-svgs")));

        let sf_env = LaunchEnv {
            dev_sf: true,
            ..env
        };
        let sf_from_env = resolve_launch(&LaunchFlags::default(), &sf_env).unwrap();
        assert!(sf_from_env.prefer_sf);
    }

    /// Builds a [`LaunchEnv`] with a private `XDG_RUNTIME_DIR` and an optional `XTOOLBOX_HOME`.
    fn isolation_env(dir: &TempDir, xtoolbox_home: Option<PathBuf>) -> LaunchEnv {
        let runtime = dir.path().join("run");
        fs::create_dir_all(&runtime).unwrap();
        LaunchEnv {
            env_snapshot: EnvSnapshot {
                home: Some(dir.path().join("user-home")),
                xtoolbox_home,
                ..EnvSnapshot::default()
            },
            xdg_runtime_dir: Some(runtime),
            ..LaunchEnv::default()
        }
    }

    #[test]
    fn home_flag_and_xtoolbox_home_env_are_never_an_ephemeral_sandbox() {
        let dir = TempDir::new().unwrap();
        let chosen = dir.path().join("chosen-home");
        let home_flags = LaunchFlags {
            home_override: Some(chosen.clone()),
            ..LaunchFlags::default()
        };

        // `XTOOLBOX_HOME`: still propagated to child processes, never ephemeral.
        let env_home = isolation_env(&dir, Some(chosen.clone()));
        let from_env = resolve_launch(&LaunchFlags::default(), &env_home).unwrap();
        assert_eq!(from_env.sandbox_root.as_deref(), Some(chosen.as_path()));
        assert!(!from_env.is_ephemeral_sandbox);
        assert!(from_env.ephemeral_sandbox_root().is_none());

        // `--home`: still propagated to child processes, never ephemeral.
        let env_bare = isolation_env(&dir, None);
        let from_home = resolve_launch(&home_flags, &env_bare).unwrap();
        assert_eq!(from_home.sandbox_root.as_deref(), Some(chosen.as_path()));
        assert!(!from_home.is_ephemeral_sandbox);
        assert!(from_home.ephemeral_sandbox_root().is_none());

        // `--home` wins over `--sandbox`: no per-run directory is created or reported.
        let home_and_sandbox = LaunchFlags {
            sandbox: true,
            ..home_flags
        };
        let from_both = resolve_launch(&home_and_sandbox, &env_bare).unwrap();
        assert_eq!(from_both.sandbox_root.as_deref(), Some(chosen.as_path()));
        assert!(!from_both.is_ephemeral_sandbox);
        assert!(from_both.ephemeral_sandbox_root().is_none());
        assert_eq!(fs::read_dir(dir.path().join("run")).unwrap().count(), 0);

        // No isolation at all: nothing to propagate and nothing ephemeral.
        let plain = resolve_launch(&LaunchFlags::default(), &env_bare).unwrap();
        assert!(plain.sandbox_root.is_none());
        assert!(!plain.is_ephemeral_sandbox);
        assert!(plain.ephemeral_sandbox_root().is_none());
    }

    #[test]
    fn sandbox_flag_reports_its_fresh_directory_as_the_ephemeral_sandbox() {
        let dir = TempDir::new().unwrap();
        let inherited = dir.path().join("inherited-home");
        let sandbox_flags = LaunchFlags {
            sandbox: true,
            ..LaunchFlags::default()
        };

        let from_sandbox = resolve_launch(&sandbox_flags, &isolation_env(&dir, None)).unwrap();
        assert!(from_sandbox.is_ephemeral_sandbox);
        let ephemeral = from_sandbox.ephemeral_sandbox_root().unwrap();
        assert!(ephemeral.is_dir());
        assert!(ephemeral.starts_with(dir.path().join("run")));
        assert_eq!(from_sandbox.sandbox_root.as_deref(), Some(ephemeral));

        // `--sandbox` replaces an inherited `XTOOLBOX_HOME` with its own per-run directory.
        let env_home = isolation_env(&dir, Some(inherited.clone()));
        let over_env = resolve_launch(&sandbox_flags, &env_home).unwrap();
        assert!(over_env.is_ephemeral_sandbox);
        let replaced = over_env.ephemeral_sandbox_root().unwrap();
        assert_ne!(replaced, inherited.as_path());
        assert_ne!(replaced, ephemeral);
        assert_eq!(over_env.paths.data_dir(), replaced.join("data"));
    }
}
