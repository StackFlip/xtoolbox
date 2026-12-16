//! Shell detection and completion script generation/installation for
//! `bash`, `zsh`, `fish`, and `nushell`.

use std::env;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::atomic::{ensure_dir, write_atomic};
use crate::paths::ToolboxPaths;

/// Supported shells for `xtoolbox` command-line auto-completions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompletionShell {
    /// GNU `bash` completion (`~/.local/share/bash-completion/completions/xtoolbox`).
    Bash,
    /// `zsh` completion (`~/.local/share/zsh/site-functions/_xtoolbox`).
    Zsh,
    /// `fish` completion (`~/.config/fish/completions/xtoolbox.fish`).
    Fish,
    /// `nushell` completion (`~/.config/nushell/completions/xtoolbox.nu`).
    Nushell,
}

impl CompletionShell {
    /// All supported completion shells in display order.
    pub const ALL: [Self; 4] = [Self::Bash, Self::Zsh, Self::Fish, Self::Nushell];

    /// Parses a shell name (`bash`, `zsh`, `fish`, `nu`, `nushell`), case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bash" => Some(Self::Bash),
            "zsh" => Some(Self::Zsh),
            "fish" => Some(Self::Fish),
            "nu" | "nushell" => Some(Self::Nushell),
            _ => None,
        }
    }

    /// Canonical lowercase CLI identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Nushell => "nushell",
        }
    }

    /// Human-friendly display label shown in desktop controls.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Bash => "Bash",
            Self::Zsh => "Zsh",
            Self::Fish => "Fish",
            Self::Nushell => "Nushell",
        }
    }

    /// Canonical completion filename expected by this shell.
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::Bash => "xtoolbox",
            Self::Zsh => "_xtoolbox",
            Self::Fish => "xtoolbox.fish",
            Self::Nushell => "xtoolbox.nu",
        }
    }
}

/// Captured shell environment variables used for auto-detection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShellDetectionEnv {
    /// `SHELL` environment variable value.
    pub shell: Option<String>,
    /// `NU_VERSION` variable exported automatically inside running `nushell` sessions.
    pub nu_version: Option<String>,
}

impl ShellDetectionEnv {
    /// Captures shell-detection variables once at an explicit process seam.
    #[expect(
        clippy::disallowed_methods,
        reason = "process-boundary snapshot of SHELL and NU_VERSION for shell detection"
    )]
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            shell: env::var("SHELL").ok(),
            nu_version: env::var("NU_VERSION").ok(),
        }
    }
}

/// Detects the active user shell (`NU_VERSION` takes precedence over `SHELL`).
#[must_use]
pub fn detect_current_shell(env: &ShellDetectionEnv) -> Option<CompletionShell> {
    if env
        .nu_version
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty())
    {
        return Some(CompletionShell::Nushell);
    }
    let raw_shell = env.shell.as_deref()?.trim();
    if raw_shell.is_empty() {
        return None;
    }
    let leaf = Path::new(raw_shell)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(raw_shell);
    CompletionShell::parse(leaf)
}

/// Outcome returned by [`install_completion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionInstallOutcome {
    /// Shell whose completion script was installed.
    pub shell: CompletionShell,
    /// Primary location where the shell reads completions (or `CONFIG/completions` when isolated).
    pub installed_path: PathBuf,
    /// Copy persisted inside `CONFIG/completions`.
    pub config_copy_path: PathBuf,
    /// Short human instruction to reload or activate completions if needed.
    pub activation_hint: String,
}

/// Resolves where `shell` reads user-level completion scripts, falling back to
/// `CONFIG/completions/<file>` when `isolated_only` is `true` or `user_home` is absent.
#[must_use]
pub fn target_completion_path(
    shell: CompletionShell,
    paths: &ToolboxPaths,
    user_home: Option<&Path>,
    isolated_only: bool,
) -> PathBuf {
    let config_copy = paths
        .config_dir()
        .join("completions")
        .join(shell.filename());
    if isolated_only {
        return config_copy;
    }
    let Some(home) = user_home.filter(|p| !p.as_os_str().is_empty()) else {
        return config_copy;
    };
    match shell {
        CompletionShell::Bash => home
            .join(".local/share/bash-completion/completions")
            .join(shell.filename()),
        CompletionShell::Zsh => home
            .join(".local/share/zsh/site-functions")
            .join(shell.filename()),
        CompletionShell::Fish => home.join(".config/fish/completions").join(shell.filename()),
        CompletionShell::Nushell => home
            .join(".config/nushell/completions")
            .join(shell.filename()),
    }
}

/// Atomically installs the completion script for `shell` into `CONFIG/completions`
/// and (unless `isolated_only` is `true`) the user's standard shell completion directory.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on directory creation or atomic write failures.
pub fn install_completion(
    shell: CompletionShell,
    paths: &ToolboxPaths,
    user_home: Option<&Path>,
    isolated_only: bool,
) -> Result<CompletionInstallOutcome, CoreError> {
    let script = render_completion_script(shell);
    let config_dir = paths.config_dir().join("completions");
    ensure_dir(&config_dir)?;
    let config_copy_path = config_dir.join(shell.filename());
    write_atomic(&config_copy_path, script.as_bytes())?;

    let installed_path = target_completion_path(shell, paths, user_home, isolated_only);
    if installed_path != config_copy_path {
        if let Some(parent) = installed_path.parent() {
            ensure_dir(parent)?;
        }
        write_atomic(&installed_path, script.as_bytes())?;
    }

    let activation_hint = activation_hint_for(shell, &installed_path);
    Ok(CompletionInstallOutcome {
        shell,
        installed_path,
        config_copy_path,
        activation_hint,
    })
}

/// Atomically installs shell completion scripts for all supported shells
/// (`Bash`, `Zsh`, `Fish`, `Nushell`) into `CONFIG/completions` and, when
/// `isolated_only` is `false`, into `user_home`'s per-shell completion paths.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on directory creation or atomic write failures.
pub fn install_all_completions(
    paths: &ToolboxPaths,
    user_home: Option<&Path>,
    isolated_only: bool,
) -> Result<Vec<CompletionInstallOutcome>, CoreError> {
    let mut outcomes = Vec::with_capacity(CompletionShell::ALL.len());
    for shell in CompletionShell::ALL {
        outcomes.push(install_completion(shell, paths, user_home, isolated_only)?);
    }
    Ok(outcomes)
}

/// Returns `true` if the target completion file for `shell` already exists on disk.
#[must_use]
pub fn is_completion_installed(
    shell: CompletionShell,
    paths: &ToolboxPaths,
    user_home: Option<&Path>,
    isolated_only: bool,
) -> bool {
    target_completion_path(shell, paths, user_home, isolated_only).is_file()
}

fn activation_hint_for(shell: CompletionShell, installed_path: &Path) -> String {
    match shell {
        CompletionShell::Bash => format!(
            "Loaded automatically by bash-completion, or run: source \"{}\"",
            installed_path.display()
        ),
        CompletionShell::Zsh => String::from(
            "Ensure ~/.local/share/zsh/site-functions is in $fpath before compinit, then restart zsh.",
        ),
        CompletionShell::Fish => {
            String::from("Fish loads ~/.config/fish/completions/xtoolbox.fish automatically.")
        }
        CompletionShell::Nushell => {
            format!("Add to config.nu: source \"{}\"", installed_path.display())
        }
    }
}

const TOP_COMMANDS: &str = "status which install update rollback pin unpin env completions uninstall implode doctor setup apple run serve rpc lldb-setup symbolicate device distro schema mcp hub upload sign xtool swift simctl xsim xdev";
const COMPONENTS_LIST: &str = "xtoolbox xtool swift xsim xdev";
const APPLE_SUBCOMMANDS: &str =
    "import list verify remove login logout status catalog download install-sdk";
const ENV_SUBCOMMANDS: &str = "setup on off";
const COMPLETION_SUBCOMMANDS: &str = "bash zsh fish nushell install";
const UNINSTALL_FLAGS: &str = "-y --yes --profile --purge-images --keep-keyring --json --help";

/// Generates the completion script text for `shell`.
#[must_use]
pub fn render_completion_script(shell: CompletionShell) -> String {
    match shell {
        CompletionShell::Bash => render_bash(),
        CompletionShell::Zsh => render_zsh(),
        CompletionShell::Fish => render_fish(),
        CompletionShell::Nushell => render_nushell(),
    }
}

fn render_bash() -> String {
    format!(
        "# bash completion for xtoolbox\n\
         _xtoolbox_completions() {{\n\
         \x20   local cur prev cmd\n\
         \x20   cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
         \x20   prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"\n\
         \x20   cmd=\"${{COMP_WORDS[1]:-}}\"\n\
         \x20   if [[ \"$COMP_CWORD\" -eq 1 ]]; then\n\
         \x20       COMPREPLY=( $(compgen -W \"{TOP_COMMANDS} --help --version\" -- \"$cur\") )\n\
         \x20       return 0\n\
         \x20   fi\n\
         \x20   case \"$cmd\" in\n\
         \x20       install|pin|unpin|rollback)\n\
         \x20           COMPREPLY=( $(compgen -W \"{COMPONENTS_LIST} --json --help\" -- \"$cur\") ) ;;\n\
         \x20       env)\n\
         \x20           COMPREPLY=( $(compgen -W \"{ENV_SUBCOMMANDS} --json --refresh --help\" -- \"$cur\") ) ;;\n\
         \x20       completions)\n\
         \x20           if [[ \"$prev\" == \"--shell\" ]]; then\n\
         \x20               COMPREPLY=( $(compgen -W \"bash zsh fish nushell\" -- \"$cur\") )\n\
         \x20           else\n\
         \x20               COMPREPLY=( $(compgen -W \"{COMPLETION_SUBCOMMANDS} --shell --json --help\" -- \"$cur\") )\n\
         \x20           fi ;;\n\
         \x20       uninstall|implode)\n\
         \x20           COMPREPLY=( $(compgen -W \"{UNINSTALL_FLAGS}\" -- \"$cur\") ) ;;\n\
         \x20       apple)\n\
         \x20           COMPREPLY=( $(compgen -W \"{APPLE_SUBCOMMANDS} --json --kind --arch --help\" -- \"$cur\") ) ;;\n\
         \x20       device)\n\
         \x20           COMPREPLY=( $(compgen -W \"usb tailnet --json --help\" -- \"$cur\") ) ;;\n\
         \x20       schema)\n\
         \x20           COMPREPLY=( $(compgen -W \"--format cli rpc mcp all --json --help\" -- \"$cur\") ) ;;\n\
         \x20       *)\n\
         \x20           COMPREPLY=( $(compgen -W \"--json --help --version\" -- \"$cur\") ) ;;\n\
         \x20   esac\n\
         }}\n\
         complete -F _xtoolbox_completions xtoolbox\n"
    )
}

fn render_zsh() -> String {
    format!(
        "#compdef xtoolbox\n\
         _xtoolbox() {{\n\
         \x20   local -a subcommands\n\
         \x20   subcommands=(\n\
         \x20       'status:Show active versions, pins, channel, and paths'\n\
         \x20       'which:Print the active executable path for a tool'\n\
         \x20       'install:Download, verify, and activate a component'\n\
         \x20       'update:Check or apply signed manifest updates'\n\
         \x20       'rollback:Roll back offline to previous.json'\n\
         \x20       'pin:Hold a component at a pinned version'\n\
         \x20       'unpin:Remove a component version pin'\n\
         \x20       'env:Configure terminal PATH script and bare shims'\n\
         \x20       'completions:Print or install shell auto-completions'\n\
         \x20       'uninstall:Remove xtoolbox, xsim sessions, and shell setup cleanly'\n\
         \x20       'doctor:Run host and runtime diagnostic checks'\n\
         \x20       'setup:Run or preview onboarding'\n\
         \x20       'apple:Sign in, browse, download, or import Apple Artifacts'\n\
         \x20       'run:Boot, install, and launch an .app bundle'\n\
         \x20       'serve:Run local JSON RPC socket'\n\
         \x20       'rpc:Call local xtoolbox serve RPC'\n\
         \x20   )\n\
         \x20   if (( CURRENT == 2 )); then\n\
         \x20       _describe -t commands 'xtoolbox command' subcommands\n\
         \x20       return\n\
         \x20   fi\n\
         \x20   case \"$words[2]\" in\n\
         \x20       install|pin|unpin|rollback)\n\
         \x20           compadd -- {COMPONENTS_LIST} --json --help ;;\n\
         \x20       env)\n\
         \x20           compadd -- {ENV_SUBCOMMANDS} --json --refresh --help ;;\n\
         \x20       completions)\n\
         \x20           compadd -- {COMPLETION_SUBCOMMANDS} --shell --json --help ;;\n\
         \x20       uninstall|implode)\n\
         \x20           compadd -- {UNINSTALL_FLAGS} ;;\n\
         \x20       apple)\n\
         \x20           compadd -- {APPLE_SUBCOMMANDS} --json --kind --arch --help ;;\n\
         \x20       *)\n\
         \x20           compadd -- --json --help --version ;;\n\
         \x20   esac\n\
         }}\n\
         _xtoolbox \"$@\"\n"
    )
}

fn push_fish_entry(out: &mut String, cond: &str, item: &str) {
    out.push_str("complete -c xtoolbox -f -n '");
    out.push_str(cond);
    out.push_str("' -a '");
    out.push_str(item);
    out.push_str("'\n");
}

fn render_fish() -> String {
    let mut out = String::from("# fish completion for xtoolbox\ncomplete -c xtoolbox -e\n");
    for cmd in TOP_COMMANDS.split_whitespace() {
        push_fish_entry(&mut out, "__fish_use_subcommand", cmd);
    }
    for sub in APPLE_SUBCOMMANDS.split_whitespace() {
        push_fish_entry(&mut out, "__fish_seen_subcommand_from apple", sub);
    }
    for sub in ENV_SUBCOMMANDS.split_whitespace() {
        push_fish_entry(&mut out, "__fish_seen_subcommand_from env", sub);
    }
    for sub in COMPLETION_SUBCOMMANDS.split_whitespace() {
        push_fish_entry(&mut out, "__fish_seen_subcommand_from completions", sub);
    }
    for comp in COMPONENTS_LIST.split_whitespace() {
        push_fish_entry(
            &mut out,
            "__fish_seen_subcommand_from install pin unpin rollback",
            comp,
        );
    }
    out.push_str(
        "complete -c xtoolbox -n '__fish_seen_subcommand_from uninstall implode' -s y -l yes -d 'Skip confirmation prompt'\n",
    );
    out.push_str(
        "complete -c xtoolbox -n '__fish_seen_subcommand_from uninstall implode' -l profile -r -d 'Explicit shell profile to clean'\n",
    );
    out.push_str(
        "complete -c xtoolbox -n '__fish_seen_subcommand_from uninstall implode' -l purge-images -d 'Also remove xsim-runtime OCI images'\n",
    );
    out.push_str(
        "complete -c xtoolbox -n '__fish_seen_subcommand_from uninstall implode' -l keep-keyring -d 'Keep saved OS keyring entries'\n",
    );
    out.push_str("complete -c xtoolbox -s h -l help -d 'Show help'\n");
    out.push_str("complete -c xtoolbox -s V -l version -d 'Print version'\n");
    out.push_str("complete -c xtoolbox -l json -d 'Emit JSON output'\n");
    out
}

fn render_nushell() -> String {
    String::from(
        "# nushell completions for xtoolbox\n\
         def \"nu-complete xtoolbox shells\" [] { [\"bash\", \"zsh\", \"fish\", \"nushell\"] }\n\
         def \"nu-complete xtoolbox components\" [] { [\"xtoolbox\", \"xtool\", \"swift\", \"xsim\", \"xdev\"] }\n\
         def \"nu-complete xtoolbox apple-kind\" [] { [\"simulator\", \"xip\", \"all\"] }\n\n\
         export extern \"xtoolbox\" [\n\
         \x20   --help(-h)    # Show help\n\
         \x20   --version(-V) # Print version\n\
         ]\n\
         export extern \"xtoolbox status\" [ --json ]\n\
         export extern \"xtoolbox doctor\" [ --json ]\n\
         export extern \"xtoolbox install\" [ component: string@\"nu-complete xtoolbox components\", version?: string, --json ]\n\
         export extern \"xtoolbox update\" [ ...components: string@\"nu-complete xtoolbox components\", --check, --json ]\n\
         export extern \"xtoolbox pin\" [ component: string@\"nu-complete xtoolbox components\", version?: string, --unset, --json ]\n\
         export extern \"xtoolbox unpin\" [ component: string@\"nu-complete xtoolbox components\", --json ]\n\
         export extern \"xtoolbox rollback\" [ component: string@\"nu-complete xtoolbox components\", --json ]\n\
         export extern \"xtoolbox env setup\" [ --refresh, --shell: string, --json ]\n\
         export extern \"xtoolbox completions install\" [ --shell: string@\"nu-complete xtoolbox shells\", --config-only, --json ]\n\
         export extern \"xtoolbox uninstall\" [ --yes(-y), --profile: path, --purge-images, --keep-keyring, --json ]\n\
         export extern \"xtoolbox apple catalog\" [ --kind: string@\"nu-complete xtoolbox apple-kind\", --json ]\n\
         export extern \"xtoolbox apple download\" [ version: string, --kind: string@\"nu-complete xtoolbox apple-kind\", --arch: string, --account: string, --json ]\n\
         export extern \"xtoolbox apple import\" [ path: path, --yes, --json ]\n\
         export extern \"xtoolbox apple login\" [ --account: string, --json ]\n\
         export extern \"xtoolbox setup\" [ --engine: string, --ios-runtime: string, --dry-run, --json ]\n",
    )
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use crate::paths::EnvSnapshot;

    use super::*;

    fn temp_paths() -> (TempDir, ToolboxPaths) {
        let dir = TempDir::new().unwrap();
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap();
        (dir, paths)
    }

    #[test]
    fn shell_detection_prioritizes_nu_version_then_shell_leaf() {
        let nu = ShellDetectionEnv {
            shell: Some(String::from("/bin/zsh")),
            nu_version: Some(String::from("0.99.1")),
        };
        assert_eq!(detect_current_shell(&nu), Some(CompletionShell::Nushell));

        let zsh = ShellDetectionEnv {
            shell: Some(String::from("/usr/bin/zsh")),
            nu_version: None,
        };
        assert_eq!(detect_current_shell(&zsh), Some(CompletionShell::Zsh));

        let fish = ShellDetectionEnv {
            shell: Some(String::from("/opt/homebrew/bin/fish")),
            nu_version: None,
        };
        assert_eq!(detect_current_shell(&fish), Some(CompletionShell::Fish));

        let unknown = ShellDetectionEnv {
            shell: Some(String::from("/bin/tcsh")),
            nu_version: None,
        };
        assert_eq!(detect_current_shell(&unknown), None);
        assert_eq!(CompletionShell::parse("invalid"), None);
    }

    #[test]
    fn completion_scripts_and_install_support_all_four_shells_isolated() {
        let (home_dir, paths) = temp_paths();
        let fake_home = home_dir.path().join("user-home");

        for shell in CompletionShell::ALL {
            let script = render_completion_script(shell);
            assert!(script.contains("xtoolbox"));
            assert!(script.contains("completions"));
            assert!(script.contains("uninstall"));

            let iso = install_completion(shell, &paths, Some(&fake_home), true).unwrap();
            assert_eq!(iso.installed_path, iso.config_copy_path);
            assert!(iso.installed_path.is_file());
            assert!(is_completion_installed(
                shell,
                &paths,
                Some(&fake_home),
                true
            ));
            assert!(!is_completion_installed(
                shell,
                &paths,
                Some(&fake_home),
                false
            ));

            let live = install_completion(shell, &paths, Some(&fake_home), false).unwrap();
            assert!(live.installed_path.starts_with(&fake_home));
            assert!(live.installed_path.is_file());
            assert!(is_completion_installed(
                shell,
                &paths,
                Some(&fake_home),
                false
            ));
        }
    }

    #[test]
    fn install_all_completions_writes_all_four_shells_in_isolated_home() {
        let (home_dir, paths) = temp_paths();
        let fake_home = home_dir.path().join("all-user-home");

        let iso = install_all_completions(&paths, Some(&fake_home), true).unwrap();
        assert_eq!(iso.len(), CompletionShell::ALL.len());
        for outcome in &iso {
            assert_eq!(outcome.installed_path, outcome.config_copy_path);
            assert!(outcome.installed_path.is_file());
        }

        let live = install_all_completions(&paths, Some(&fake_home), false).unwrap();
        assert_eq!(live.len(), CompletionShell::ALL.len());
        for outcome in &live {
            assert!(outcome.installed_path.starts_with(&fake_home));
            assert!(outcome.installed_path.is_file());
            assert!(is_completion_installed(
                outcome.shell,
                &paths,
                Some(&fake_home),
                false
            ));
        }
    }
}
