---
title: Shell & Completions
description: Configure PATH snippets, toggle optional bare Shims (xtool, swift, simctl), bypass shims safely, and install shell completions.
---

# Shell & Completions

By default, `xtoolbox` keeps your `PATH` clean: only StackFlip's own entrypoints (`xtoolbox`, `xdev`, `xsim`) are symlinked in `DATA/bin`, while upstream-named tools run prefixed (`xtoolbox xtool`, `xtoolbox swift`, `xtoolbox simctl`). You can opt into bare `PATH` Shims whenever you want.

## Shell Environment Setup (`xtoolbox env setup`)

Generate the idempotent shell snippets (`CONFIG/env` for POSIX `sh`/`bash`/`zsh`, and `CONFIG/env.fish` for `fish`) that prepend `DATA/bin` to `PATH`:

```sh
xtoolbox env setup
```

To automatically add a clean, fenced source block (`# >>> xtoolbox env >>>` … `# <<< xtoolbox env <<<`) to a shell profile:

```sh
# Bash or Zsh (POSIX syntax inferred automatically)
xtoolbox env setup --profile ~/.zshrc

# Fish
xtoolbox env setup --profile ~/.config/fish/config.fish --shell fish

# Force-regenerate snippets and re-sync DATA/bin symlinks
xtoolbox env setup --refresh
```

Or source the generated snippet manually in your profile:

```sh
# POSIX shells (~/.bashrc, ~/.zshrc, ~/.profile)
. "$HOME/.config/xtoolbox/env"
```

```fish
# Fish (~/.config/fish/config.fish)
source "$HOME/.config/xtoolbox/env.fish"
```

## Prefixed Default vs Bare Shims (`env on` / `env off`)

Every symlink inside `DATA/bin` points to `../current/bin/xtoolbox` and dispatches by inspecting `argv[0]`:

| Mode | Symlinks in `DATA/bin` | How You Run Tools |
| --- | --- | --- |
| **Default (`bare_shims = false`)** | `xtoolbox`, `xdev`, `xsim` | `xtoolbox xtool ...`, `xtoolbox swift ...`, `xtoolbox simctl ...` |
| **Bare Shims (`bare_shims = true`)** | `xtoolbox`, `xdev`, `xsim`, `xtool`, `swift`, `simctl` | `xtool ...`, `swift ...`, `simctl ...` directly on `PATH` |

Toggle bare Shims at any time (updates `bare_shims` in `CONFIG/config.toml` and syncs `DATA/bin` symlinks atomically):

```sh
# Enable bare xtool, swift, and simctl shims in DATA/bin
xtoolbox env on

# Disable bare shims (keeps xtoolbox, xdev, and xsim active)
xtoolbox env off
```

::: tip Clean stdout contract
In both prefixed (`xtoolbox <tool>`) and Shim (`argv[0]`) invocations, **stdout belongs exclusively to the wrapped tool**. Any `xtoolbox` diagnostic or interactive update notice writes strictly to stderr.
:::

## Bypassing Shims (`XTOOLBOX_BYPASS`)

If you enable bare Shims and want to invoke the next binary on `PATH` instead of `xtoolbox`'s managed version (or prevent recursive exec loops in custom scripts), set `XTOOLBOX_BYPASS`:

```sh
# Bypass one or more specific shims (comma-separated)
XTOOLBOX_BYPASS=swift swift --version
XTOOLBOX_BYPASS=xtool,simctl simctl list devices

# Bypass all shims
XTOOLBOX_BYPASS=all swift --version
```

Accepted names are `xtool`, `swift`, `simctl`, `xdev`, `xsim`, and `all` (up to 32 entries).

## Shell Completions (`xtoolbox completions`)

`xtoolbox` ships built-in completion scripts for **Bash**, **Zsh**, **Fish**, and **Nushell**.

### Automatic Installation

Auto-detect your active shell (checks `NU_VERSION` first, then `$SHELL`) and install completions into the standard user location plus a copy in `CONFIG/completions/`:

```sh
xtoolbox completions install
```

You can also target a specific shell or install only into `CONFIG/completions/`:

```sh
xtoolbox completions install --shell zsh
xtoolbox completions install --shell fish --json
xtoolbox completions install --shell nushell --config-only
```

### Standard Install Locations

| Shell | User Install Path |
| --- | --- |
| `bash` | `~/.local/share/bash-completion/completions/xtoolbox` |
| `zsh` | `~/.local/share/zsh/site-functions/_xtoolbox` |
| `fish` | `~/.config/fish/completions/xtoolbox.fish` |
| `nushell` | `~/.config/nushell/completions/xtoolbox.nu` |

### Print Completion Script to Stdout

To pipe completions directly or inspect the generated script:

```sh
xtoolbox completions bash
xtoolbox completions zsh
xtoolbox completions fish
xtoolbox completions nushell
```
