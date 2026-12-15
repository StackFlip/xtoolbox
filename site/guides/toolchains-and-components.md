---
title: Toolchains & Components
description: Install, update, pin, and roll back managed Components (xtoolbox, xtool, swift, xsim, xdev), use .xtool-version per-project pins, and switch between stable and nightly Channels.
---

# Toolchains & Components

`xtoolbox` manages five versioned Components from a single minisign-signed Manifest (`manifest.json`), keeping every version isolated on disk with atomic Activation and offline Rollback.

## Managed Components

| Component | Purpose | Storage Location |
| --- | --- | --- |
| `xtoolbox` | The Toolbox static binary itself | `DATA/versions/<ver>/bin/xtoolbox` |
| `xtool` | Pinned `xtool` Linux AppImage (`x86_64` / `aarch64`) | `DATA/tools/xtool/<ver>/` |
| `swift` | Isolated Swift toolchain managed via `swiftly` | `DATA/tools/swift/` (`SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR`) |
| `xsim` | Linux iOS Simulator host binaries + pinned OCI runtime image | `DATA/tools/xsim/<ver>/bin/xsim` |
| `xdev` | Sibling CLI to build, test, debug, and run iOS apps | `DATA/tools/xdev/<ver>/bin/xdev` |

### `xtool`

`xtoolbox` pins exact SHA-256 digests and byte lengths for `xtool` Linux AppImages in the signed Manifest. When you run `xtoolbox xtool ...` (or bare `xtool` after `xtoolbox env on`), `xtoolbox`:

- Prepends the isolated managed Swift `bin/` directory to `PATH` and exports `SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR`.
- Automatically sets `APPIMAGE_EXTRACT_AND_RUN=1` when `/dev/fuse` is absent (unless you already set it).
- Supports `.zsync` rolling delta transfers layered onto resumable HTTP Range downloads during upgrades, with fail-closed SHA-256 verification and automatic full-archive fallback.

### `swift` (Isolated `swiftly`)

In v1, `xtoolbox` always manages Swift through an isolated copy of Apple's official `swiftly` binary under `DATA/tools/swift/` behind an internal `SwiftProvider` interface. It does not inspect or modify a host/system Swift installation, keeping your iOS cross-compilation toolchain reproducible across Linux distributions.

### `xsim`

On Linux `x86_64`, `xtoolbox install xsim` downloads the signed `xsim` host package, smoke-checks `bin/xsim version --json`, and verifies the Manifest's `OciRuntimePin` metadata (`repository`, `tag`, `digest`, `image_id`, `platform`, and GPL source pin). See [iOS Simulator & `simctl`](/guides/simulator-and-simctl) for runtime details.

### `xdev` {#xdev}

`xdev` builds, tests, debugs, and runs iOS apps from the command line on Linux and macOS across simulators, iPhones, and iPads. Install and invoke it through `xtoolbox`:

```sh
xtoolbox install xdev
xdev --version       # DATA/bin/xdev is active by default
xtoolbox xdev doctor # Equivalent prefixed invocation
```

`xtoolbox` automatically wires `xdev` to your managed `xtool`, Swift, `simctl`, and Darwin SDK paths (plus `APPIMAGE_EXTRACT_AND_RUN=1` when `/dev/fuse` is absent). See [Variables Exported to Sibling `xdev`](/reference/configuration-and-env#variables-exported-to-sibling-xdev) for the full list.

## Installing, Updating & Inspecting Components

```sh
# Install a component from the active Channel Manifest
xtoolbox install xtool
xtoolbox install swift
xtoolbox install xsim
xtoolbox install xdev

# Install a specific version (if present in the Manifest)
xtoolbox install xtool 1.24.0

# Check available updates without applying changes
xtoolbox update --check
xtoolbox update --check --json

# Update all unpinned components (or specific ones)
xtoolbox update
xtoolbox update xtool swift

# Inspect the resolved executable path for any wrapped tool
xtoolbox which xtool
xtoolbox which swift
xtoolbox which simctl
xtoolbox which xdev --json
```

For all `install` and `update` flags (including `--channel`, `--offline`, `--preview`, `--no-smoke`, and `--manifest-url`), see [CLI & Schema Reference](/reference/cli-commands#lifecycle-inspection).

## Pinning & Unpinning Versions

Hold a Component at a specific version in `CONFIG/config.toml` so `xtoolbox update` skips it:

```sh
xtoolbox pin xtool 1.24.0
xtoolbox pin swift 6.4.3

# Remove a pin
xtoolbox unpin xtool
# Equivalent flag form:
xtoolbox pin xtool --unset
```

When a cached Manifest is present for your Channel, `xtoolbox pin`, `unpin`, and `status` automatically evaluate the Manifest's `compat` matrix and emit warnings on stderr if pinned versions are known to be incompatible.

## Offline Rollback

Every atomic Activation records the displaced version in `previous.json` and retains older installs (default `keep_versions = 2`, configurable from `1` to `16` in `CONFIG/config.toml`).

To restore the previous version immediately with zero network access:

```sh
xtoolbox rollback xtool
xtoolbox rollback xsim --json
```

## Per-Project `.xtool-version` Pins

Commit a `.xtool-version` file in your repository root to override global active component versions per project without modifying `CONFIG/config.toml`.

`xtoolbox` walks ancestor directories from your current working directory (up to 64 levels, max 4 KiB file size) and applies `.xtool-version` to `xtoolbox which`, prefixed/Shim tool dispatch, and `xtoolbox run`.

### Single-Tool Bare Syntax (Pins `xtool`)

```text
# Pin xtool for this repository
1.24.0
```

### Multi-Component Key-Value Syntax

```text
# Supported keys: xtool, swift, xsim, xdev
xtool = "1.24.0"
swift = "6.4.3"
xsim = "0.1.0-dev"
xdev = "0.1.0-dev"
```

- Blank lines and `#` comments (full-line or ` #` inline) are ignored.
- Bare and `key = value` syntax cannot be mixed in the same file.
- If a pinned version is not yet installed locally, `xtoolbox` fails explicitly with an actionable `xtoolbox install <component> <version>` error rather than silently falling back.
- Run `xtoolbox status` inside your project directory to see the active `project_pins` file.

## Channels (`stable` vs `nightly`) & Background Checks

- **`stable`:** Promoted releases vetted on `nightly` first.
- **`nightly`:** Scheduled builds from `main`.

If `channel` is omitted from `CONFIG/config.toml`, `xtoolbox` infers `nightly` when the running version contains `"nightly"`, and `stable` otherwise.

On interactive terminals, `xtoolbox` spawns a detached `xtoolbox update --check --background` at most once every 24 hours and prints a brief stderr notice when a newer Toolbox version is available. Background checks and notices are automatically suppressed when stderr is not a TTY, when `--json` or `--dry-run` is passed, when `CI` is set, or when `XTOOLBOX_NO_UPDATE_CHECK=1`.
