---
title: Configuration & Environment
description: Reference for CONFIG/config.toml keys, .xtool-version project pins, and every XTOOLBOX_*, XSIM_*, ASC_*, and SWIFTLY_* environment variable.
---

# Configuration & Environment

## `CONFIG/config.toml`

`xtoolbox` reads user configuration from `CONFIG/config.toml` (default `~/.config/xtoolbox/config.toml`, bounded to `64 KiB`). Unknown keys are rejected (`deny_unknown_fields`) so typos fail loudly instead of being ignored.

### Example

```toml
channel = "stable"
keep_versions = 2
bare_shims = false
container_engine = "podman"
preferred_ios_runtime = "26.5"

[pins]
xtool = "1.24.0"
swift = "6.4.3"
```

### Schema

| Key | Type | Default | Constraints & Behavior |
| --- | --- | --- | --- |
| `channel` | `"stable" \| "nightly"` | *(inferred)* | Manifest Channel override. When omitted, versions containing `"nightly"` use `nightly`; all others use `stable`. |
| `manifest_url` | `string` | *(Channel default)* | Explicit `manifest.json` URL override (default `https://xtoolbox.dev/manifests/<channel>/manifest.json`). Must be non-empty when set. |
| `keep_versions` | `integer` | `2` | Number of versions retained per Component after upgrades (`1` to `16`). |
| `bare_shims` | `boolean` | `false` | Whether optional bare `PATH` symlinks (`xtool`, `swift`, `simctl`) are managed in `DATA/bin` alongside `xtoolbox`, `xdev`, and `xsim`. Toggled by `xtoolbox env on\|off`. |
| `pins` | `table<component, string>` | `{}` | Per-component version pins (`xtoolbox`, `xtool`, `swift`, `xsim`, `xdev`) managed by `xtoolbox pin` / `unpin`. |
| `container_engine` | `"podman" \| "docker"` | *(unset)* | Persisted Linux OCI container engine preference for `xsim`. |
| `preferred_ios_runtime` | `string` | *(unset)* | Persisted default iOS Simulator runtime version (must start with an ASCII digit, e.g. `"26.5"` or `"27.0"`). |

## Per-Project `.xtool-version`

Placed in a repository directory (discovered up to 64 ancestors, max `4 KiB`). Accepts either:

- A single bare version line (pinning `xtool`), or
- One or more `key = value` lines for `xtool`, `swift`, `xsim`, `xdev` (optional single or double quotes, `#` comments ignored).

See [Toolchains & Components](/guides/toolchains-and-components#per-project-xtool-version-pins) for examples and resolution rules.

---

## Environment Variables

### `XTOOLBOX_*` — Paths, Installer & Runtime Behavior {#xtoolbox-env}

| Variable | Used By | Description |
| --- | --- | --- |
| `XTOOLBOX_HOME` | CLI, `install.sh`, Desktop | Unified absolute root collapsing `data`, `cache`, `config`, and `state`. |
| `XTOOLBOX_DATA_DIR` | CLI, `install.sh`, Desktop | Explicit absolute override for `DATA` (highest precedence). |
| `XTOOLBOX_CACHE_DIR` | CLI, Desktop | Explicit absolute override for `CACHE`. |
| `XTOOLBOX_CONFIG_DIR` | CLI, Desktop | Explicit absolute override for `CONFIG`. |
| `XTOOLBOX_STATE_DIR` | CLI, Desktop | Explicit absolute override for `STATE`. |
| `XTOOLBOX_BYPASS` | Shim dispatch | Comma-separated Shim names (`xtool`, `swift`, `simctl`, `xdev`, `xsim`, or `all`; max 32) to skip and resolve from the rest of `PATH`. |
| `XTOOLBOX_NO_UPDATE_CHECK` | CLI | Set to `1` to disable 24-hour background update checks and interactive TTY notices (also disabled when `CI` is set). |
| `XTOOLBOX_SCREENSHOT_DELAY_MS` | `xtoolbox run` | Settle delay in milliseconds before `--screenshot` capture (default `1500`, clamped to `0..=10000`). |
| `XTOOLBOX_DARWIN_SDK` | `xdev`, `lldb-setup` | Explicit Darwin SDK bundle path override (defaults to `~/.swiftpm/swift-sdks/darwin.artifactbundle` when present). |
| `XTOOLBOX_XSIM_BIN` | Linux `simctl` / `xsim` | Highest-precedence override for the `xsim` executable path. |
| `XTOOLBOX_CHANNEL` | `install.sh` | Installer Channel (`stable` or `nightly`). |
| `XTOOLBOX_VERSION` | `install.sh` | Explicit release version to install (`latest` by default). |
| `XTOOLBOX_RELEASE_BASE_URL` | `install.sh`, `setup-xsim` | Release root URL (default `https://xtoolbox.dev/releases`; HTTPS or loopback HTTP only). |
| `XTOOLBOX_REQUIRE_SIGNATURE` | `install.sh` | Set to `1` to fail closed if `minisign` is not available on `PATH`. |
| `XTOOLBOX_MINISIGN_PUBKEY` | `install.sh` | Override base64 minisign public key used to verify `SHA256SUMS.minisig`. |
| `XTOOLBOX_INSTALL_BIN_DIR` | `install.sh` | Optional absolute directory for extra `xtoolbox`, `xdev`, and `xsim` symlinks. |
| `XTOOLBOX_SKIP_SETUP` | `install.sh` | Set to `1` to skip running `xtoolbox setup --from-installer`. |
| `XTOOLBOX_SYSCTL_BIN` | `install.sh` | Override `/usr/sbin/sysctl` path for macOS Rosetta `hw.optional.arm64` probing. |

#### Variables Exported to Sibling `xdev`

When running `xtoolbox xdev` (or the `xdev` Shim), `xtoolbox` exports `XTOOLBOX_DATA_DIR`, `XTOOLBOX_CACHE_DIR`, `XTOOLBOX_XTOOL`, `XTOOLBOX_SWIFT`, `XTOOLBOX_SIMCTL`, and (when present) `XTOOLBOX_DARWIN_SDK` into the child process environment.

### `XSIM_*` — Linux Simulator Contract {#xsim-env}

| Variable | Direction | Description |
| --- | --- | --- |
| `XSIM_APPLE_STORE` | Exported by `xtoolbox` | Path to `DATA/apple` content-addressed Apple Artifact Store. |
| `XSIM_RUNTIMES_DIR` | Exported by `xtoolbox` | Path to `DATA/runtimes` prepared simulator runtimes. |
| `XSIM_STATE_DIR` | Exported by `xtoolbox` | Path to `STATE/xsim` mutable simulator prefixes and device state. |
| `XSIM_CONFIG_DIR` | Exported by `xtoolbox` | Path to `CONFIG/xsim` persisted `xsim` configuration. |
| `XSIM_ENGINE` | Input / Exported | Selects or overrides Linux OCI engine (`podman` or `docker`). Overrides `CONFIG/config.toml` when set by caller. |
| `XSIM_BIN` | Input override | Override path for the `xsim` executable when `XTOOLBOX_XSIM_BIN` is unset. |

### `ASC_*` — App Store Connect Upload (`xtoolbox upload`) {#asc-env}

| Variable | Mode | Description |
| --- | --- | --- |
| `ASC_KEY_ID` | Public API v1 | 10-character App Store Connect API Key ID (`kid`). |
| `ASC_ISSUER_ID` | Public API v1 (Team) | Team API Key Issuer UUID (`iss`). Omitted for Individual API Keys (or ignored with `--individual`). |
| `ASC_PRIVATE_KEY_PATH` | Public API v1 | Path to PKCS#8 EC P-256 `AuthKey_*.p8` private key file. |
| `ASC_MYACINFO` | `iris` web cookies | Apple `myacinfo` session cookie (never logged or printed). |
| `ASC_ITCTX` | `iris` web cookies | Optional Apple `itctx` context cookie (never logged or printed). |

### Upstream Tool Variables Managed Automatically

| Variable | Managed By | Description |
| --- | --- | --- |
| `SWIFTLY_HOME_DIR` | `xtoolbox` (`swift` / `xtool` / `xdev`) | Pinned to `DATA/tools/swift/home` to isolate managed Swift from host installations. |
| `SWIFTLY_BIN_DIR` | `xtoolbox` (`swift` / `xtool` / `xdev`) | Pinned to `DATA/tools/swift/bin` and prepended to child `PATH`. |
| `APPIMAGE_EXTRACT_AND_RUN` | `xtoolbox` (`xtool` / `xdev` on Linux) | Automatically set to `1` when `/dev/fuse` does not exist and the variable is unset. |
