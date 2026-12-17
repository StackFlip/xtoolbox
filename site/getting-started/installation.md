---
title: Installation
description: Install xtoolbox on Linux (x86_64, aarch64) or macOS (Apple Silicon, Intel) with optional strict minisign signature verification.
---

# Installation

`xtoolbox` distributes as a single static musl binary on Linux (`x86_64` and `aarch64`, with no FUSE or glibc pinning) and native binaries on macOS (Apple Silicon and Intel).

## Quick Install

::: code-group

```sh [Nightly (Developer Preview)]
curl -fsSL https://xtoolbox.dev/install.sh | XTOOLBOX_CHANNEL=nightly sh
```

```sh [Strict minisign (Nightly)]
curl -fsSL https://xtoolbox.dev/install.sh | XTOOLBOX_CHANNEL=nightly XTOOLBOX_REQUIRE_SIGNATURE=1 sh
```

```sh [Stable (Coming in v1.0)]
# Stable is not published yet; use Nightly for Developer Preview
curl -fsSL https://xtoolbox.dev/install.sh | sh
```

:::

If `minisign` is on `PATH`, `install.sh` automatically verifies `SHA256SUMS.minisig` against StackFlip's embedded public key before downloading the release archive. Setting `XTOOLBOX_REQUIRE_SIGNATURE=1` fails closed whenever `minisign` is absent. You can combine variables freely (for example `XTOOLBOX_CHANNEL=nightly XTOOLBOX_REQUIRE_SIGNATURE=1 sh`). See [Security, Verification & Updates](/reference/security-and-updates#minisign-trust-model) for the full trust chain.

## Desktop App (`xtoolbox-app`) {#desktop-app}

Prefer a visual interface? Download the standalone GPUI desktop client alongside the `xtoolbox` CLI (`xtoolbox-app` automatically connects to `xtoolbox serve` over `0600 STATE/rpc.sock`). Each package bundles both `xtoolbox-app` and the isolated `xtoolbox-apple-auth` WebView helper.

<DesktopDownloads />

### Linux (`.AppImage` or `.tar.gz`)

```sh
chmod +x xtoolbox-app-linux-x86_64.AppImage
./xtoolbox-app-linux-x86_64.AppImage
```

On minimal containers or hosts without `/dev/fuse`, pass `--appimage-extract-and-run` (or set `APPIMAGE_EXTRACT_AND_RUN=1`).

### macOS (`.dmg` or `.tar.gz`)

Open `xtoolbox-app-macos-aarch64.dmg` (Apple Silicon) or `xtoolbox-app-macos-x86_64.dmg` (Intel) and drag `xtoolbox.app` into `/Applications`.

### Verify Desktop Checksums

```sh
minisign -Vm xtoolbox-app-SHA256SUMS -P RWRnWsxbtW+bAQOUz+x4G/QwZuaQHKS+QxKnklz8K40gr3lqXBZfYAaH
sha256sum -c xtoolbox-app-SHA256SUMS --ignore-missing
```

Latest alias URLs are also available under `https://xtoolbox.dev/releases/latest/<filename>`.

## Platform Support

| Platform | Target Triple | Notes |
| --- | --- | --- |
| Linux `x86_64` | `x86_64-unknown-linux-musl` | Static musl binary; full `xtool`, Swift, `xdev`, and `xsim` support. |
| Linux `aarch64` | `aarch64-unknown-linux-musl` | Static musl binary; `xtool`, Swift, and `xdev` supported (`xsim` currently ships Linux `x86_64` assets only). |
| macOS Apple Silicon | `aarch64-apple-darwin` | Native binary; `install.sh` probes `sysctl -in hw.optional.arm64` so Rosetta shells still fetch `aarch64`. |
| macOS Intel | `x86_64-apple-darwin` | Native binary with `xcrun simctl` passthrough. |

## What `install.sh` Does

1. Detects OS and CPU architecture (including Apple Silicon under Rosetta) and resolves `latest` for the chosen Channel unless `XTOOLBOX_VERSION` is pinned.
2. Verifies `SHA256SUMS` (and `SHA256SUMS.minisig` when `minisign` is available or required), downloads `xtoolbox-<os>-<arch>.tar.gz`, checks its exact SHA-256, and rejects unsafe archive entries or oversized payloads.
3. Stages `DATA/versions/<version>/bin/xtoolbox` with `.install-complete.json`, records `active.json` / `previous.json`, and atomically updates `DATA/current` and `DATA/bin/{xtoolbox,xdev,xsim}`.
4. On Linux, runs `xtoolbox setup --from-installer` (unless `XTOOLBOX_SKIP_SETUP=1`), where the compiled binary verifies `manifest.json` using pure-Rust Ed25519 minisign. On macOS, live `xtoolbox setup` is skipped (use `xtoolbox env setup`, `xtoolbox doctor`, or `xtoolbox setup --dry-run` until ADR-0006 macOS provisioning is enabled).

## Isolated & Scripted Installs

Pass installer options as environment variables to `sh`. For CI or sandboxed setups without interactive onboarding:

```sh
curl -fsSL https://xtoolbox.dev/install.sh | \
  XTOOLBOX_HOME="$HOME/xtoolbox-sandbox" \
  XTOOLBOX_SKIP_SETUP=1 \
  sh
```

Common options include `XTOOLBOX_CHANNEL`, `XTOOLBOX_VERSION`, `XTOOLBOX_REQUIRE_SIGNATURE`, `XTOOLBOX_HOME`, `XTOOLBOX_DATA_DIR`, `XTOOLBOX_INSTALL_BIN_DIR`, and `XTOOLBOX_SKIP_SETUP`. See the full list in [Configuration & Environment](/reference/configuration-and-env#xtoolbox-env).

## Verify the Installation

Wire `DATA/bin` into your shell (see [Shell & Completions](/getting-started/shell-and-completions)) and check the binary:

```sh
xtoolbox --version
xtoolbox doctor
```

## Uninstalling (`implode`)

Remove all `xtoolbox`-owned directories (`DATA`, `CACHE`, `CONFIG`, and `STATE`) cleanly without touching `$HOME`, `~/.config/xtool`, or `~/.swiftpm`:

```sh
xtoolbox implode
```

For non-interactive removal, optionally stripping fenced `# >>> xtoolbox env >>>` blocks from your shell profiles (repeatable up to 16 times):

```sh
xtoolbox implode --yes --profile ~/.zshrc --profile ~/.bashrc
```
