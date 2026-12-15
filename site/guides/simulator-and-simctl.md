---
title: iOS Simulator & simctl
description: Run iOS simulators on Linux via xsim (Podman or Docker) and on macOS via xcrun simctl passthrough, with warm standby, device pools, and one-command xtoolbox run.
---

# iOS Simulator & `simctl`

`xtoolbox` implements Apple's **`xcrun simctl` interface** rather than inventing a custom simulator CLI (ADR-001 & ADR-004). Scripts, IDEs, and coding agents that expect standard `simctl` commands and JSON payloads work across macOS and Linux.

## macOS Passthrough vs Linux `xsim`

| Platform | `xtoolbox simctl ...` / `simctl ...` | `xtoolbox which simctl` | Notes |
| --- | --- | --- | --- |
| **macOS** | Delegates directly to `/usr/bin/xcrun simctl` | `/usr/bin/xcrun` | Zero container overhead; uses native CoreSimulator. |
| **Linux (`x86_64`)** | Dispatches to active `xsim` (`bin/xsim simctl ...`) | `DATA/tools/xsim/<ver>/bin/xsim` | Runs digest-pinned `xsim` OCI runtime via Podman (default) or Docker. |

Every Linux `xtoolbox simctl` and `xtoolbox xsim` invocation automatically exports the `XSIM_*` contract (`XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`, `XSIM_CONFIG_DIR`, and `XSIM_ENGINE`) pointing into your `xtoolbox` directories. See [Configuration & Environment](/reference/configuration-and-env#xsim-env) for details.

## Container Engine Selection (Linux)

`xsim` runs its digest-pinned OCI runtime image using **rootless Podman** by default, with **Docker** supported as a first-class option.

Engine resolution follows strict deterministic precedence:

1. Explicit CLI flag (`xtoolbox setup --engine podman|docker`)
2. Environment variable (`XSIM_ENGINE=podman` or `XSIM_ENGINE=docker`)
3. Persisted `container_engine` in `CONFIG/config.toml`
4. Bounded host auto-probe (5 s timeout): selects `podman` if `podman --version` succeeds, else prompts for `docker` (if `docker info` succeeds) or Podman installation.

```sh
# Persist Podman (default) or Docker
xtoolbox setup --engine podman
xtoolbox setup --engine docker

# Or set via local RPC daemon
xtoolbox rpc engine.set --params '{"engine":"podman"}'
```

::: tip Switching engines cleanly
Because rootless Podman uses subuid ownership for simulator device data, create separate simulator devices when testing both Podman and Docker on the same machine.
:::

## Arch-Aware Runtime Recommendations

During Linux onboarding (`xtoolbox setup --ios-runtime <ver>`), `xtoolbox` recommends the native iOS Simulator runtime for your host architecture while letting you override explicitly:

- **`x86_64` hosts:** Recommends **`iOS 26.5`** for native `x86_64` execution speed (`iOS 27.x` is available as an experimental `arm64` option).
- **`arm64` (`aarch64`) hosts:** Recommends **`iOS 27.x`** natively ahead of `iOS 26.5`.

Stage an imported or downloaded runtime DMG with reference protection:

```sh
xtoolbox apple download 26.5 --kind simulator --arch x86_64
xtoolbox apple stage-runtime <dmg-sha256-prefix> 26.5
```

## Common `simctl` Workflows

Run prefixed (`xtoolbox simctl ...`) or bare (`simctl ...` after `xtoolbox env on`):

```sh
# List runtimes and devices in Apple's JSON format
xtoolbox simctl list runtimes --json
xtoolbox simctl list devices --json

# Create, boot, and capture a screenshot
xtoolbox simctl create "iPhone 16 Pro" com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro
xtoolbox simctl boot "iPhone 16 Pro"
xtoolbox simctl bootstatus "iPhone 16 Pro"
xtoolbox simctl io "iPhone 16 Pro" screenshot screen.png

# Warm standby & instant resume
xtoolbox simctl prewarm "iPhone 16 Pro"
xtoolbox simctl standby "iPhone 16 Pro"

# Open URLs, inspect apps, manage keychain certificates
xtoolbox simctl openurl booted https://xtoolbox.dev
xtoolbox simctl listapps booted
xtoolbox simctl keychain booted add-root-cert ./dev-ca.pem

# Shut down or delete
xtoolbox simctl shutdown booted
xtoolbox simctl delete "iPhone 16 Pro"
```

### `xsim`-Specific Commands (`xtoolbox xsim`)

Use `xtoolbox xsim` for simulator host utilities beyond standard `simctl`:

```sh
# Open interactive desktop viewer window on Linux
xtoolbox xsim viewer <device>

# Run strict 3-tier compatibility log audit
xtoolbox xsim compat audit --strict

# Manage multi-device standby pools (CI & parallel agents)
xtoolbox xsim pool status --json
xtoolbox xsim pool lease --owner ci-job-42 --json
xtoolbox xsim pool release <lease-id> --json
```

## One-Command App Launch (`xtoolbox run`)

`xtoolbox run` orchestrates the complete simulator loop—device selection, boot + `bootstatus`, optional app termination, install, launch (with automatic cold-boot retry), URL opening, and screenshot capture—in a single command:

```sh
xtoolbox run --app ./build/MyApp.app

# Target a specific device, restart existing process, open a deep link, and capture a screenshot
xtoolbox run \
  --app ./build/MyApp.app \
  --device "iPhone 16 Pro" \
  --terminate-existing \
  --open-url "myapp://onboarding" \
  --screenshot ./artifacts/launch.png \
  --json
```

Pass app launch arguments after `--`:

```sh
xtoolbox run --app ./build/MyApp.app -- --uitesting --reset-state
```

### How `xtoolbox run` Works

- **Bundle ID discovery:** Reads `<app>/Info.plist` (XML or binary plist, bounded to 1 MiB) for `CFBundleIdentifier` unless overridden with `--bundle-id <id>`.
- **Smart device selection:** When `--device` is omitted, prefers an already `Booted` (or `Standby`) available device before falling back to the first available `Shutdown` device.
- **Cold-boot launch retry:** Automatically retries transient SpringBoard / FrontBoard startup errors (`FBSOpenApplicationService`, `FBSSystemService`, `Service not available`, `timeout`) using bounded backoff (`2 s`, `5 s`, `8 s`, `10 s`, `10 s`).
- **Screenshot settle delay:** Waits `1500 ms` by default before taking `--screenshot` so the initial frame settles. Override with `XTOOLBOX_SCREENSHOT_DELAY_MS` (`0` to `10000` ms).
- **Dry-run preview:** Pass `--dry-run --json` to inspect the selected device and exact step plan without booting or installing anything.
