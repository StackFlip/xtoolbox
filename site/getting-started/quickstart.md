---
title: Quickstart
description: Run xtoolbox setup, doctor, and status to verify your host, pick a container engine, and inspect active components.
---

# Quickstart

After installing `xtoolbox`, three commands cover day-one onboarding and ongoing health checks: `setup`, `doctor`, and `status`. Every command accepts `--json` for clean, machine-readable stdout.

## 1. Run Onboarding (`xtoolbox setup`)

`xtoolbox setup` is an idempotent, resumable 7-step wizard backed by `STATE/setup.json`. Completed steps are skipped on subsequent runs unless you pass `--redo <step>`.

```sh
xtoolbox setup
```

### The 7 Setup Steps

| Step | `--redo` Name | What It Does |
| --- | --- | --- |
| 1. Doctor | `doctor` | Runs fast host diagnostics before making changes. |
| 2. Components | `components` | Verifies cached signed Manifest integrity and managed component readiness (`xtool`, `swift`, `xsim`, `xdev`). |
| 3. Container Engine | `container_engine` | Checks Linux OCI runtime (`podman` default, `docker` option) and persists `container_engine` in `CONFIG/config.toml`. |
| 4. Shell | `shell` | Atomically generates `CONFIG/env` and `CONFIG/env.fish` PATH snippets. |
| 5. Apple | `apple` | Checks Apple Artifact Store readiness (`Xcode.xip` / iOS runtime DMGs) and Linux Darwin SDK state. |
| 6. Apple Login | `apple_login` | Probes OS keyring / Apple Account readiness (non-fatal if you import artifacts offline). |
| 7. Verify | `verify` | Confirms required onboarding state is complete. |

### Linux Setup Options

On Linux, you can pre-select the OCI container engine and default iOS Simulator runtime without prompts:

```sh
# Select Podman (default) or Docker and prefer iOS 26.5 (recommended on x86_64)
xtoolbox setup --engine podman --ios-runtime 26.5

# On Linux arm64 hosts, iOS 27.x is recommended natively
xtoolbox setup --engine podman --ios-runtime 27.x

# Re-run a single step after installing a missing dependency
xtoolbox setup --redo container_engine
```

::: warning Do not run `xtoolbox setup` as root
`xtoolbox setup` enforces a `geteuid() == 0` guard and refuses to run as root (for both live runs and `--dry-run`). Always run setup as your regular user account.
:::

### macOS Setup Preview (`--dry-run`)

On macOS, `xtoolbox` includes offline host diagnostics and compatibility planning driven by the bundled `compatibility.json` matrix (ADR-0006):

```sh
xtoolbox setup --dry-run
xtoolbox setup --dry-run --xcode 26.6 --ios-runtime 26.5 --json
```

Pass `--allow-unverified` alongside `--dry-run` to preview an uncataloged Xcode or runtime pair while still enforcing hard macOS minimum/maximum constraints. Dry runs never contact the network, skip background update notices, and leave the host untouched.

::: info Current macOS provisioning scope
Host discovery (`macos_host`, `rosetta`, `xcode_installation`, `macos_sim_runtimes`, `macos_compat_plan`), offline compatibility planning via `xtoolbox setup --dry-run`, `xtoolbox doctor`, `xtoolbox env setup`, and `xtoolbox simctl` passthrough to Apple's installed `xcrun simctl` all work today. Live `xtoolbox setup` (and automatic post-install setup in `install.sh`) is blocked on macOS (returning an actionable error without touching disk) until automated Xcode expansion and runtime installation finish Mac verification; see [Release Gates](/reference/security-and-updates#release-gates-verification-transparency).
:::

## 2. Inspect Host Health (`xtoolbox doctor`)

`xtoolbox doctor` runs fast (`< 2 s`) host, storage, component, and simulator readiness checks without booting containers or VMs:

```sh
xtoolbox doctor
xtoolbox doctor --json
```

### Diagnostic Checks

- **Linux (11 checks):** `os_arch`, `disk_space`, `fuse_appimage` (notes automatic `APPIMAGE_EXTRACT_AND_RUN=1` fallback when `/dev/fuse` is absent), `usbmuxd`, `aria2c`, `upstream_xtool_state` (`~/.config/xtool`, read-only), `upstream_swiftpm_state` (`~/.swiftpm`, read-only), `components`, `compat`, `container_engine`, and `xsim_runtime`.
- **macOS (16 checks):** Runs the 11 base checks plus `macos_host`, `rosetta`, `xcode_installation`, `macos_sim_runtimes`, and `macos_compat_plan`.

`doctor` exits with `0` when no check fails (warnings are non-fatal) and `2` if any check reports `fail`.

::: tip Channel change warning
If you change `channel` in `CONFIG/config.toml`, run `xtoolbox update --check` to refresh the signed Manifest cache pair (`CACHE/manifest.json` and `CACHE/manifest.json.minisig`). Until refreshed, `doctor` warns on the channel mismatch and `setup` marks `components` as requiring action.
:::

## 3. Check Active Versions & Paths (`xtoolbox status`)

`xtoolbox status` reports the running Toolbox version, effective Channel, Swift provider (`isolated-swiftly`), persisted container engine, bare Shim state, any active per-project `.xtool-version` pins, resolved XDG/`XTOOLBOX_HOME` directories, active/pinned Component versions, and any compatibility warnings:

```sh
xtoolbox status
xtoolbox status --json
```

## Next Steps

- Wire `DATA/bin` and shell completions in [Shell & Completions](/getting-started/shell-and-completions).
- Install managed Components (`xtool`, `swift`, `xsim`, `xdev`) in [Toolchains & Components](/guides/toolchains-and-components).
- Import or download Apple Artifacts in [Apple Artifact Store](/guides/apple-artifact-store).
