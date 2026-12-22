---
status: accepted
date: 2026-12-09
owner-approved: true
---

# `xsim` OCI release contract, Linux `simctl` dispatch, and runtime staging

`xtoolbox` Stage 3 wires managed `xsim` distribution, OCI container engine
onboarding, Linux `simctl`/`xsim` CLI dispatch, host `doctor` readiness checks,
and simulator runtime reference protection while keeping container execution
and Darling/Vulkan internals out of `xtoolbox`.

## Context

Under [ADR-001](0001-product-scope-hard-boundary-and-simctl-parity.md),
`xtoolbox` kept `xsim` hidden behind `"status": "preview"` and returned Stage 3
gated errors on Linux `simctl` / `xsim` commands while `xsim` completed its clean
standalone Rust implementation (`xsim-core`, `xsim-runtime`, `xsim-simctl`,
`xsim-gpud`, `xsim-serve`, `xsim-viewer`, `xsim-cli`) and Stage 4.4 packaging.

With `xsim` `0.1.0-dev` now shipping:

1. A compact, portable Linux x86_64 host tarball (`xsim`, `xsim-gpud`,
   `xsim-serve`, `xsim-viewer`) with minimal glibc/libgcc linkage.
2. Rootless `podman` (default) and `docker` (first-class option) running the
   same digest-pinned OCI runtime image (`ghcr.io/stackflip/xsim-runtime:wave6.27e`)
   plus published GPL-3.0 fork source bundles.
3. Full Apple `xcrun simctl` CLI parity and strict 3-tier `compat audit`
   verification over `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, and `XSIM_STATE_DIR`.

`xtoolbox` Stage 3 unlocks live Linux simulator integration while preserving the
clean process boundary defined in ADR-001.

## Decisions

### 1. Signed `xsim` release and OCI image pin contract

- **`ComponentEntry.oci` (`manifest.rs`):** Adds an optional `OciRuntimePin`
  struct (`repository`, `tag`, `digest` matching `sha256:<64 hex>`, `image_id`
  matching `<64 hex>`, `platform`, plus optional `gpl_source_url`,
  `gpl_source_sha256`, and `gpl_source_bytes`).
- **Channel exposure & release validation:** `RESERVED_COMPONENT_SLOTS` marks
  `ComponentId::Xsim` as `ComponentStatus::Stable`. `xtoolbox-release`
  (`validate_xsim_policy`) enforces that any `"status": "stable"` `xsim` entry
  provides non-empty platform assets, a pinned `oci` record without placeholder
  digests, and non-Apple URLs in `oci.gpl_source_url`.
- **Install & rollback verification (`installer.rs`, `store.rs`):**
  `ComponentStore::active_executable_path` resolves `ComponentId::Xsim` via
  `bin/xsim` (or top-level `xsim`). Before atomic activation or upgrade,
  `installer.rs` executes the bounded smoke check `bin/xsim version --json` and
  rolls back automatically on failure. Offline `xtoolbox rollback xsim`
  restores the prior active version cleanly via `previous.json`.

### 2. OCI container engine onboarding (`Podman` default, `Docker` option)

- **Config persistence (`config.rs`):** Adds `container_engine: Option<ContainerEngine>`
  (`podman` | `docker`) to `CONFIG/config.toml` and surfaces it in
  `xtoolbox status --json`.
- **Deterministic precedence (`xsim::resolve_engine`):**
  1. Explicit flag/argument override (`xtoolbox setup --engine podman|docker`)
  2. Caller environment override (`XSIM_ENGINE`)
  3. Persisted `CONFIG/config.toml` (`container_engine`)
  4. Auto-probe (`probe_host_engines` bounded to 5 s): use `podman` if
     `podman --version` succeeds; else prompt to select `docker` or install
     `podman` when `docker info` is reachable; else prompt to install `podman`.
- **Distro install planning & PolicyKit metadata (`xsim::install_plan_for_distro`):**
  Parses `/etc/os-release` into `DebianUbuntu`, `FedoraRhel`, `Arch`,
  `OpenSuse`, or `Unknown`, returning `cli_sudo_argv`, `gpui_pkexec_argv` with
  PolicyKit action `dev.stackflip.xsim.install-engine`, and packaging expressions
  (`podman | docker.io`).
- **Setup & Doctor (`setup.rs`, `doctor.rs`):** Adds `SetupStep::ContainerEngine`
  to the 7-step `ALL_SETUP_STEPS` onboarding pipeline (`xtoolbox setup --engine`),
  and adds `container_engine` and `xsim_runtime` checks (`11` total checks in
  `xtoolbox doctor --json`).

### 3. Linux `simctl` / `xsim` dispatch and environment seam

- **`dispatch.rs` & `commands.rs`:**
  - On macOS, `xtoolbox which simctl` resolves `/usr/bin/xcrun` and `run_simctl`
    executes `xcrun simctl <args...>`.
  - On non-macOS (Linux), `xtoolbox which simctl`, `xtoolbox which xsim`,
    `xtoolbox simctl <args...>`, bare `argv[0] = simctl` symlink dispatch, and
    `xtoolbox xsim <args...>` resolve `ComponentId::Xsim` (`DATA/tools/xsim/<ver>/bin/xsim`).
    `run_simctl` prepends `"simctl"` before passing caller arguments; `run_xsim`
    forwards arguments directly to `xsim`.
- **Exported environment variables:** Every `xsim` / `simctl` execution injects:
  - `XSIM_APPLE_STORE = DATA/apple`
  - `XSIM_RUNTIMES_DIR = DATA/runtimes`
  - `XSIM_STATE_DIR = STATE/xsim`
  - `XSIM_CONFIG_DIR = CONFIG/xsim`
  - `XSIM_ENGINE = <podman|docker>` (when configured and not already set in the
    caller's environment).

### 4. Prepared runtime discovery and DMG reference protection

- **Runtime discovery (`xsim::discover_ios_runtimes`):** Bounded scan (up to
  `RUNTIME_SCAN_MAX = 64` entries per root) across `DATA/runtimes/` and
  `DATA/runtimes/ios/` reading `prepared-manifest.json` metadata.
- **DMG reference guard (`xtoolbox apple stage-runtime <hash> <version> [--json]`):**
  Validates that `<hash>` identifies an imported `SimulatorRuntimeDmg` in the
  content-addressed Apple Artifact Store, creates `DATA/runtimes/ios/<version>`
  and `STATE/xsim/prefixes/ios-<version>`, and records reference
  `xsim-runtime-<version>` on the backing blob so `xtoolbox apple remove`
  refuses deletion while the staged runtime depends on it. Preparation copies
  every iOS file out of the DMG, so the reference stops protecting the blob once
  the same version and build is fully prepared. `xtoolbox apple list` and the
  desktop app then recommend deleting the DMG. Nothing deletes it by itself.
  Preparing the runtime again, for example after an `xsim` update that changes
  its bridges, still needs the DMG.

## Consequences

- `xtoolbox` remains a pure-Rust static binary (`#![forbid(unsafe_code)]`) with
  zero container-runtime crates, zero `libvulkan`/`ash`/`winit` dependencies, and
  zero hardcoded host paths.
- Users can onboard, verify (`doctor`), boot iOS simulators (`xtoolbox simctl`),
  audit compatibility logs (`xtoolbox xsim compat audit --strict`), update, and
  roll back `xsim` atomically from one signed release manifest.
- Stage 4 (Joint v1.0) converges directly on this contract. Verified locally in
  an isolated `XTOOLBOX_HOME` rehearsal with `xtoolbox 0.1.0-dev` and `xsim 0.1.0-dev`
  (`wave6.27e`): `xtoolbox-release verify-release --verify-binary-format`,
  `setup --engine podman`, `install xsim`, `doctor --json` (`container_engine=ok`,
  `xsim_runtime=ok`), `simctl list runtimes`, `simctl create`, `simctl boot`
  (`7.77 s` cold boot), `simctl io screenshot` (`1170x2532` SpringBoard Home
  screen), bare `simctl list devices --json` (`Booted`), `xtoolbox xsim compat audit --strict`
  (`27` logs, `0` fatal, `0` Tier-1, `0` Tier-2, `28` expected Tier-3), and
  clean `simctl shutdown`/`delete` teardown with zero lingering containers.
