---
status: accepted
date: 2026-12-09
owner-approved: true
---

# Per-project `.xtool-version` pins, one-command `xtoolbox run`, and local `xtoolbox serve` RPC daemon

This record specifies three developer-workflow extensions layered cleanly onto
`xtoolbox`'s Stage 1–3 architecture with zero new Cargo dependencies and zero
unsafe code (`#![forbid(unsafe_code)]`).

## Context

With [ADR-004](0004-xsim-oci-release-contract-and-linux-simctl.md) enabling
managed `xsim` installation, `Podman`/`Docker` onboarding, and Linux `simctl`
dispatch, developers need three ergonomic capabilities built on top of the
existing stores and seams:

1. Repository-local toolchain reproducibility without mutating global
   `CONFIG/config.toml` pointers.
2. One-command simulator boot + install + launch (`xtoolbox run`) that handles
   cold-boot `SpringBoard` / `FrontBoard` initialization cleanly.
3. A local IPC surface (`STATE/rpc.sock`) exposing read/plan/onboarding actions
   so post-v1 UI frontends (GPUI) drive `xtoolbox` without duplicating CLI or
   business logic.

## Decisions

### 1. Per-project `.xtool-version` discovery and override precedence

- **Discovery (`project::discover_project_pins`):** Walks ancestors from the
  invocation working directory up to `PROJECT_SEARCH_DEPTH_MAX = 64` for
  `.xtool-version` (bounded by `PROJECT_PIN_BYTES_MAX = 4_096`).
- **Syntax (`project::parse_project_pins`):**
  - Supports a single bare version line (pinning `xtool`), or `key = value`
    lines for `xtool`, `swift`, and `xsim` (ignoring blank lines and `#`
    comments, validating versions with `validate_version_str`, rejecting
    mixed formats, duplicate keys, or unknown components).
- **Resolution precedence (`store::resolve_effective_executable`):**
  `.xtool-version` project pin overrides the global active pointer for
  `xtoolbox which`, prefixed/shim execution (`xtool`, `swift`, `simctl`,
  `xsim`), and `xtoolbox run`. If the pinned version is not installed, `xtoolbox`
  fails explicitly with an actionable `xtoolbox install <component> <version>`
  diagnostic rather than silently falling back. `xtoolbox status [--json]`
  surfaces active `project_pins` when present.

### 2. One-command `xtoolbox run` (`runner.rs`, `cmd_stage4.rs`)

- **Usage:** `xtoolbox run --app <path.app> [--device <udid|name|booted>] [--bundle-id <id>] [--terminate-existing] [--screenshot <path>] [--open-url <url>] [--dry-run] [--json] [-- <launch-args...>]`.
- **Plist inspection (`read_app_bundle_id`):** Bounded-reads `<app>/Info.plist`
  (up to `INFO_PLIST_BYTES_MAX = 1 MiB`, XML or binary plist) to extract
  `CFBundleIdentifier` unless overridden via `--bundle-id`.
- **Target selection (`select_target_device`):** Parses `simctl list devices --json`,
  preferring a `Booted` available device when `--device` is omitted (else first
  available `Shutdown` device), matching `"booted"`, or matching exact `udid` /
  device `name`.
- **Step plan & cold-boot launch retry (`build_run_steps`, `build_run_steps_with_options`, `execute_launch_with_retry`):**
  - Plans `boot` + `bootstatus` when `state != "Booted"`, optional best-effort
    `terminate` when `--terminate-existing` is passed, `install`, `launch`,
    optional `openurl` when `--open-url <url>` is passed, and optional
    `screenshot` (waiting `5 s` after launch/`openurl` before capturing) when
    `--screenshot <path>` is passed.
  - When `simctl launch` runs immediately after a cold `bootstatus`, `SpringBoard`
    / `FrontBoard` (`FBSOpenApplicationService`) may return a transient launch
    error while completing startup. `execute_launch_with_retry` retries
    transient launch errors (`FBSOpenApplicationService`, `FBSSystemService`,
    `Service not available`, `timeout`) with bounded backoff
    (`LAUNCH_RETRY_DELAYS_SECS = [2, 5, 8, 10, 10]`) while failing immediately on
    permanent errors.

### 3. Local JSON RPC daemon & CLI (`xtoolbox serve`, `xtoolbox rpc`, `rpc.rs`, `cmd_stage4.rs`)

- **Socket seam:** Serves line-delimited JSON (`NDJSON`, `RPC_PROTOCOL_VERSION = 1`,
  max `64 KiB` per request line, bounded `RPC_RESPONSE_BYTES_MAX` client reads)
  over `STATE/rpc.sock` (or `--socket <path>`) with directory permissions
  `0o700`, socket permissions `0o600`, symlink refusal, stale-socket verification,
  and RAII cleanup on exit.
- **Methods:** Delegates directly to `xtoolbox-core` and managed `xsim` / `simctl`:
  - Onboarding & status: `ping`, `status`, `doctor`, `runtimes.list`,
    `engine.plan` (returning `gpui_pkexec_argv` and `dev.stackflip.xsim.install-engine`),
    `engine.set` (`podman` | `docker`), `apple.list`, and `shutdown`.
  - Simulator control: `sim.devices`, `sim.runtimes`, `sim.boot`,
    `sim.shutdown`, `sim.terminate`, and `sim.openurl`.
- **CLI client (`xtoolbox rpc`):** Sends one JSON RPC request over `STATE/rpc.sock`
  (`xtoolbox rpc <method> [--params <json>] [--socket <path>] [--json]`).

## Consequences

- No new crates were added to `Cargo.toml`; `#![forbid(unsafe_code)]` and all
  TigerStyle thresholds remain intact across every crate (`198` total automated
  tests passing: `146` root workspace + `25` `xtoolbox-release` + `27` `asc-upload-spike`).
- Live verification with `xtoolbox 0.1.0-dev` + `xsim 0.1.0-dev` (`wave6.27e`)
  on iOS `26.5` confirmed:
  1. `install.sh --from-installer` -> `xtoolbox env on` -> `setup` -> `doctor`
     -> dual-engine `KingfisherApp.app` launch over bare `simctl` on both
     **Podman** (`7.57 s` boot, `MAD=111.14`, `35` logs, `0` fatal/Tier-1/Tier-2,
     `64` expected Tier-3) and **Docker** (`7.26 s` boot, `MAD=111.10`, `27`
     logs, `0` fatal/Tier-1/Tier-2, `64` expected Tier-3), using separate per-engine
     simulator devices due to rootless Podman subuid ownership on `session/device/data`.
  2. Live Stage 5.1–5.2 loop: `.xtool-version` (`xsim = 0.1.0-dev`) surfaced in
     `status --json`; `xtoolbox serve` served `9` requests (`ping`, `engine.set`,
     `sim.runtimes`, `sim.devices`, `sim.boot`, `sim.terminate`, `sim.openurl`,
     `sim.shutdown`, `shutdown`) via `xtoolbox rpc` over `0600` `STATE/rpc.sock`
     with clean unlink; `xtoolbox run --app .../KingfisherApp.app --screenshot ... --json`
     installed, launched `dev.stackflip.corpus.kingfisher` (`pid = 3135`), and
     captured full-brightness `1170x2532` frames (`nonblack_frac = 1.0`,
     `mean_luma = 119.09`); `simctl io recordVideo --duration 4` recorded a
     `22`-frame `294,253`-byte H.264 MP4 (`yuv420p`, `1170x2532`); `sim.openurl`
     `https://stackflip.dev` launched and visibly rendered in MobileSafari
     (`nonblack_frac = 0.9897`, `mean_luma = 232.9`); and `compat audit --strict`
     passed (`35` logs, `0` fatal/Tier-1/Tier-2, `244` Tier-3) with zero leftover
     containers.
