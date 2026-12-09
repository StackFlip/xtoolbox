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

- **Usage:** `xtoolbox run --app <path.app> [--device <udid|name|booted>] [--bundle-id <id>] [--dry-run] [--json] [-- <launch-args...>]`.
- **Plist inspection (`read_app_bundle_id`):** Bounded-reads `<app>/Info.plist`
  (up to `INFO_PLIST_BYTES_MAX = 1 MiB`, XML or binary plist) to extract
  `CFBundleIdentifier` unless overridden via `--bundle-id`.
- **Target selection (`select_target_device`):** Parses `simctl list devices --json`,
  preferring a `Booted` available device when `--device` is omitted (else first
  available `Shutdown` device), matching `"booted"`, or matching exact `udid` /
  device `name`.
- **Step plan & cold-boot launch retry (`build_run_steps`, `execute_launch_with_retry`):**
  - Plans `boot` + `bootstatus` when `state != "Booted"`, followed by `install`
    and `launch`.
  - When `simctl launch` runs immediately after a cold `bootstatus`, `SpringBoard`
    / `FrontBoard` (`FBSOpenApplicationService`) may return a transient launch
    error while completing startup. `execute_launch_with_retry` retries
    transient launch errors (`FBSOpenApplicationService`, `FBSSystemService`,
    `Service not available`, `timeout`) with bounded backoff
    (`LAUNCH_RETRY_DELAYS_SECS = [2, 5, 8, 10, 10]`) while failing immediately on
    permanent errors.

### 3. Local JSON RPC daemon (`xtoolbox serve`, `rpc.rs`)

- **Socket seam:** Serves line-delimited JSON (`NDJSON`, `RPC_PROTOCOL_VERSION = 1`,
  max `64 KiB` per request line) over `STATE/rpc.sock` (or `--socket <path>`)
  with directory permissions `0o700`, socket permissions `0o600`, symlink
  refusal, stale-socket verification, and RAII cleanup on exit.
- **Methods:** Delegates directly to `xtoolbox-core`:
  - `ping`, `status`, `doctor`, `runtimes.list`, `engine.plan` (returning
    `gpui_pkexec_argv` and `dev.stackflip.xsim.install-engine`), `apple.list`,
    and `shutdown`.

## Consequences

- No new crates were added to `Cargo.toml`; `#![forbid(unsafe_code)]` and all
  TigerStyle thresholds remain intact across every crate (`191` total automated
  tests passing).
- Live verification with `xtoolbox 0.1.0-dev` + `xsim 0.1.0-dev` (`wave6.27e`)
  on iOS `26.5` confirmed:
  1. `install.sh --from-installer` -> `xtoolbox env on` -> `setup` -> `doctor`
     -> dual-engine `KingfisherApp.app` launch over bare `simctl` on both
     **Podman** (`7.57 s` boot, `MAD=111.14`, `35` logs, `0` fatal/Tier-1/Tier-2,
     `64` expected Tier-3) and **Docker** (`7.26 s` boot, `MAD=111.10`, `27`
     logs, `0` fatal/Tier-1/Tier-2, `64` expected Tier-3), using separate per-engine
     simulator devices due to rootless Podman subuid ownership on `session/device/data`.
  2. Live Stage 5.1 loop: `.xtool-version` (`xsim = 0.1.0-dev`) surfaced in
     `status --json`; `xtoolbox serve` served `ping`, `engine.plan`,
     `runtimes.list`, and `shutdown` over `0600` `STATE/rpc.sock` with clean
     unlink; one-command `xtoolbox run --app .../KingfisherApp.app --json` booted
     from `Shutdown`, installed, retried cleanly over cold-boot SpringBoard init,
     launched `dev.stackflip.corpus.kingfisher` (`pid = 2301`), rendered crisp
     `1170x2532` frames, and tore down with zero lingering containers.
