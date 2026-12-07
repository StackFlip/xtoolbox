---
status: accepted
date: 2026-12-03
owner-approved: true
---

# Product scope, Hard Boundary with `xsim`, joint v1.0 release, and Apple `simctl` interface parity

`xtoolbox` (`xtoolbox.dev`, published under StackFlip / `stackflip.dev`) is the
single-binary CLI manager for Linux iOS development, with native passthrough on
macOS. This record fixes the product boundary between `xtoolbox` and `xsim`, the
joint v1.0 release bar, and the CLI interface contract for simulator control.

## Context

Developing iOS applications on Linux today requires stitching together separate
tools with mismatched lifecycles:

- `xtool` builds and deploys to physical devices using a pinned Swift toolchain
  and a user-supplied `Xcode.xip`, but ships Linux AppImages with no checksums
  and no built-in updater.
- `xsim` (currently incubating in the private `xsim-linux` lab repo) runs Apple's
  real iOS Simulator runtime on Linux, and is actively working through Metal-on-
  Vulkan rendering before its clean product repository and release contract lock.
- Uploading `.ipa` builds to App Store Connect / TestFlight from Linux lacks a
  clean native tool without running macOS `Transporter.app` / `xcrun altool` or
  Java `iTMSTransporter`.

Draft 1 (`/home/sal/xtoolbox-design.html`, 2026-10-22) predated SpringBoard
booting, source-built Darling, Metal-in-v1, `simctl` symlink dispatch, the joint
release bar, and native App Store Connect uploads. Draft 2 (`xtoolbox-plan.html`)
supersedes it and requires a strict separation so `xtoolbox` can advance in
parallel without destabilizing or coupling to `xsim-linux`.

## Decisions

### 1. Product scope (CLI first, GUI second)

`xtoolbox` owns five responsibilities:

1. **Component lifecycle:** installing, verifying, activating, updating, pinning,
   and rolling back `xtoolbox`, `xtool`, `swift`, and—once Stage 3 unlocks—`xsim`
   from a single minisign-signed Manifest.
2. **Apple Artifact Store & Onboarding:** acquires `Xcode.xip` and iOS
   simulator runtime DMGs via user-authenticated direct download from Apple's
   official CDN (`XcodesOrg/xcodes` model) or manual `apple import`, stores them
   once content-addressed, and shares them across tools without ever hosting,
   redistributing, or mutating Apple files (ADR-002).
3. **Native App Store Connect upload (`xtoolbox upload`):** Transporter.app-style
   `.ipa` submission in pure Rust (ADR-003).
4. **Unified developer dispatch:** prefixed subcommands by default in v1
   (`xtoolbox xtool ...`, `xtoolbox swift ...`, `xtoolbox simctl ...`, and
   `xtoolbox xsim ...` for future simulator maintenance), backed by `argv[0]`
   symlink Shim support kept in `xtoolbox-core` so optional bare shims (`xtool`,
   `swift`, `simctl`) can be toggled later without rewriting.
5. **Diagnostics and setup:** a fast (`< 2 s`) `xtoolbox doctor --json` and an
   idempotent, resumable `xtoolbox setup` wizard.

Every command supports `--json`. A planned post-v1 desktop GUI
(JetBrains-Toolbox-style **GPUI** app speaking to `xtoolbox serve` over
`STATE/rpc.sock`, superseding the earlier Tauri AppImage idea) is deferred post-v1
and must never hold business logic absent from the CLI; for Stage 3 container engine
setup, the GUI supports 1-click installation via `pkexec` / PolicyKit alongside
`sudo` in `xtoolbox setup` CLI.

### 2. Hard Boundary with `xsim` (Stages 0–2)

Until `xsim` completes Metal Step 2+ and locks its clean host/container release
contract (Stage 3), `xtoolbox` enforces a **Hard Boundary** against `xsim-linux`:

- **Zero coupling** to `xsim-linux` source code, Docker/Podman containers,
  Darling prefixes, or the `/mnt/DATA` SMR cache disk.
- **No speculative `xsim` host checks** in `xtoolbox doctor` (such as Vulkan,
  lavapipe, or Podman/`docker info` container probes) until Stage 3 locks §10. (Checking `/dev/fuse`
  is permitted strictly for Stage 1/2 `xtool` AppImage `APPIMAGE_EXTRACT_AND_RUN=1`
  fallback, never as an `xsim` container or runtime probe.)
- **Exactly three narrow seams are reserved in Stages 0–2:**
  1. The `simctl` Shim interface (`xtoolbox simctl` and `argv[0] = simctl`),
     implemented on macOS as a transparent passthrough to `xcrun simctl` and on
     Linux as an explicit, truthful Stage 3 placeholder returning a non-zero exit
     code without faking simulator output.
  2. The artifact/state environment contract exported to `xsim` when invoked:
     `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, and `XSIM_STATE_DIR`.
  3. A hidden `"status": "preview"` `xsim` slot in the Manifest schema (hidden
     behind `xtoolbox install xsim --preview` until Stage 3).

### 3. Joint v1.0 release (locked)

Stages 1 (`xtool` + Swift updater) and 2 (Apple Artifact Store + `xtoolbox upload`)
produce real, testable internal checkpoints with zero `xsim` dependency. However,
StackFlip's first public **v1.0** release ships `xtoolbox` and `xsim` together,
**Linux-first**:

- One installation gives Linux iOS developers the complete loop: Swift + `xtool`
  (build/device) → `xsim` via `simctl` (Metal-backed simulator) → `xtoolbox upload`
  (TestFlight / App Store Connect), all pinned, signed, and rollback-safe.
- Software-only simulator rendering is **not** acceptable for v1.0 (locked
  2026-11-20); `xtoolbox` v1.0 waits for Metal-backed `xsim`.
- **macOS packaging follows immediately after Linux Joint v1.0**, while keeping
  the `xcrun simctl` passthrough seam compiled into `xtoolbox` from Stage 0.

### 4. Apple `simctl` interface parity and prefixed CLI default (locked)

We do not design our own simulator CLI:

- Apple's `xcrun simctl` is the specification for subcommands, flags, exit codes,
  and stdout/stderr formats (`list devices --json`, `boot`, `shutdown`, `spawn`,
  `push`, `io`, device settings, and related commands).
- **Prefixed subcommands first for v1:** default `PATH` setup installs only
  `xtoolbox` in `DATA/bin`. Wrapped tools run prefixed: `xtoolbox xtool ...`,
  `xtoolbox swift ...`, `xtoolbox simctl ...`, and (for future simulator
  maintenance) `xtoolbox xsim ...`.
- **Optional bare Shims retained in core:** `xtoolbox-core` retains full
  `argv[0]` symlink dispatch (`xtool`, `swift`, `simctl`) so users or future
  releases can toggle bare `PATH` symlinks without rewriting dispatch logic.
- On **macOS**, `simctl` passes straight through to Apple's real `xcrun simctl`.
- On **Linux**, `simctl` dispatches to the active `xsim` backend once Stage 3 is
  wired, exporting `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, and `XSIM_STATE_DIR`.
- Real outputs from a Mac are recorded as fixtures and tested in CI so tools
  such as T3 Code and `agent-device` work unchanged.

### 5. `serve-sim` wire parity stays in `xsim` (locked)

T3 Code's Device panel uses `simctl` for device lifecycle and settings, while
live video and touch/pointer input run over `serve-sim`'s wire formats (AVCC
H.264 over HTTP, binary WebSocket input, MJPEG fallback) through a `DeviceHost`
seam. **`serve-sim` wire parity belongs exclusively in the future clean `xsim`
repo's ADR**, not in `xtoolbox`, preserving the Hard Boundary.

## Consequences

- Default `PATH` stays clean (only `xtoolbox` installed by default) with zero
  risk of colliding with a user's existing `swift` or `xtool` binaries while
  keeping bare symlink shims a clean toggle away.
- Stages 1 and 2 proceed in parallel with `xsim` Metal work without churn,
  disk contention on `/mnt/DATA`, or breaking refactors when `xsim`'s container
  and Vulkan host architecture settles.
- Legacy Draft 1 §10 (`xsim` release contract) is superseded and will be
  replaced by a Stage 3 ADR aligning with `xsim` ADR-0002 (no custom
  `userns`/`bwrap` sandbox runtime; upstream OCI engines with rootless Podman
  default + Docker first-class option after `docker info` check, persisted
  `podman` | `docker` config + `--engine podman|docker` override, and
  `podman | docker.io` distro deps alongside host-native `xsim-gpud`).
- `xtoolbox` remains MIT-licensed with zero GPL-3.0 Darling code linked into its
  binary; `xsim`'s patched Darling runtime stays cleanly separated across process
  and container boundaries with its own published GPL-3.0 source.
