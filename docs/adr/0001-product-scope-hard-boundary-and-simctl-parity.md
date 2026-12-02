---
status: proposed
date: 2026-12-02
owner-approved: false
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
2. **Apple Artifact Store:** importing user-supplied `Xcode.xip` and iOS
   simulator runtime DMGs once into a content-addressed store shared across tools
   without ever downloading from Apple or mutating Apple files.
3. **Native App Store Connect upload (`xtoolbox upload`):** Transporter.app-style
   `.ipa` submission in pure Rust (ADR-003).
4. **Unified developer shims:** `argv[0]` symlink dispatch for `xtool`, `swift`
   (when managed), and `simctl`.
5. **Diagnostics and setup:** a fast (`< 2 s`) `xtoolbox doctor --json` and an
   idempotent, resumable `xtoolbox setup` wizard.

Every command supports `--json`. A desktop GUI (Tauri AppImage speaking to
`xtoolbox serve` over `STATE/rpc.sock`) is deferred post-v1 and must never hold
business logic absent from the CLI.

### 2. Hard Boundary with `xsim` (Stages 0–2)

Until `xsim` completes Metal Step 2+ and locks its clean host/container release
contract (Stage 3), `xtoolbox` enforces a **Hard Boundary** against `xsim-linux`:

- **Zero coupling** to `xsim-linux` source code, Docker/Podman containers,
  Darling prefixes, or the `/mnt/DATA` SMR cache disk.
- **No speculative `xsim` host checks** in `xtoolbox doctor` (such as Vulkan,
  lavapipe, `/dev/fuse`, or rootless Podman probes) until Stage 3 locks §10.
- **Exactly three narrow seams are reserved in Stages 0–2:**
  1. The `simctl` Shim interface (`argv[0] = simctl` and `xtoolbox simctl`),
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
StackFlip's first public **v1.0** release ships `xtoolbox` and `xsim` together:

- One installation gives Linux iOS developers the complete loop: Swift + `xtool`
  (build/device) → `xsim` via `simctl` (Metal-backed simulator) → `xtoolbox upload`
  (TestFlight / App Store Connect), all pinned, signed, and rollback-safe.
- Software-only simulator rendering is **not** acceptable for v1.0 (locked
  2026-11-20); `xtoolbox` v1.0 waits for Metal-backed `xsim`.

### 4. Apple `simctl` interface parity (locked 2026-11-12)

We do not design our own simulator CLI:

- Apple's `xcrun simctl` is the specification for subcommands, flags, exit codes,
  and stdout/stderr formats (`list devices --json`, `boot`, `shutdown`, `spawn`,
  `push`, `io`, device settings, and related commands).
- `xtoolbox simctl ...` and an invoked symlink `simctl ...` (`argv[0]` dispatch)
  must accept the same input and emit the same output as Apple's `simctl`.
- On **macOS**, `simctl` passes straight through to Apple's real `xcrun simctl`.
- On **Linux**, `simctl` dispatches to the active `xsim` backend once Stage 3 is
  wired, exporting `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, and `XSIM_STATE_DIR`.
- Real outputs from a Mac are recorded as fixtures and tested in CI so tools
  such as T3 Code and `agent-device` work unchanged.

**Scope note on live screen and input:** T3 Code's Device panel uses `simctl` for
device lifecycle and settings (`list devices --json`, `shutdown`, `spawn`, `push`,
`io`), while live video and touch/pointer input run over `serve-sim`'s wire
formats (AVCC H.264 over HTTP, binary WebSocket input, MJPEG fallback) through a
`DeviceHost` seam. `simctl` parity in `xtoolbox` covers the CLI surface; live
display streaming remains on the `xsim` side of the Hard Boundary until Stage 3
decides how `xtoolbox` surfaces it.

## Consequences

- Stages 1 and 2 can proceed in parallel with `xsim` Metal work without churn,
  disk contention on `/mnt/DATA`, or breaking refactors when `xsim`'s container
  and Vulkan host architecture settles.
- Legacy Draft 1 §10 (`xsim` release contract) is explicitly superseded and will
  be replaced by a new Stage 3 ADR once `xsim` Metal Step 2+ locks the host
  service, GPU passthrough, and rootless Podman rules.
- `xtoolbox` remains MIT-licensed with zero GPL-3.0 Darling code linked into its
  binary; `xsim`'s patched Darling runtime stays cleanly separated across process
  and container boundaries with its own published GPL-3.0 source.

## Open architect questions

1. **Legacy `xsim` symlink alongside `simctl`:** Should `DATA/bin` expose only
   `simctl` (strict Apple parity) or also an `xsim` Shim for `xsim`-specific
   maintenance commands (for example `xsim doctor` or prefix reset), or should
   maintenance live under `xtoolbox xsim ...`?
2. **`serve-sim` wire parity ownership:** Should `serve-sim` wire compatibility
   (for T3 Code's Device panel on Linux) be specified exclusively in the clean
   `xsim` repo's ADR, or should `xtoolbox` reserve a subcommand/port-discovery
   seam for it in Stage 3?
3. **macOS v1.0 distribution:** Is macOS `xtoolbox` (with `xcrun simctl`
   passthrough and native `xtoolbox upload`) a Day-1 Joint v1.0 artifact, or
   Linux-first at v1.0 with macOS packaged immediately after?
