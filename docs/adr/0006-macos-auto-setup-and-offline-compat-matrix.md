---
status: accepted
date: 2026-12-12
owner-approved: true
---

# Automatic macOS iOS setup and offline compatibility matrix (`compatibility.json`)

This record defines the architecture, security boundaries, and phased delivery
plan for Vite+-style automatic iOS development setup on macOS (`xtoolbox setup`
taking a fresh Mac from downloading `xtoolbox` to a working, host-compatible
`Xcode.app` and iOS Simulator runtime with zero manual Xcode downloads or Mac
App Store navigation).

## Context

`xtoolbox` already manages Linux iOS toolchains (`xtool`, `swiftly`, `xsim`)
and passes `simctl` through to macOS `xcrun simctl`. Today, macOS onboarding
stops short of the core goal:

- [`setup.rs`](../../crates/xtoolbox-core/src/setup.rs) and [`doctor.rs`](../../crates/xtoolbox-core/src/doctor.rs) still expect Linux `xtool`/`swift` state or stub out macOS toolchain checks.
- [`apple_catalog.rs`](../../crates/xtoolbox-core/src/apple_catalog.rs) discards `hostRequirements` and `sdkToSimulatorMappings` from `index2.dvtdownloadableindex` and assumes every `.xip` targets both `arm64` and `x86_64`.
- [`apple_auth.rs`](../../crates/xtoolbox-core/src/apple_auth.rs) assumes macOS Keychain is always unlocked whenever `/usr/bin/security` exists, which fails over headless SSH on rented Macs.

We want one offline-first compatibility decision model and a fail-closed native
macOS setup pipeline that uphold all StackFlip invariants: single binary per
target, `#![forbid(unsafe_code)]`, TigerStyle, deterministic offline tests, zero
Apple redistribution or mutation (ADR-002), clean `--json` stdout, and zero
secret leakage.

## Decisions

### 1. Offline compatibility matrix bundled in every release (`compatibility.json`)

- **Canonical asset:** Commit canonical compatibility metadata at
  `crates/xtoolbox-core/data/compatibility.json` and embed it in `xtoolbox-core`
  via `include_str!`, capped strictly below `clippy.toml`'s `65_536`-byte
  `max-include-file-size` threshold (`COMPAT_MATRIX_BYTES_MAX = 60_000`).
- **Zero Apple URLs or digests:** The matrix carries only compatibility facts
  (`schema`, `sequence`, `generated_at`, `macos_known_max`, `macos_releases`,
  `xcodes` with `.xip` variants and `bundled_sdks`, `runtimes` with `.dmg`
  variants, optional `support_overrides`, and `linux_xsim_defaults`). Any `://`
  outside provenance `sources` fails build/release validation (ADR-002).
- **Decoupled selection vs acquisition:** A pure module (`apple_compat.rs`)
  resolves `(host macOS, physical architecture, installed Xcodes, installed
  runtimes, user request)` offline with zero network calls or prompts into a
  concrete `MacProvisionPlan`. Live Apple Developer catalog (`apple_catalog.rs`)
  and Pallas (`mobile_asset.rs`) endpoints are queried strictly afterward to
  acquire exact CDN URLs, sizes, and SHA-256 digests for already-selected builds.
- **Bundled-only in v1, reserved seam for v1.1:** `xtoolbox` ships bundled-only
  in v1 while reserving a monotonic `sequence: u64` field and
  `effective_matrix(bundled, cached)` selection seam so optional StackFlip-hosted
  minisign-signed metadata refreshes can be layered cleanly in v1.1 without a
  binary update once `PRODUCTION_MINISIGN_PUBKEY` and CDN hosting are live.
- **Reproducible release generation:** Operator refreshes run separately in
  `tools/xtoolbox-release` (`compat-check` offline validator wired into `just check`
  and `.github/workflows/release.yml`); `cargo build` and `build.rs` remain
  100% offline and deterministic.

### 2. Separate modeling of bundled SDKs and Simulator runtimes

- `Xcode.app` bundles compile-time SDKs (`bundled_sdks.ios`), while
  CoreSimulator mounts downloadable Simulator runtime disk images separately.
- `xcodes` rows declare host compatibility (`macos_min`, `macos_max`, `archs`),
  archive variants (`apple_silicon` vs `universal`), `bundled_ios_sdk`, and
  `simulator_ios_min`.
- `runtimes` rows independently declare `platform`, `version`, `build`,
  `macos_min`, `macos_max`, `xcode_min`, `xcode_max`, `archs`, `evidence`
  (`derived` vs `native_verified`), and variant byte estimates.
- Reusing an already-installed compatible `Xcode.app` whose SDK satisfies the
  target omits both `Xcode.xip` download and Apple Account login completely.

### 3. Hard-vs-soft staleness rules

- **Hard Apple constraints (`macos_min`, `macos_max`):** Never bypassed.
- **Newer same-major macOS point release:** Permitted when covered by prefix
  bounds (for example `26` matching `26.x`), emitting a warning when newer than
  `macos_known_max`.
- **Unknown macOS major, uncataloged Xcode, or unverified combination:** Fail
  closed by default before sign-in or downloads, pointing users to
  `xtoolbox update` or verified alternatives.
- **Explicit override (`--allow-unverified`):** Unlocks soft/unknown Xcode or
  runtime selections (using live `dvtdownloadableindex` `hostRequirements` where
  available) while still enforcing a post-expansion `Info.plist`
  `LSMinimumSystemVersion` ground-truth gate before placing an app bundle.

### 4. Fail-closed root guard and least-privilege macOS execution

- **`geteuid() == 0` refused on setup:** Like Homebrew and rootless Podman,
  `xtoolbox setup` refuses to run as root and exits cleanly instructing the user
  to run as their regular user account.
- **Unprivileged downloads and expansion:** Network transfers, store commits,
  and `.xip` expansion run unprivileged.
- **Scoped `sudo` only for system-owned actions:** Only validated, fixed-argv
  commands (`xcodebuild -license accept`, `xcodebuild -runFirstLaunch`, and
  consented `xcode-select --switch`) invoke `sudo`. In non-interactive /
  `--json` runs without passwordless sudo, setup returns `ActionRequired` with
  the exact commands rather than hanging.
- **Explicit license consent:** `xcodebuild -license accept` requires either
  interactive TTY confirmation or `--accept-xcode-license`; silent acceptance is
  never performed.

### 5. Rule 3 boundary for native Apple `.xip` expansion

Running Apple's official `/usr/bin/xip --expand` on a user-acquired `Xcode.xip`
inside an isolated staging directory (`/Applications/.xtoolbox-staging-<ver>-<pid>/`),
verifying `Contents/Info.plist` + `codesign --verify`, placing atomically at
`/Applications/Xcode-<ver>.app` via `RenameFlags::NOREPLACE`, and running
user-consented `xcodebuild -license accept` preserves Apple signatures untouched
and does **not** patch, re-sign, or redistribute Apple files (ADR-002 Rule 3).

### 6. Headless SSH Keychain handling and local `.xip` fallback

- `apple_auth.rs` probes `security show-keychain-info` on macOS rather than
  assuming Keychain is unlocked whenever `/usr/bin/security` exists.
- When `login.keychain-db` is locked over SSH, `setup` defaults to an in-memory
  zeroized session (`--ephemeral`) for that run (never writing plaintext
  cookies or reading Keychain passwords from argv/env), prints interactive
  `security unlock-keychain` guidance when persistence is wanted, and supports
  `xtoolbox apple import <path>` as a first-class credential-free path.

### 7. Fresh rented-Mac spike gate before live provisioning PRs

Before implementing live native `.xip` expansion and runtime installation
(PRs 3 through 5), execute [`spikes/macos-setup-spike/README.md`](../../spikes/macos-setup-spike/README.md)
on a rented Apple Silicon Mac (for example Scaleway M2) to capture empirical
fixtures and lock the exact IDMSA SRP/hashcash, `.xip` variant, `sudo`,
Keychain-over-SSH, and `xcodebuild -downloadPlatform` vs Pallas `simctl runtime add`
behaviors.

## Consequences

1. **Zero new runtime dependencies:** Offline matrix resolution, validator checks,
   and `MacHostProbe` reuse `serde`, `serde_json`, `sha2`, `plist`, and `rustix`.
2. **Incremental, independently valuable PRs:** PR 1 (`compatibility.json` +
   validator) and PR 2 (host probes + Rosetta fix + macOS `doctor` +
   `setup --dry-run --json`) mutate nothing on the host and can ship before live
   provisioning PRs 3 through 5.
3. **Host-arch correctness under Rosetta:** Both `install.sh` and `macos_host.rs`
   probe `hw.optional.arm64` rather than trusting `uname -m` or compile-time
   `consts::ARCH`.
