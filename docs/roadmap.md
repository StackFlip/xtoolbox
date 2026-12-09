# Roadmap

Status as of **2026-12-09** on local `main` (unpushed). Every shipped stage upholds the
[ADR-001](adr/0001-product-scope-hard-boundary-and-simctl-parity.md) component boundary,
the [ADR-002](adr/0002-static-binary-layout-manifests-and-stores.md) static layout and non-redistribution rules,
the [ADR-003](adr/0003-native-app-store-connect-uploader.md) upload contract,
and [ADR-004](adr/0004-xsim-oci-release-contract-and-linux-simctl.md) `xsim` OCI release & Linux `simctl` contract,
plus [ADR-005](adr/0005-project-pins-run-and-rpc-daemon.md) for `.xtool-version`, `xtoolbox run`, and `xtoolbox serve`.

## Overview

| Stage | Status | Scope | Gate / Next Action |
| --- | --- | --- | --- |
| **Stage 0** | **Done** | Repo bootstrap, [TigerStyle guide](STYLE.md), [glossary](../GLOSSARY.md), [dependency allowlist](dependencies.md), ADR-001..003 + 2026-12-03 ADR-002 amendment | Complete (`21833ce`, `138a0f4`, `e1d75dc`, `8a12b75`) |
| **Stage 1 (1.1–1.4)** | **Done (locally validated)** | Static core, XDG/`XTOOLBOX_HOME` store, atomic swaps/rollback, minisign manifests, isolated `swiftly`, `env`/`implode`, `install.sh`, release/CI tooling | Real Linux `xtool`/`swiftly` upstream pins populated and locally rehearsed; remaining gate: operator keygen (`PRODUCTION_MINISIGN_PUBKEY` / `XTOOLBOX_MINISIGN_SECRET_KEY`) and hosted GitHub Actions CI & 4-target release workflows |
| **Stage 2.1** | **Done (fixture-tested)** | Content-addressed Apple Artifact Store, OS keyring, shared IDMSA auth, parallel `ArtifactDownloader`, Apple catalogs & SDK handoff, non-`xsim` `doctor`, resumable `setup` | Live Apple IDMSA/SRP sign-in, real OS keyrings (D-Bus Secret Service / macOS Keychain), and live `mobileAsset` / Apple CDN simulator runtime downloads remain untested until verified with a real Apple Account |
| **Stage 2.2** | **Spike ready** | Standalone `ASSET`-only ASC uploader spike (`spikes/asc-upload-spike/`) supporting `v1` `.p8` JWT and `iris` cookie | Blocked on an Apple Developer account + throwaway `.ipa` for live empirical validation |
| **Stage 2.3** | **Pending** | Native `xtoolbox upload` (`Transporter.app` UX, preflight, 3-tier auth with `APP_MANAGER` `.p8` auto-mint, chunked upload, polling) | Gated on Stage 2.2 empirical findings |
| **Stage 3 (3.1–3.2)** | **Done** | Refreshed `xsim` release + `OciRuntimePin` contract, `Podman` default + `Docker` option onboarding (`--engine`), Linux `simctl`/`xsim` & `argv[0]=simctl` dispatch (`XSIM_*`), `doctor` OCI/runtime checks, `apple stage-runtime` DMG reference protection ([ADR-004](adr/0004-xsim-oci-release-contract-and-linux-simctl.md)) | Verified locally via unit/CLI tests + live Stage 4.4 `xsim` + iOS 26.5 SpringBoard joint rehearsal |
| **Stage 4** | **Linux rehearsed** | StackFlip Joint v1.0 release (`xtoolbox` + Metal-backed `xsim` together, Linux-first, then macOS packaging), including dual-engine `Podman` + `Docker` `KingfisherApp.app` flows (`install.sh` + bare `simctl`), `.xtool-version` pins, `xtoolbox run` (`--terminate-existing` / `--screenshot` / `--open-url`), `xtoolbox serve` / `xtoolbox rpc` simulator control, `nightly` -> `stable` promotion, `simctl io recordVideo`, and `simctl openurl` ([ADR-005](adr/0005-project-pins-run-and-rpc-daemon.md)) | Remaining for public tag: `PRODUCTION_MINISIGN_PUBKEY`, hosted CI/release workflows, Stage 2.2/2.3 `upload`, macOS packaging |
| **Post-v1** | **In progress (`serve` / `rpc` / `run` / `promote` / pins ready)** | JetBrains-Toolbox-style GPUI desktop app over `xtoolbox serve` (`STATE/rpc.sock`), `.xtool-version` pins (`Done`), automated `nightly` -> `stable` promotion (`Done`: `xtoolbox-release promote` + `.github/workflows/promote.yml`), simulator RPCs + `xtoolbox rpc` (`Done`), one-command `xtoolbox run` (`Done`), `.zsync` deltas, and App Store distribution signing | GPUI GUI client + `.zsync` + signing remain after Joint v1.0 |

---

## Stage Details

### Stage 0 — Foundations & ADRs (`Done`, 2026-12-03)

Commits: `21833ce`, `138a0f4`, `e1d75dc`, `8a12b75`.

- Bootstrapped the `xtoolbox` Cargo workspace with `#![forbid(unsafe_code)]`, TigerStyle Clippy thresholds (`clippy.toml`, 70-line function limit, zero `unwrap`/`expect`/`panic`/unchecked slice indexing in production), [GLOSSARY.md](../GLOSSARY.md), and [dependencies.md](dependencies.md).
- Accepted [ADR-001](adr/0001-product-scope-hard-boundary-and-simctl-parity.md) (`xsim` Hard Boundary, Joint v1.0 Linux-first release, prefixed CLI default, Apple `simctl` parity), [ADR-002](adr/0002-static-binary-layout-manifests-and-stores.md) (static musl layout, signed manifests, atomic activation/rollback, isolated `swiftly`, Apple Artifact Store + 2026-12-03 user-authenticated direct Apple download amendment), and [ADR-003](adr/0003-native-app-store-connect-uploader.md) (native Rust `xtoolbox upload` + Stage 2.2 validation spike).

### Stage 1 — Static Core, Signed Manifests, `xtool`/`Swift`, and Release Tooling (`Done (locally validated)`, 2026-12-03)

- **1.1 — Core Store, Layout & Dispatch (`e50c43d`, `329b681`):** XDG and `XTOOLBOX_HOME` resolution (`DATA`, `CACHE`, `CONFIG`, `STATE`), per-component advisory file locks, atomic symlink/`active.json` activation and offline rollback via `previous.json`, `config.toml`, prefixed dispatch (`xtoolbox xtool|swift|simctl|xsim`), `argv[0]` shim dispatch with `XTOOLBOX_BYPASS`, and the internal `SwiftProvider` seam.
- **1.2 — Signed Manifests & Atomic Installer (`8d13e8a`, `329b681`):** Pure-Rust Ed25519 minisign signature verification (`manifest.json` + `manifest.json.minisig`), `stable`/`nightly` channels, per-component pins and `compat` matrix warnings, bounded path-traversal/symlink-escape `.tar.gz` extraction, resumable HTTP Range downloader with streaming SHA-256 verification, 10-step atomic installer, and package-manager self-update refusal guard.
- **1.3 — `swiftly`, Environment Setup & Bootstrap (`9ddb0e6`, `35cf839`):** `IsolatedSwiftlyProvider` (`SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR` under `DATA/tools/swift/`), `env setup` / `implode`, 24-hour detached background `update --check` with interactive TTY stderr notice, and thin POSIX `install.sh` bootstrap (`SHA256SUMS` check -> atomic `DATA/current` swap -> `xtoolbox setup --from-installer`).
- **1.4 — Release & CI Tooling (`d10da25`, `ec4391e`, `016396c`):** Standalone `tools/xtoolbox-release` crate (`keygen`, deterministic `package-tarball`, `build-manifest` enforcing ADR-001 preview-only empty-asset `xsim`, placeholder pin rejection, ADR-002 Apple artifact exclusion across `url`/`zsync`/`sig`, and compiled-in `PRODUCTION_MINISIGN_PUBKEY` checks, plus `verify-release` with strict directory allowlisting, hash-before-gunzip, and ELF static / Mach-O binary format checks), `release/components.template.json` (verified Linux `xtool 1.24.0` and immutable `swiftly 1.2.0` / `Swift 6.4.3` pins), `scripts/build-release.sh`, `.github/workflows/ci.yml` + `release.yml` (4-target matrix with native `ubuntu-24.04-arm` musl and isolated pre-built CI signer), `ureq 3.4.0` streaming idle-timeout handling, `swiftly init` derivative `--platform` fallback, and the [releasing runbook](releasing.md).
- **Validation boundary:** Validated locally via offline unit/CLI tests, synthetic ELF/Mach-O fixtures, and an isolated `XTOOLBOX_HOME` rehearsal covering loopback `install.sh`, live GitHub `xtool 1.24.0` install & `--version` smoke check, and live `swift.org` `swiftly 1.2.0` download/Pop!_OS fallback/`--version`/`list-available 6.4` (`Swift 6.4.3`). Full 1.05 GiB Swift `6.4.3` toolchain tarball download was not waited out on the ~270 KiB/s WAN link, and hosted GitHub Actions CI (`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`) plus live 4-target release runs have not yet executed on hosted runners.

**Operator checklist before cutting the first public binary tag:**
1. Generate the production minisign keypair, store `XTOOLBOX_MINISIGN_SECRET_KEY` in GitHub Actions secrets, and commit `PRODUCTION_MINISIGN_PUBKEY` in `crates/xtoolbox-core/src/manifest.rs`.
2. **[Done for Linux]** Verified upstream Linux `xtool 1.24.0` and immutable `swiftly 1.2.0` (`Swift 6.4.3`) SHA-256 digests and exact byte counts are populated in `release/components.template.json` (placeholder pins remain rejected by `build-manifest`).
3. Verify green hosted `.github/workflows/ci.yml` (`musl-static` + Ubuntu/macOS jobs) and dry-run `.github/workflows/release.yml` on the `nightly` channel.

### Stage 2.1 — Apple Artifact Store, Auth, Catalogs & Onboarding (`Done (fixture-tested)`, 2026-12-03)

Commits: `b6541b0`, `376c164`, `b8b9a11`, `529801a`, `3874dfc`.

- **Content-addressed Apple Artifact Store:** `xtoolbox apple import|list|remove` storing unmodified Apple archives under `DATA/apple/blobs/sha256/<sha256>` with reference tracking in `DATA/apple/index.json`, disk-space floor checks, XIP TOC / DMG header inspection, cross-filesystem (`EXDEV`) copy-verify-confirm protection, and reference-safe deletion.
- **Shared IDMSA Auth & `OsKeyring`:** Zeroizing Apple Account web IDMSA authentication module (`apple_auth`) pinned to `https://idmsa.apple.com` in production, stdin-piped bounded `OsKeyring` (`secret-tool` on Linux with single-segment D-Bus socket + Secret Service lookup probe; `security -i` / hex payload on macOS; explicit refusal to persist sessions on headless hosts without Secret Service), and CLI `apple login|logout|status` with TTY safety guards.
- **Downloads, Catalogs & SDK Handoff:** `NativeRangeDownloader` parallel HTTP Range engine with strong `ETag` (`If-Match`) representation binding for digestless catalog transfers (catalog transfers bypass external `aria2c`), Apple CDN edge latency probing (`download.developer.apple.com`, `updates.cdn-apple.com`, `devimages-cdn.apple.com`), unauthenticated `dvtdownloadableindex` simulator catalog (`fetch_simulator_catalog`, reporting both `direct_url` and `mobile_asset` entries while pinning `latest` to stable-preferred `direct_url`) and authenticated Xcode `.xip` catalog (`fetch_xcode_catalog`), CLI `apple catalog|download|install-sdk`, and locked/exclusive `xtool-sdk` reference replacement on `xtool sdk install`.
- **Diagnostics & Onboarding:** Sub-second non-`xsim` `xtoolbox doctor --json` and idempotent, resumable `xtoolbox setup` wizard (including Linux Darwin SDK status verification and respecting the ADR-001 Hard Boundary with no `xsim` container/GPU probes).
- **Validation boundary:** Automated tests verified Stage 2.1 flows strictly against loopback HTTP servers, synthetic plist/catalog fixtures, and mock `secret-tool` / `xtool` scripts, plus a live unauthenticated `dvtdownloadableindex` simulator catalog fetch confirming all `Release Candidate` entries report `is_prerelease: true`. Live Apple IDMSA/SRP authentication, real OS keyrings (live Linux D-Bus Secret Service and macOS Keychain), and live `mobileAsset` / Apple CDN simulator runtime downloads remain unverified pending a live Apple Account run.

### Stage 2.2 — App Store Connect `ASSET`-Only Upload Spike (`Spike ready`, 2026-12-03)

Commits: `3cf2fc1`, `0471c94`.

- Isolated standalone binary (`spikes/asc-upload-spike/`, excluded from root workspace `members`) implementing bounded `.ipa` ZIP/`Info.plist` preflight, ES256 `.p8` JWT auth (`v1`), `myacinfo` / `itctx` web cookie auth (`iris`), presigned chunked `PUT` uploads with clean header handling and retries, streaming SHA-256/MD5 checksums, `--dry-run --json`, and bounded `buildUploads` polling.
- **Remaining gate:** Empirical verification against a real throwaway `.ipa` and Apple Developer account for the four ADR-003 §4 unknowns recorded in [spikes/asc-upload-spike/README.md](../spikes/asc-upload-spike/README.md):
  1. `ASSET`-only sufficiency without `ASSET_DESCRIPTION` (`AppStoreInfo.plist`).
  2. Public `v1` vs `iris` endpoint parity.
  3. Accepted `sourceFileChecksums` algorithms (`MD5` vs `SHA_256`) and gzip/`iris` header behavior.
  4. Real multi-tens-of-MB upload chunk sizes, concurrency, and retry stability.

### Stage 2.3 — Native `xtoolbox upload` (`Pending`, gated on Stage 2.2)

- Promote validated upload transport from `spikes/asc-upload-spike/` into `xtoolbox-core` and wire `xtoolbox upload <path.ipa> [--json]`.
- Implement the full `Transporter.app`-style CLI flow: local IPA preflight, team & app auto-matching from `CFBundleIdentifier`, three-tier auth (`APP_MANAGER` `.p8` auto-mint stored in `OsKeyring`, `myacinfo` `iris` fallback, CI `.p8` flags/env), chunked upload, TestFlight processing poll, and minimal `AppStoreInfo.plist` generation if Stage 2.2 shows Apple requires `ASSET_DESCRIPTION`.

### Stage 3 — `xsim` Integration (`Done`, 2026-12-09)

- **3.1 — Signed `xsim` Release Contract & OCI Engine Onboarding:** Aligned with [ADR-004](adr/0004-xsim-oci-release-contract-and-linux-simctl.md): added `OciRuntimePin` metadata (`repository`, `tag`, `digest`, `image_id`, `platform`, plus `gpl_source_*`) to `manifest.json`, promoted `ComponentId::Xsim` to `ComponentStatus::Stable` in `RESERVED_COMPONENT_SLOTS` and `release/components.template.json` (pinned to `xsim 0.1.0-dev` host tarball `sha256:669143d6dc20dc336dfcb4b63358f27903c83560fb19592adbe94d1cc3440556` and `ghcr.io/stackflip/xsim-runtime:wave6.27e` `sha256:c6ee5488830f9fc28154757110fa4b0275bb8ed8e542f97102b7e5928dda84d3`), enforced `validate_xsim_policy` in `xtoolbox-release`, wired `bin/xsim version --json` smoke checks in `installer.rs`, added `SetupStep::ContainerEngine` + `xtoolbox setup --engine podman|docker` persisted in `CONFIG/config.toml` with distro `sudo`/`pkexec` (`dev.stackflip.xsim.install-engine`) install planning, and added `container_engine` + `xsim_runtime` (`11` total checks) to `xtoolbox doctor --json`.
- **3.2 — Linux `simctl`/`xsim` Dispatch & Runtime Reference Protection:** Wired `xtoolbox simctl`, bare `argv[0] = simctl` symlinks, `xtoolbox xsim`, and `xtoolbox which simctl|xsim` to active `ComponentId::Xsim` on Linux while preserving macOS `xcrun simctl` passthrough, exporting `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`, `XSIM_CONFIG_DIR`, and `XSIM_ENGINE` cleanly; added bounded `discover_ios_runtimes` (`DATA/runtimes/` + `DATA/runtimes/ios/`) and `xtoolbox apple stage-runtime <hash> <version>` creating `xsim-runtime-<version>` blob references that protect staged runtime DMGs from `xtoolbox apple remove`.
- **Live Joint Rehearsal:** Verified in isolated `XTOOLBOX_HOME` sandboxes combining `xtoolbox 0.1.0-dev` and Stage 4.4 `xsim 0.1.0-dev` (`wave6.27e`):
  1. Single-engine SpringBoard baseline: `xtoolbox-release verify-release --verify-binary-format`, `setup --engine podman`, `install xsim` (`version --json`), `doctor --json` (`container_engine=ok`, `xsim_runtime=ok`), `which simctl`/`xsim`, `simctl list runtimes`, `create`/`boot` (`7.77 s`)/`bootstatus`/`io screenshot` (`1170x2532` Home screen), bare `simctl list devices --json`, `compat audit --strict` (`27` logs, `0` fatal/Tier-1/Tier-2, `28` Tier-3), clean teardown.
  2. Dual-engine `install.sh` + `KingfisherApp.app` loop: real `install.sh --from-installer` bootstrap -> `env on` (bare `simctl` symlink) -> **Podman** (`7.57 s` boot, `KingfisherApp` `MAD=111.14`, `35` logs, `0` fatal/Tier-1/Tier-2, `64` Tier-3) -> switch `setup --engine docker` -> **Docker** on a dedicated device (`7.26 s` boot, `KingfisherApp` `MAD=111.10`, `27` logs, `0` fatal/Tier-1/Tier-2, `64` Tier-3) -> crisp visual frames on both engines and clean teardown (separate per-engine simulator devices avoid rootless Podman subuid permission conflicts on `session/device/data`).

### Stage 4 / 5.1–5.2 — Joint v1.0 Developer Workflow (`Linux rehearsed`, `.xtool-version` / `run` / `serve` / `rpc` / `promote` implemented)

- **Stage 5.1:** Implemented `.xtool-version` ancestor pin discovery (`project.rs`), versioned store override (`store::resolve_effective_executable`), one-command `xtoolbox run` with XML/binary `Info.plist` parsing and bounded cold-boot `FBSOpenApplicationService` launch retry (`runner.rs`, `cmd_stage4.rs`), and `0600` `STATE/rpc.sock` JSON RPC daemon `xtoolbox serve` (`rpc.rs`) ([ADR-005](adr/0005-project-pins-run-and-rpc-daemon.md)).
- **Stage 5.2:** Added `xtoolbox-release promote` + `.github/workflows/promote.yml` (`nightly` -> `stable` manifest promotion with Ed25519 signature verification and binary-format checks), added simulator control RPCs (`engine.set`, `sim.devices`, `sim.runtimes`, `sim.boot`, `sim.shutdown`, `sim.terminate`, `sim.openurl`), shipped the `xtoolbox rpc` CLI client, extended `xtoolbox run` with `--terminate-existing`, `--screenshot` (`5 s` post-launch settle), and `--open-url`, and synced `release/components.template.json` to refreshed `xsim 0.1.0-dev` (`sha256:c61cb9eb745790d347158e5644590c9e374b6724f77cffa93d4bf06012091c8a`, OCI `sha256:91353a61712b9012c7bed30d29e0094129ea11b8806c209b81faf97e00d5256f`).
- **Live Stage 5.2 rehearsal (`XTOOLBOX_HOME` isolated, `Podman`, iOS `26.5`):** `xtoolbox-release promote` + `verify-release --channel stable --verify-binary-format` -> `install xsim` -> `xtoolbox serve` (`9` requests over `0600` `rpc.sock`) -> `ping` / `engine.set` / `sim.runtimes` / `sim.devices` / `sim.boot` (`8.38 s`, settled Home `nonblack_frac=0.3553`) -> `xtoolbox run --screenshot` (`KingfisherApp.app`, `pid=3135`, crisp `1170x2532` frame `nonblack_frac=1.0`, `mean_luma=119.09`) -> `sim.terminate` -> `simctl io recordVideo --duration 4` (`22` frames, `294,253` bytes, `h264`, `1170x2532`, `yuv420p`) -> `sim.openurl` `https://stackflip.dev` (visibly rendered MobileSafari loading `stackflip.dev`, `nonblack_frac=0.9897`, `mean_luma=232.9`) -> `xsim compat audit --strict` (`35` logs, `0` fatal/Tier-1/Tier-2, `244` expected Tier-3) -> clean `sim.shutdown` / `shutdown` / `simctl delete` (`0` lingering containers). Remaining before public **v1.0** cut: `PRODUCTION_MINISIGN_PUBKEY`, hosted CI/release workflows, Stage 2.2/2.3 `xtoolbox upload`, and macOS packaging.

### Post-v1 (`In progress`)

- **Delivered early in Stage 5.1–5.2:** `.xtool-version` per-project pins, one-command `xtoolbox run` (with `--terminate-existing`, `--screenshot`, `--open-url`), local `xtoolbox serve` + `xtoolbox rpc` simulator control over `STATE/rpc.sock`, and `nightly` -> `stable` release promotion (`xtoolbox-release promote` + `.github/workflows/promote.yml`).
- **Remaining:** GPUI desktop app client over `STATE/rpc.sock` (including 1-click `pkexec` / PolicyKit component and `podman` onboarding), `.zsync` delta transfers for `xtool`, and native App Store distribution signing.

---

## Current Verification Baseline

Verified clean locally (unpushed):

| Suite | Command Scope | Passing Tests | Caveats |
| --- | --- | --- | --- |
| Root workspace | `fmt`, `check --workspace --all-targets --offline`, `clippy --offline -D warnings`, `test --workspace --offline`, `doc --offline -D warnings` | **146** (`111` `xtoolbox_core`, `4` `xtoolbox` bin, `8` `cli`, `7` `cli_stage1_3`, `8` `cli_stage2_1`, `2` `cli_stage3`, `6` `cli_stage4`) | Offline/mocked tests cover CLI/manifest/engine/project-pin/run/RPC seams; live Apple IDMSA/SRP, real OS keyrings, and `mobileAsset` CDN downloads remain unverified |
| Stage 5 Joint v1.0 rehearsals | Isolated `XTOOLBOX_HOME` running real `install.sh` + `xtoolbox 0.1.0-dev` + `xsim 0.1.0-dev` (`Podman` + `Docker` + `KingfisherApp.app` + `serve`/`rpc` + `run --screenshot` + `recordVideo` + `openurl`) | **Passed** (`7.57 s`/`8.38 s` Podman / `7.26 s` Docker boot, `0` fatal/Tier-1/Tier-2, `22`-frame H.264 MP4, MobileSafari `stackflip.dev`) | Signed loopback manifest used an ephemeral keypair (`xtoolbox-release`); public tag still awaits `PRODUCTION_MINISIGN_PUBKEY` and hosted CI runners |
| `spikes/asc-upload-spike` | `fmt`, `check --all-targets --locked`, `clippy --locked -D warnings`, `test --locked`, `doc --locked -D warnings` | **27** (`23` lib, `4` bin) | Offline & loopback HTTP fixtures; awaiting live `.ipa` + Apple Dev account |
| `tools/xtoolbox-release` | `fmt`, `check --all-targets --locked`, `clippy --locked -D warnings`, `test --locked`, `doc --locked -D warnings` | **25** (`19` lib, `6` bin) | Synthetic ELF/Mach-O fixtures, loopback `install.sh`, `promote`, & `TempDir`; hosted GitHub Actions CI & 4-target Linux musl / macOS release builds have not yet executed on hosted runners |
| Upstream live rehearsal | Loopback `install.sh` + live `xtool 1.24.0` + live `swiftly 1.2.0` probe + live simulator catalog | **Passed** (`XTOOLBOX_HOME` isolated) | Verified live `xtool 1.24.0` download/install/smoke, Pop!_OS `swiftly 1.2.0` fallback/init/`--version`/`list-available 6.4`, and `is_prerelease` on 7 live `Release Candidate` catalog entries; skipped full 1.05 GiB Swift `6.4.3` toolchain download over ~270 KiB/s WAN |
| Static & hygiene | `sh -n install.sh`, `sh -n scripts/build-release.sh`, `#![forbid(unsafe_code)]`, zero `#[allow(` | Clean | All crates and scripts verified locally |
