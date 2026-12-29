# Roadmap

Local status as of **2026-12-16**. The project follows the
[ADR-001](adr/0001-product-scope-hard-boundary-and-simctl-parity.md) component boundary,
the [ADR-002](adr/0002-static-binary-layout-manifests-and-stores.md) static layout and non-redistribution rules,
the [ADR-003](adr/0003-native-app-store-connect-uploader.md) upload contract,
the [ADR-004](adr/0004-xsim-oci-release-contract-and-linux-simctl.md) `xsim` OCI release & Linux `simctl` contract,
[ADR-005](adr/0005-project-pins-run-and-rpc-daemon.md) for `.xtool-version`, `xtoolbox run`, and `xtoolbox serve`,
and [ADR-0006](adr/0006-macos-auto-setup-and-offline-compat-matrix.md) for macOS auto-setup planning.

## Overview

| Stage | Status | Scope | Gate / Next Action |
| --- | --- | --- | --- |
| **Stage 0** | **Done** | Repo bootstrap, [TigerStyle guide](STYLE.md), [glossary](../GLOSSARY.md), [dependency allowlist](dependencies.md), ADR-001..003 + 2026-12-03 ADR-002 amendment | Complete (`21833ce`, `138a0f4`, `e1d75dc`, `8a12b75`) |
| **Stage 1 (1.1-1.4)** | **Done (locally validated)** | Static core, XDG/`XTOOLBOX_HOME` store, atomic swaps/rollback, minisign manifests, isolated `swiftly`, `env`/`implode`, `install.sh`, release/CI tooling | Real Linux `xtool`/`swiftly` upstream pins populated and locally rehearsed; remaining gate: operator keygen (`PRODUCTION_MINISIGN_PUBKEY` / `XTOOLBOX_MINISIGN_SECRET_KEY`) and hosted GitHub Actions CI & 4-target release workflows |
| **Stage 2.1** | **Done (fixture-tested)** | Content-addressed Apple Artifact Store, OS keyring, shared IDMSA auth (`apple_auth.rs`), parallel `ArtifactDownloader`, Apple catalogs & SDK handoff, non-`xsim` `doctor`, resumable `setup` | `apple_auth.rs` currently uses legacy plaintext `POST /signin` (no SRP-6a, no Hashcash, no Olympus `/v1/session` for `itctx`, trusted-device 2FA only) and requires live Apple verification / SRP-6a work; real OS keyrings and live `mobileAsset` / Apple CDN simulator runtime downloads also await live Apple Account verification (`apps/xtoolbox-apple-auth` provides an isolated WebView sign-in alternative) |
| **Stage 2.2** | **Reference spike** | Standalone `ASSET`-only ASC uploader spike (`spikes/asc-upload-spike/`) supporting `v1` `.p8` JWT and `iris` cookie | Awaits Apple Developer account + throwaway `.ipa` |
| **Stage 2.3** | **CLI available (offline/loopback)** | Native `xtoolbox upload` with Team API Key, Individual API Key or `iris` cookies, IPA preflight, chunked upload and polling | Authenticated live upload to Apple |
| **Stage 3 (3.1-3.2)** | **Done (local plumbing verified)** | Signed `"status": "stable"` `xsim` release + `OciRuntimePin` contract, `Podman` default + `Docker` option onboarding (`--engine`), Linux `simctl`/`xsim` & `argv[0]=simctl` dispatch (`XSIM_*`), `doctor` OCI/runtime checks, `apple stage-runtime` DMG reference protection ([ADR-004](adr/0004-xsim-oci-release-contract-and-linux-simctl.md)) | Local rehearsals passed; final joint `xsim`/`xdev` release pin sync awaits Stage 4.5 public cut |
| **Stage 4.1** | **Done (`xdev` sibling)** | `ComponentId::Xdev`, `xtoolbox install xdev`, `xtoolbox xdev` (with exported `XTOOLBOX_HOME` / `XTOOLBOX_DATA_DIR` / `XTOOLBOX_CACHE_DIR` / `XTOOLBOX_XTOOL` / `XTOOLBOX_DARWIN_SDK` / `XTOOLBOX_SIMCTL`), optional `doctor`, `usbmuxd`-only Linux setup, pinned `release/components.template.json`, isolated loopback rehearsal | Shipped locally; also delivered `.xtool-version` pins, `xtoolbox run`, `xtoolbox serve`/`rpc` (`STATE/rpc.sock`), and `xtoolbox-release promote` ([ADR-005](adr/0005-project-pins-run-and-rpc-daemon.md)) |
| **Stage 4.2** | **Done (offline & loopback verified)** | Clean-room unauthenticated Apple MobileAsset v2 / Pallas (`gdmf.apple.com/v2/assets` -> `updates.cdn-apple.com`, JWS & JSON decoding, multi-OS + `--arch` `universal`/`arm64`/`x86_64` filtering, 20 GiB disk floor, and **fail-closed cryptographic SHA-256 verification** straight into `DATA/apple/blobs/sha256/<sha256>` via `mobile_asset.rs` / `apple_catalog.rs`) + managed Linux Swift/LLDB shadow setup (`lldb-setup`), pure-Rust `.ips` + thin/fat Mach-O crash symbolication (`symbolicate`), USB & iOS 27 Tailnet wireless workflows (`device`), multi-distro onboarding (`distro` covering Arch/Omarchy, NixOS, Debian/Ubuntu, Fedora/RHEL, openSUSE), and experimental `no-xcode` (`sdk-free`) sysroot mode (`apple sdk-mode`) | Offline/loopback CLI & core suites pass; live Apple CDN MobileAsset DMG download, live LLDB debug session, and live iOS 27 Tailnet device run await host/device verification |
| **Stage 4.3** | **Wave 3 complete (offline/loopback)** | 49 typed RPC and MCP commands, five-tab Browser Hub with Streamable HTTP MCP, `apps/xtoolbox-app` (`gpui-kit` 1.0.0) over `0600 STATE/rpc.sock`, and `apps/xtoolbox-apple-auth` isolated native `WebView` sign-in helper | Earlier live headless RPC rehearsal passed; interactive GUI verification (`xtoolbox-app`, `xtoolbox-apple-auth`), native macOS and Linux ARM64 desktop builds, and tagged `xsim`/`xdev` release sync remain pending |
| **Stage 4.4** | **Done (offline & loopback verified)** | Pure-Rust RFC 1320 MD4 + zsync 0.6.2 rolling checksum delta transfer (`zsync.rs`) layered onto `NativeRangeDownloader` (`artifact_downloader.rs`, wired into `xtool` upgrades in `installer.rs`) with fail-closed SHA-256 verification & full-archive fallback, `xtoolbox-release build-zsync` + `.zsync` verification, and clean-room App Store distribution codesigning (`codesign.rs`, `xtoolbox sign` CLI with `.mobileprovision` policy checks, `CodeResources` v2, Mach-O `LC_CODE_SIGNATURE` SuperBlob, ECDSA P-256 CMS `SignedData`, zeroized `SecretPem`, tamper verification, and `.ipa` packaging, verified offline with synthetic P-256 fixtures) | Offline/loopback suites pass; live CDN `.zsync` upgrades and real-world Apple distribution certificate, provisioning profile, and App Store acceptance testing for `xtoolbox sign` remain external gates |
| **Stage 4.5** | **Local prep done - Joint Public Release Gate** | **Local prep done:** `actions/setup-xsim` composite GitHub Action (zero-dep ESM driver with plans for Linux x86_64 and both macOS architectures, Linux DMG reference staging without unpacking, and zero `Xcode.xip` input) and 4-target `--emit-zsync` / `--dry-run-matrix` packaging prep in `scripts/build-release.sh` & `.github/workflows/release.yml`. **Parked external gates:** re-sync polished `xsim` (Stages A-I) + `xdev` (Stages 4.2-5.3), commit `PRODUCTION_MINISIGN_PUBKEY`, live-verify hosted GitHub Actions CI + `setup-xsim` + 4-target signed releases, and live-test `xtoolbox upload` when Apple Dev Account is ready | Hosted CI/release verification, `PRODUCTION_MINISIGN_PUBKEY`, `xsim` Stage 4.5 sync, and live App Store Connect upload |
| **macOS setup** | **Offline planning available** | [ADR-0006](adr/0006-macos-auto-setup-and-offline-compat-matrix.md) offline planning, host discovery, diagnostics and session handling | [Rented-Mac spike](../spikes/macos-setup-spike/README.md) before live provisioning |
| **Environment linking (post-v1)** | **Proposed** | [ADR-0007](adr/0007-environment-linking.md) pairs Linux and macOS hosts over LAN, Tailscale, private VPNs or SSH without a StackFlip-hosted relay | Verify pairing, route changes and revocation across Linux and macOS |

---

## Wave 2 and 3 security and UX hardening

- **Offline planning.** The planner resolves Xcode and the Simulator runtime
  together. Reuse depends on local build, minimum macOS and SDK evidence.
  Forced combinations carry an unverified warning. Setup rejects root
  before prompting. RPC, MCP and the Hub expose the same read-only
  `setup.plan` operation. `xtoolbox-release compat-verify-index` compares
  runtime floors with local Simulator plists and SDK mappings.
- **Local services.** RPC protects active listeners, checks socket identity
  before cleanup and bounds client frames and subprocess output. The Hub
  validates browser origins and JSON media types. Non-loopback binds require
  explicit opt-in and a Bearer token. GPUI runs RPC requests and PolicyKit
  installs in background workers and reports the child process result.
- **Signed releases.** The downloader verifies the requested channel and
  publishes the Manifest and detached signature together. Readers accept
  regular files and only the managed relative links under
  `CACHE/downloads/manifest/`. Missing partners, redirected directories,
  chained links and invalid signatures fail verification. Only two absent
  entries count as an empty cache. On a channel mismatch, `doctor` skips
  compatibility evaluation and warns. The `setup` components step requires
  action, including on resume. Run `xtoolbox update --check` to refresh.
- **File integrity.** `xtoolbox sign` verifies profile contents against the
  embedded P-256 signer before checking policy (this does not establish Apple
  root trust) and is currently verified offline with synthetic P-256 fixtures;
  real-world Apple distribution certificate, provisioning profile, and App
  Store acceptance testing remain pending. The app is signed and verified in a
  private staging directory before an atomic exchange. Cross-filesystem imports
  recheck the original before deletion. Release verification checks the archive
  length and SHA-1 recorded in advertised `.zsync` files. The bootstrap script
  exits on signals and replaces staged links atomically on GNU and BSD systems.

## Stage Details

### Stage 0 - Foundations & ADRs (`Done`, 2026-12-03)

Commits: `21833ce`, `138a0f4`, `e1d75dc`, `8a12b75`.

- Bootstrapped the `xtoolbox` Cargo workspace with `#![forbid(unsafe_code)]`, TigerStyle Clippy thresholds (`clippy.toml`, 70-line function limit, zero `unwrap`/`expect`/`panic`/unchecked slice indexing in production), [GLOSSARY.md](../GLOSSARY.md), and [dependencies.md](dependencies.md).
- Accepted [ADR-001](adr/0001-product-scope-hard-boundary-and-simctl-parity.md) (`xsim` Hard Boundary, Joint v1.0 Linux-first release, prefixed CLI default, Apple `simctl` parity), [ADR-002](adr/0002-static-binary-layout-manifests-and-stores.md) (static musl layout, signed manifests, atomic activation/rollback, isolated `swiftly`, Apple Artifact Store + 2026-12-03 user-authenticated direct Apple download amendment), and [ADR-003](adr/0003-native-app-store-connect-uploader.md) (native Rust `xtoolbox upload` + Stage 2.2 validation spike).

### Stage 1 - Static Core, Signed Manifests, `xtool`/`Swift`, and Release Tooling (`Done (locally validated)`, 2026-12-03)

- **1.1 - Core Store, Layout & Dispatch (`e50c43d`, `329b681`):** XDG and `XTOOLBOX_HOME` resolution (`DATA`, `CACHE`, `CONFIG`, `STATE`), per-component advisory file locks, atomic symlink/`active.json` activation and offline rollback via `previous.json`, `config.toml`, prefixed dispatch (`xtoolbox xtool|swift|simctl|xsim|xdev`), default bare `DATA/bin/{xtoolbox,xdev,xsim}` shims (`xtool`/`swift`/`simctl` opt-in via `xtoolbox env on`) with `XTOOLBOX_BYPASS`, and the internal `SwiftProvider` seam.
- **1.2 - Signed Manifests & Atomic Installer (`8d13e8a`, `329b681`):** Pure-Rust Ed25519 minisign signature verification (`manifest.json` + `manifest.json.minisig`), `stable`/`nightly` channels, per-component pins and `compat` matrix warnings, bounded path-traversal/symlink-escape `.tar.gz` extraction, resumable HTTP Range downloader with streaming SHA-256 verification, 10-step atomic installer, and package-manager self-update refusal guard.
- **1.3 - `swiftly`, Environment Setup & Bootstrap (`9ddb0e6`, `35cf839`):** `IsolatedSwiftlyProvider` (`SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR` under `DATA/tools/swift/`), `env setup` / `implode`, 24-hour detached background `update --check` with interactive TTY stderr notice, and thin POSIX `install.sh` bootstrap (`SHA256SUMS` check -> atomic `DATA/current` swap -> `xtoolbox setup --from-installer`).
- **1.4 - Release & CI Tooling (`d10da25`, `ec4391e`, `016396c`):** Standalone `tools/xtoolbox-release` crate (`keygen`, deterministic `package-tarball`, `build-manifest` enforcing placeholder pin rejection, ADR-002 Apple artifact exclusion across `url`/`zsync`/`sig`, compiled-in `PRODUCTION_MINISIGN_PUBKEY` checks, and `xsim` policy checks -- initially preview-only in Stage 1.4 and promoted to `"status": "stable"` with `OciRuntimePin` validation in Stage 3.1 -- plus `verify-release` with strict directory allowlisting, hash-before-gunzip, and ELF static / Mach-O binary format checks), `release/components.template.json` (verified Linux `xtool 1.24.0` and immutable `swiftly 1.2.0` / `Swift 6.4.3` pins), `scripts/build-release.sh`, `.github/workflows/ci.yml` + `release.yml` (4-target matrix with native `ubuntu-24.04-arm` musl and isolated pre-built CI signer), `ureq 3.4.0` streaming idle-timeout handling, `swiftly init` derivative `--platform` fallback, and the [releasing runbook](releasing.md).
- **Validation boundary:** Validated locally via offline unit/CLI tests, synthetic ELF/Mach-O fixtures, and an isolated `XTOOLBOX_HOME` rehearsal covering loopback `install.sh`, live GitHub `xtool 1.24.0` install & `--version` smoke check, and live `swift.org` `swiftly 1.2.0` download/Pop!_OS fallback/`--version`/`list-available 6.4` (`Swift 6.4.3`). Full 1.05 GiB Swift `6.4.3` toolchain tarball download was not waited out on the ~270 KiB/s WAN link, and hosted GitHub Actions CI (`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`) plus live 4-target release runs have not yet executed on hosted runners.

**Operator checklist before cutting the first public binary tag:**
1. Generate the production minisign keypair, store `XTOOLBOX_MINISIGN_SECRET_KEY` in GitHub Actions secrets, and commit `PRODUCTION_MINISIGN_PUBKEY` in `crates/xtoolbox-core/src/manifest.rs`.
2. **[Done for Linux]** Verified upstream Linux `xtool 1.24.0` and immutable `swiftly 1.2.0` (`Swift 6.4.3`) SHA-256 digests and exact byte counts are populated in `release/components.template.json` (placeholder pins remain rejected by `build-manifest`).
3. Verify green hosted `.github/workflows/ci.yml` (`musl-static` + Ubuntu/macOS jobs) and dry-run `.github/workflows/release.yml` on the `nightly` channel.

### Stage 2.1 - Apple Artifact Store, Auth, Catalogs & Onboarding (`Done (fixture-tested)`, 2026-12-03)

Commits: `b6541b0`, `376c164`, `b8b9a11`, `529801a`, `3874dfc`.

- **Content-addressed Apple Artifact Store:** `xtoolbox apple import|list|remove` storing unmodified Apple archives under `DATA/apple/blobs/sha256/<sha256>` with reference tracking in `DATA/apple/index.json`, disk-space floor checks, XIP TOC / DMG header inspection, cross-filesystem (`EXDEV`) copy-verify-confirm protection, and reference-safe deletion.
- **Shared IDMSA Auth & `OsKeyring`:** Zeroizing Apple Account web IDMSA authentication module (`crates/xtoolbox-core/src/apple_auth.rs`) pinned to `https://idmsa.apple.com` in production, stdin-piped bounded `OsKeyring` (`secret-tool` on Linux with single-segment D-Bus socket + Secret Service lookup probe; `security -i` / hex payload on macOS; explicit refusal to persist sessions on headless hosts without Secret Service), and CLI `apple login|logout|status` with TTY safety guards. **Current protocol limitation:** `crates/xtoolbox-core/src/apple_auth.rs` currently implements legacy plaintext JSON `POST /signin` (`{ accountName, password, rememberMe }`) with trusted-device 2FA only (`POST /verify/trusteddevice/securitycode` and `GET /2sv/trust`); it does **not** implement SRP-6a (`POST /signin/init` + `POST /signin/complete`), Hashcash (`X-Apple-HC`) challenge solving, SMS/phone 2FA fallback, or Olympus `/v1/session` exchange for `itctx`, and requires live Apple verification and SRP-6a work before production CLI sign-in can be relied upon. Separately, `apps/xtoolbox-apple-auth` provides an isolated native `WebView` sign-in helper (`WebKitGTK 4.0` on Linux, Safari `WKWebView` on macOS) that captures browser session cookies into `OsKeyring`.
- **Downloads, Catalogs & SDK Handoff:** `crates/xtoolbox-core/src/artifact_downloader.rs` provides the `ArtifactDownloader` trait (`NativeRangeDownloader` parallel HTTP Range engine with strong `ETag` / `If-Match` representation binding for digestless transfers, plus `Aria2cDownloader` selectable via `select_artifact_downloader` when `aria2c` is on `PATH`), allowlists five official Apple CDN hosts (`OFFICIAL_APPLE_CDN_HOSTS`: `download.developer.apple.com`, `updates.cdn-apple.com`, `swcdn.apple.com`, `devimages-cdn.apple.com`, `developer.apple.com`), and implements `probe_fastest_mirror` (`HEAD`, falling back to `Range: bytes=0-0` on HTTP `405`) over caller-supplied `ArtifactDownloadRequest.mirror_urls` (`1..=16` candidates) to check latency, Range support, `Content-Length`, and strong `ETag`. Both `crates/xtoolbox-core/src/apple_catalog.rs` (`download_and_import_catalog_entry`) and `crates/xtoolbox-core/src/mobile_asset.rs` (`download_and_import_resolved_asset_internal`) currently instantiate `NativeRangeDownloader::default()` directly (bypassing `select_artifact_downloader` / external `aria2c`) and pass a single-entry `mirror_urls: vec![url]` resolved from the catalog or Pallas response (`download.developer.apple.com` for authenticated Xcode `.xip` downloads; `updates.cdn-apple.com` for MobileAsset runtimes), rather than synthesizing or racing multi-mirror candidates across CDN hosts; `probe_fastest_mirror` therefore probes that single resolved URL. `apple_catalog.rs` parses the unauthenticated `dvtdownloadableindex` simulator catalog (`fetch_simulator_catalog`, reporting both `direct_url` and `mobile_asset` entries; `select_catalog_entry` pins `latest` to stable-preferred `direct_url`, while `select_catalog_entry_for_arch` falls back to `mobile_asset` for `latest` when no direct URL matches) and the authenticated Xcode `.xip` catalog (`fetch_xcode_catalog` / `fetch_xcode_catalog_with_session` against `developer.apple.com`), paired with CLI `apple catalog|download|install-sdk` and locked/exclusive `xtool-sdk` reference replacement on `xtool sdk install`.
- **Diagnostics & Onboarding:** Sub-second non-`xsim` `xtoolbox doctor --json` and idempotent, resumable `xtoolbox setup` wizard (including Linux Darwin SDK status verification; Stage 3 later added host container-engine and prepared-runtime checks under ADR-004 while preserving the Hard Boundary against container/GPU internals).
- **Validation boundary:** Automated tests verified Stage 2.1 flows strictly against loopback HTTP servers, synthetic plist/catalog fixtures, and mock `secret-tool` / `xtool` scripts, plus a live unauthenticated `dvtdownloadableindex` simulator catalog fetch confirming all `Release Candidate` entries report `is_prerelease: true`. Live Apple Account verification (including SRP-6a, Hashcash, and Olympus `/v1/session` work for `apple_auth.rs`), real OS keyrings (live Linux D-Bus Secret Service and macOS Keychain), and live `mobileAsset` / Apple CDN simulator runtime downloads remain unverified pending a live Apple Account run.

### Stage 2.2 - App Store Connect `ASSET`-Only Upload Spike (`Reference spike`, 2026-12-03)

Commits: `3cf2fc1`, `0471c94`.

- Isolated standalone binary (`spikes/asc-upload-spike/`, excluded from root workspace `members`) implementing bounded `.ipa` ZIP/`Info.plist` preflight, ES256 `.p8` JWT auth (`v1`), `myacinfo` / `itctx` web cookie auth (`iris`), presigned chunked `PUT` uploads with clean header handling and retries, streaming SHA-256/MD5 checksums, `--dry-run --json`, and bounded `buildUploads` polling.
- **Remaining gate:** Empirical verification against a real throwaway `.ipa` and Apple Developer account for the four ADR-003 Section 4 unknowns recorded in [spikes/asc-upload-spike/README.md](../spikes/asc-upload-spike/README.md):
  1. `ASSET`-only sufficiency without `ASSET_DESCRIPTION` (`AppStoreInfo.plist`).
  2. Public `v1` vs `iris` endpoint parity.
  3. Accepted `sourceFileChecksums` algorithms (`MD5` vs `SHA_256`) and gzip/`iris` header behavior.
  4. Real multi-tens-of-MB upload chunk sizes, concurrency, and retry stability.

### Stage 2.3 - Native `xtoolbox upload` (offline and loopback verified)

- The main CLI accepts `xtoolbox upload <path.ipa>` and `xtoolbox upload --ipa <path.ipa>`.
  It checks for signing files, reads `Info.plist`, computes checksums and validates
  credentials locally. Use `--dry-run --json` for a redacted plan with no HTTP.
- The public API uses a Team API Key with `iss` or an Individual API Key with
  `sub: "user"` and no issuer. `--individual` ignores an inherited `ASC_ISSUER_ID`.
  The `iris` endpoint accepts `myacinfo` and optional `itctx` cookies.
- Loopback tests cover app lookup, `ASSET` reservation, presigned chunk uploads,
  retries, checksum commit and bounded processing polls with `--wait`.
  The Stage 2.2 questions still need an authenticated test IPA upload to Apple.
  Automatic API key creation and `ASSET_DESCRIPTION` generation remain outside
  the current CLI.

### Stage 3 - `xsim` Integration (`Done locally; xsim promoted to "status": "stable"`, 2026-12-11)

- **3.1 - Signed `xsim` Release Contract & OCI Engine Onboarding:** Aligned with [ADR-004](adr/0004-xsim-oci-release-contract-and-linux-simctl.md): added `OciRuntimePin` metadata (`repository`, `tag`, `digest`, `image_id`, `platform`, plus `gpl_source_*`) to `manifest.json`, promoted `ComponentId::Xsim` to `ComponentStatus::Stable` in `RESERVED_COMPONENT_SLOTS` and `release/components.template.json` (pinned to `xsim 0.1.0-dev` host tarball `sha256:669143d6dc20dc336dfcb4b63358f27903c83560fb19592adbe94d1cc3440556` and `ghcr.io/stackflip/xsim-runtime:wave6.27e` `sha256:c6ee5488830f9fc28154757110fa4b0275bb8ed8e542f97102b7e5928dda84d3`), enforced `validate_xsim_policy` in `xtoolbox-release`, wired `bin/xsim version --json` smoke checks in `installer.rs`, added `SetupStep::ContainerEngine` + `xtoolbox setup --engine podman|docker` persisted in `CONFIG/config.toml` with distro `sudo`/`pkexec` (`dev.stackflip.xsim.install-engine`) install planning, and added `container_engine` + `xsim_runtime` (`11` total checks) to `xtoolbox doctor --json`.
- **3.2 - Linux `simctl`/`xsim` Dispatch & Runtime Reference Protection:** Wired `xtoolbox simctl`, bare `argv[0] = simctl` symlinks, `xtoolbox xsim`, and `xtoolbox which simctl|xsim` to active `ComponentId::Xsim` on Linux while preserving macOS `xcrun simctl` passthrough, exporting `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`, `XSIM_CONFIG_DIR`, and `XSIM_ENGINE` cleanly; added bounded `discover_ios_runtimes` (`DATA/runtimes/` + `DATA/runtimes/ios/`) and `xtoolbox apple stage-runtime <hash> <version>` creating `xsim-runtime-<version>` blob references that protect staged runtime DMGs from `xtoolbox apple remove`.
- **Live Joint Rehearsal:** Verified in isolated `XTOOLBOX_HOME` sandboxes combining `xtoolbox 0.1.0-dev` and Stage 4.4 `xsim 0.1.0-dev` (`wave6.27e`):
  1. Single-engine SpringBoard baseline: `xtoolbox-release verify-release --verify-binary-format`, `setup --engine podman`, `install xsim` (`version --json`), `doctor --json` (`container_engine=ok`, `xsim_runtime=ok`), `which simctl`/`xsim`, `simctl list runtimes`, `create`/`boot` (`7.77 s`)/`bootstatus`/`io screenshot` (`1170x2532` Home screen), bare `simctl list devices --json`, `compat audit --strict` (`27` logs, `0` fatal/Tier-1/Tier-2, `28` Tier-3), clean teardown.
  2. Dual-engine `install.sh` + `KingfisherApp.app` loop: real `install.sh --from-installer` bootstrap -> `env on` (bare `simctl` symlink) -> **Podman** (`7.57 s` boot, `KingfisherApp` `MAD=111.14`, `35` logs, `0` fatal/Tier-1/Tier-2, `64` Tier-3) -> switch `setup --engine docker` -> **Docker** on a dedicated device (`7.26 s` boot, `KingfisherApp` `MAD=111.10`, `27` logs, `0` fatal/Tier-1/Tier-2, `64` Tier-3) -> crisp visual frames on both engines and clean teardown (separate per-engine simulator devices avoid rootless Podman subuid permission conflicts on `session/device/data`).

### Stage 4.1 & 5.1-5.2 Plumbing (`4.1 Complete`; Joint v1.0 awaits final `xsim`/`xdev` release pin sync; `.xtool-version` / `run` / `serve` / `rpc` / `promote` rehearsed)

- **Stage 4.1 (`xdev` Sibling Integration, Complete):** Added `ComponentId::Xdev` and optional `doctor` status check, wired `xtoolbox install xdev` and `xtoolbox xdev` dispatch (exporting real `XTOOLBOX_HOME`, `XTOOLBOX_DATA_DIR`, `XTOOLBOX_CACHE_DIR`, `XTOOLBOX_XTOOL`, `XTOOLBOX_DARWIN_SDK`, and `XTOOLBOX_SIMCTL`, preserving Linux `usbmuxd`-only host setup without Node/Bun/Ruby/`libimobiledevice-utils`), pinned `xdev 0.1.0-dev` (`sha256:d433ad2295312cc927e367270826bb3a3cf93baa6b77b7f57a0f5a7ec921d084`, `1,821,727` bytes) in `release/components.template.json` with `rejects_invalid_xdev_pins_and_apple_urls`, and verified end to end in an isolated `XTOOLBOX_HOME` loopback rehearsal (`xtoolbox-release build-manifest` + `verify-release`, `xtoolbox install xdev`, `xtoolbox which xdev --json`, `xtoolbox xdev --version`, `xtoolbox xdev doctor`, and `xtoolbox xdev plan ~/projects/lakeside --json`).

- **Stage 5.1:** Implemented `.xtool-version` ancestor pin discovery (`project.rs`), versioned store override (`store::resolve_effective_executable`), one-command `xtoolbox run` with XML/binary `Info.plist` parsing and bounded cold-boot `FBSOpenApplicationService` launch retry (`runner.rs`, `cmd_stage4.rs`), and `0600` `STATE/rpc.sock` JSON RPC daemon `xtoolbox serve` (`rpc.rs`) ([ADR-005](adr/0005-project-pins-run-and-rpc-daemon.md)).
- **Stage 5.2:** Added `xtoolbox-release promote` + `.github/workflows/promote.yml` (`nightly` -> `stable` manifest promotion with Ed25519 signature verification and binary-format checks), added simulator control RPCs (`engine.set`, `sim.devices`, `sim.runtimes`, `sim.boot`, `sim.shutdown`, `sim.terminate`, `sim.openurl`), shipped the `xtoolbox rpc` CLI client, extended `xtoolbox run` with `--terminate-existing`, `--screenshot` (`5 s` post-launch settle), and `--open-url`, and synced `release/components.template.json` to refreshed `xsim 0.1.0-dev` (`sha256:c61cb9eb745790d347158e5644590c9e374b6724f77cffa93d4bf06012091c8a`, OCI `sha256:91353a61712b9012c7bed30d29e0094129ea11b8806c209b81faf97e00d5256f`).
- **Live Stage 5.2 rehearsal (`XTOOLBOX_HOME` isolated, `Podman`, iOS `26.5`):** `xtoolbox-release promote` + `verify-release --channel stable --verify-binary-format` -> `install xsim` -> `xtoolbox serve` (`9` requests over `0600` `rpc.sock`) -> `ping` / `engine.set` / `sim.runtimes` / `sim.devices` / `sim.boot` (`8.38 s`, settled Home `nonblack_frac=0.3553`) -> `xtoolbox run --screenshot` (`KingfisherApp.app`, `pid=3135`, crisp `1170x2532` frame `nonblack_frac=1.0`, `mean_luma=119.09`) -> `sim.terminate` -> `simctl io recordVideo --duration 4` (`22` frames, `294,253` bytes, `h264`, `1170x2532`, `yuv420p`) -> `sim.openurl` `https://stackflip.dev` (visibly rendered MobileSafari loading `stackflip.dev`, `nonblack_frac=0.9897`, `mean_luma=232.9`) -> `xsim compat audit --strict` (`35` logs, `0` fatal/Tier-1/Tier-2, `244` expected Tier-3) -> clean `sim.shutdown` / `shutdown` / `simctl delete` (`0` lingering containers). Remaining before public **v1.0** cut: `PRODUCTION_MINISIGN_PUBKEY`, hosted CI/release workflows, live `xtoolbox upload` verification, and macOS packaging.

### Stages 4.2-4.5 - Promoted v1.0 Baseline & Joint v1.0 Release (`4.2-4.4 + 4.5 prep Done offline`, 2026-12-11)

Promoted tracks below form the `v1.0` baseline (remaining deferred work is tracked under [Post-v1 Backlog](#post-v1-backlog)), incorporating the 2026-12-11 Architecture Council moves:

- **Delivered early in Stage 5.1-5.2 local plumbing:** `.xtool-version` per-project pins, one-command `xtoolbox run` (with `--terminate-existing`, `--screenshot`, `--open-url`), local `xtoolbox serve` + `xtoolbox rpc` simulator control over `0600 STATE/rpc.sock`, and `nightly` -> `stable` release promotion (`xtoolbox-release promote` + `.github/workflows/promote.yml`).
- **Stage 4.2 (`e5f8c44`, Done offline & loopback verified):**
  - Implemented unauthenticated Apple MobileAsset v2 / Pallas resolver (`mobile_asset.rs`, JWS & JSON decoding, fail-closed SHA-256 verification before committing into `DATA/apple/blobs/sha256/<sha256>`, 20 GiB disk floor `MOBILE_ASSET_DISK_FLOOR_BYTES`, and multi-OS + `--arch` `universal`/`arm64`/`x86_64`/`all` filtering in `apple_catalog.rs` and `cmd_stage2.rs`) while preserving ADR-002 non-redistribution rules and `xtoolbox apple import`.
  - Shipped managed Linux Swift/LLDB shadow setup (`xtoolbox lldb-setup`), pure-Rust `.ips` crash symbolication with thin/fat Mach-O and `.dSYM` source lines (`xtoolbox symbolicate`), USB & iOS 27 Tailnet wireless device planning (`xtoolbox device`), multi-distro onboarding (`xtoolbox distro` covering Arch/Omarchy, NixOS, Debian/Ubuntu, Fedora/RHEL, openSUSE), and experimental `no-xcode` (`sdk-free`) sysroot mode (`xtoolbox apple sdk-mode`).
- **Stage 4.3 (Wave 3 complete, verified offline and on loopback)**
  - The 49-command `COMMAND_TABLE` supplies `xtoolbox schema`, Unix socket RPC
    and 49 typed tools for `xtoolbox mcp`. MCP 2025-03-26 annotations describe
    read-only, destructive, idempotent and open-world behavior.
    `xtoolbox mcp --print-config` prints the stdio client configuration.
  - `apps/xtoolbox-app` (`xtoolbox-app`) is the standalone desktop app built on
    `gpui-kit` 1.0.0 over `0600 STATE/rpc.sock`, with Cupertino Light/Dark
    theming, bundled `Inter` + `Geist Mono` Linux typography (native `SF Pro` +
    `SF Mono` on macOS), Setup Assistant, Overview, Simulators (including
    standby pool, launch, clone, apps, and keychain drawers), Apple Store, Upload
    & Sign, Tools & MCP, Appearance, and About views.
    [scripts/build-desktop-release.sh](../scripts/build-desktop-release.sh)
    packages `xtoolbox-app` separately to keep GPUI out of the static CLI. It
    passes `just app-check` offline and runs in Linux CI (`ubuntu-latest`);
    native macOS / Linux ARM64 builds and interactive live-host verification
    await host runs.
  - `apps/xtoolbox-apple-auth` is an isolated out-of-process native Apple
    Account `WebView` sign-in helper (`WebKitGTK 4.0` with a private `0700`
    temporary profile wiped on exit on Linux; Safari `WKWebView` via Swift
    helper on macOS) that stores captured `myacinfo`, `itctx`, and
    `ADCDownloadAuth` cookies solely in `OsKeyring` and emits only non-secret
    status JSON on stdout. It passes `just apple-auth-check` offline and runs
    in CI on `macos-latest` and `ubuntu-22.04` (because `webkit2gtk = "=0.18.2"`
    / `soup2 = "=0.2.0"` bind `webkit2gtk-4.0`, which Ubuntu 24.04 dropped in
    favor of `webkit2gtk-4.1`); live Apple Account sign-in awaits real-account
    verification.
  - `xtoolbox hub` serves a self-contained loopback dashboard with no external
    assets. It shows cached update plans, USB and keyring readiness, local IPA
    preflight results, prepared runtimes and pool status. The searchable
    Explorer runs live calls through `POST /api/rpc` or Streamable HTTP
    `POST /mcp` using `tools/call`. Both the dashboard and Explorer require
    inline confirmation for destructive actions. The browser keeps the Bearer
    token in memory only. Authenticated loopback tests cover `apple.status`
    and `device.usb` over RPC and `xtoolbox_apple_status` over MCP.
  - Earlier Wave F live Podman iOS 26.5 checks verified `xtoolbox serve` (`0o600 STATE/rpc.sock`), `xtoolbox-desktop --dry-run --json` (`connected: true`, `2` devices), `sim.standby` (`7.3 ms`), `xtoolbox run --app ... --dry-run` selecting `Standby` over `Shutdown`, and `sim.boot` resume (`6.7 ms` RPC / `10.4 ms` total).
- **Stage 4.4 (`8c552cd`, Done offline & loopback verified):**
  - Layered a pure-Rust RFC 1320 MD4 + zsync 0.6.2 rolling checksum delta engine (`zsync.rs`) onto `NativeRangeDownloader` (`artifact_downloader.rs`, wired into `xtool` upgrades in `installer.rs`) with fail-closed SHA-256 verification and automatic full-archive fallback, plus `build-zsync` and `.zsync` verification in `tools/xtoolbox-release`.
  - Implemented clean-room App Store distribution codesigning and verification (`codesign.rs`, `xtoolbox sign` CLI) supporting `.mobileprovision` CMS/plist policy checks, deterministic `_CodeSignature/CodeResources` (v2 SHA-256), Mach-O `LC_CODE_SIGNATURE` SuperBlob, ECDSA P-256 CMS `SignedData`, zeroized `SecretPem`, tamper verification, and `.ipa` (`Payload/<App>.app`) assembly. Verified offline with synthetic ECDSA P-256 fixtures only; real-world Apple distribution certificate, provisioning profile, and App Store acceptance testing remain external gates.
- **Stage 4.5 (Local prep done in `8c552cd`; Joint Public Release Gate parked on external gates):**
  - **Local prep complete:** Added `actions/setup-xsim` composite GitHub Action (zero-dep ESM driver + `node --test` suite covering three supported plans and Linux arm64 rejection, Linux DMG reference staging without unpacking, and zero `Xcode.xip` input) and `--emit-zsync` / `--dry-run-matrix` 4-target packaging prep in `scripts/build-release.sh` and `.github/workflows/release.yml`, plus `app-check`, `apple-auth-check`, and `actions-check` wiring in `justfile` and `.github/workflows/ci.yml`.
  - The action rejects Linux arm64 even in a dry run because only Linux
    x86_64 has an `xsim` asset. macOS uses `xcrun simctl` passthrough. The
    deprecated `cache-runtimes` input is ignored and Apple Artifacts stay
    out of hosted caches. A Linux staging receipt records a DMG reference.
    Reporting a read-only mount also requires matching kernel mount data.
    Offline tests exercise these checks with fixtures.
  - **Parked external gates:** Re-sync final `xsim` (Stages A-I) + `xdev` (Stages 4.2-5.3) into `xtoolbox`, commit `PRODUCTION_MINISIGN_PUBKEY`, live-verify hosted GitHub Actions CI + `setup-xsim` + 4-target signed releases, and live-test `xtoolbox upload` once an Apple Developer Account is available.

### macOS setup progress under [ADR-0006](adr/0006-macos-auto-setup-and-offline-compat-matrix.md)

- **PR 1 (`22ba875`)** embeds [compatibility.json](../crates/xtoolbox-core/data/compatibility.json)
  for offline resolution. The planner distinguishes bundled SDKs from separately
  installed Simulator runtimes. `just tools-check` runs
  `xtoolbox-release compat-check` and checks the embedded copy against the file.
- **PR 2 (`60a18c9`)** checks `hw.optional.arm64` in `install.sh` to select the
  native binary under Rosetta. Read-only [host discovery](../crates/xtoolbox-core/src/macos_host.rs)
  supplies five additional `doctor` checks on macOS (`macos_host`, `rosetta`,
  `xcode_installation`, `macos_sim_runtimes` and `macos_compat_plan`).
  Both setup modes reject root using `geteuid()`. On macOS,
  `xtoolbox setup --dry-run [--xcode <version>] [--ios-runtime <version>] [--allow-unverified] [--json]`
  reports a plan or a compatibility error without signing in or installing software.
  Text and JSON dry runs both skip update notices and background checks.
- **PR 3A (`e63c2be`)** adds a bounded `security show-keychain-info` probe for
  a locked or unavailable macOS Keychain. Loopback tests exercise the handoff
  of ephemeral session cookies from login to catalog lookup and download in
  one process. The CLI flag `--ephemeral` belongs to `apple login` only.
- Offline tests of [provisioning](../crates/xtoolbox-core/src/macos_provision.rs)
  use isolated bundles and mock host operations. They cover signature and
  identity checks, placement without overwriting an existing bundle, explicit
  consent, resuming activation and adding a runtime. The system adapter blocks
  live changes.
- **Live provisioning** awaits the [rented-Mac spike](../spikes/macos-setup-spike/README.md).
  Verify live sign-in, Keychain behavior over SSH, archive variants, privileges,
  runtime formats, host constraints and disk usage before wiring automatic
  acquisition, Xcode expansion and activation, license consent, first launch
  and native runtime installation into `setup`.

---

## Post-v1 Backlog

Items explicitly deferred until after v1.0 ships:

- **Environment linking** ([ADR-0007](adr/0007-environment-linking.md), proposed)
  1. Add opt-in host sharing and one-time QR or link pairing. Show read-only
     host status and device inventory in the CLI and desktop. Let the owner
     revoke each client independently. Keep local RPC private.
  2. Learn LAN and Tailscale routes automatically, including Headscale-managed
     clients. Support manual private VPN addresses and SSH. Reconnect to the
     same host when networks change, and show it as offline if no route works.
  3. Verify LAN → VPN → LAN switching, host identity checks and revocation on
     Linux and macOS [before release](adr/0007-environment-linking.md#verification).
     Physical iPhone pairing and deployment remain separate from host linking.

- **Simulator streaming in the browser**
  - Update the Browser Hub UI first. Then let developers open a running
    simulator and watch its live screen in a desktop or mobile browser.
    Start locally, then support linked hosts over the developer's network
    without a StackFlip relay.
  - Follow [Expo Simulators (EAS)](https://docs.expo.dev/eas/simulators/how-to/hand-off-a-session/)
    for live previews. A teammate opening the link should see the same
    running app, exactly where the developer or agent left it.
  - Add access controls for sharing. Offer a time-limited link or QR code for one
    simulator. Default to viewing and require a separate grant for input.
    Pairing a host alone grants neither permission.
  - Keep streaming and input in `xsim` under [ADR-0001](adr/0001-product-scope-hard-boundary-and-simctl-parity.md).
    Verify that viewers cannot send input, switch simulators or access the
    rest of the Hub. Expiry or revocation must end active sessions and
    prevent reconnection without shutting down the simulator.

- **Desktop error tracking (PostHog):** Website analytics for `xtoolbox.dev` (cookieless via Cloudflare Worker proxy) ship in v1; native binary/desktop error tracking is deferred to post-v1:
  - **Project isolation:** Use a separate PostHog project (`xtoolbox-desktop`, distinct from `xtoolbox-web` on Pay-as-you-go with a billing cap) to isolate API keys and Error Tracking queues; if staying on the 1-project Free plan, tag every event with `surface` (`web` / `desktop`) and `env` (`prod` / `dev`) and keep browser JS exception autocapture off.
  - **Desktop app (`apps/xtoolbox-app`):** Opt-out by default on interactive installs, automatically disabled in CI, always disabled when `DO_NOT_TRACK=1`, overridable via `XTOOLBOX_TELEMETRY_ENABLED=0` and a Settings toggle, using hashed anonymous IDs. Keep the CLI (`xtoolbox`) telemetry-free.
  - **Privacy & scrubbing (ADR-002 / secret hygiene):** Keep full diagnostic logs strictly local under `STATE/logs/` (do not stream raw logs via OTLP). Send only structured, scrubbed Rust `Result` errors and panics (version, channel, OS/distro/arch, error kind, redacted message/frames) -- never Apple credentials, `myacinfo`/`itctx`/`ADCDownloadAuth` cookies, `.p8` keys, presigned URLs, or raw local paths.
  - **Rust SDK & symbolication pipeline:** Use the blocking `posthog` crate (`default-features = false, features = ["error-tracking", "tls"]`, no Tokio requirement) with `capture_panics(true)`. In release CI, build with `debug = "line-tables-only"` (Linux `strip = "none"`, macOS `split-debuginfo = "packed"`), upload ELF/DWARF or `.dSYM` symbols via PostHog's `hog` CLI, and then `strip` the release binary before packaging. (Native C/GPU/WebKitGTK `SIGSEGV` minidump reporting remains outside PostHog desktop coverage if needed later.)

---

## Long-term idea for v2 or later — Windows with a managed WSL2 distribution

**Revisit no earlier than v2 planning.** No Windows release is scheduled.
This idea is outside the post-v1 backlog and requires no changes to the
current Linux, macOS or WSL2 work.

A future Windows CLI or desktop app could install and manage a dedicated
[WSL2 distribution](https://learn.microsoft.com/en-us/windows/wsl/build-custom-distro),
as [Docker Desktop does](https://docs.docker.com/desktop/features/wsl/).
Developers could work entirely from PowerShell or the desktop app without
opening a Linux shell or configuring their own distribution. Enabling WSL2
may still require administrator approval and a restart.

The Linux Toolbox and its Components could run inside that distribution.
The existing CLI and Simctl Interface let us defer Windows integration until
there is demand. Apple Artifacts would still come from the user or directly
from Apple.

If revisited, first verify simulator boot, graphics and input on the standard
WSL2 kernel, then measure build performance for projects stored on Windows.
A custom distribution controls the Linux userspace while [WSL2 kernel settings
apply across distributions](https://learn.microsoft.com/en-us/windows/wsl/wsl-config).

---

## Current Verification Baseline

On Linux, `just check` passed **765 offline and loopback tests** across the
seven suites below. The release matrix dry runs, VitePress docs build, script
checks, and earlier live rehearsals are excluded from that count.

| Suite | Command Scope | Passing Tests | Caveats |
| --- | --- | --- | --- |
| Root workspace (`just rust-check`) | `fmt`, `check --workspace --all-targets --offline`, `clippy --offline -D warnings`, `doc --offline -D warnings`, `test --workspace --offline` | **441** (`338` core, `16` CLI binary, `87` across 9 CLI integration suites) | Offline/loopback/mocked tests; `apple_auth.rs` legacy plaintext `POST /signin` (SRP-6a/Hashcash/Olympus pending), real OS keyrings, live CDN MobileAsset/`.zsync` downloads, real-world Apple distribution cert / provisioning profile / App Store acceptance for `xtoolbox sign` (synthetic P-256 fixtures only), authenticated App Store Connect upload, and live iOS 27 Tailnet/LLDB sessions remain unverified |
| `apps/xtoolbox-app` (`just app-check`) | `fmt`, `check --all-targets --offline`, `clippy --offline -D warnings`, `doc --offline -D warnings`, `cargo test --offline` | **192** (`190` lib, `2` bin) | Headless `gpui-kit` unit/CLI/0600-socket tests only; never opens live GPUI windows or touches GPU; packaged separately via `scripts/build-desktop-release.sh` |
| `apps/xtoolbox-apple-auth` (`just apple-auth-check`) | `fmt`, `check --all-targets --offline`, `clippy --offline -D warnings`, `doc --offline -D warnings`, `cargo test --offline` | **8** (`8` lib, `0` bin) | Headless CLI, URL-guard, `0700` temp profile, cookie redaction, cancellable persistence, and macOS helper pipe tests only; live WebView sign-in awaits real Apple Account verification; Linux CI runs on `ubuntu-22.04` while Linux binds `webkit2gtk-4.0` / `libsoup2.4`; `macos_webview.rs` requires macOS CI for native compilation |
| `actions/setup-xsim` (`just actions-check`) | `node --test actions/setup-xsim/scripts/setup-xsim.test.mjs` | **10** | Three supported plans, Linux arm64 rejection, DMG mount fixtures and hosted cache exclusion. Hosted execution awaits Stage 4.5 |
| `infra/cloudflare-worker` (`just worker-check`) | `node --test infra/cloudflare-worker/test/*.test.mjs` | **25** | Offline Worker HTTP Range 206 / ADR-002 / streaming proxy cap / `If-Match` full-GET race tests, atomic `current.json` manifest generation switch + `X-Manifest-Generation` / `?generation=<sha256>` pinned retrieval + fail-closed pointer & mid-publish fault-injection tests, manifest target-set/sidecar/digest validation, atomic S3 `If-None-Match: *` write-once immutable R2 upload & concurrent-writer race + bounded check tests (using `--dry-run-matrix`), top-level `wrangler.toml` route checks, and CI release/promote/CDN/deploy-site workflow contract checks; live R2 publish and Cloudflare deployment require CI secrets |
| `tools/xtoolbox-release` (`just tools-check`) | `fmt`, `check --all-targets --offline`, `clippy --offline -D warnings`, `doc --offline -D warnings`, `cargo test --offline` | **62** (`51` lib, `11` bin) | Offline `compat-check`, CLI & version-bound staged/verified desktop `SHA256SUMS.minisig` signing/verification, stale managed release preflight on existing-directory promotion, trailing slash/dot symlink normalization, synthetic ELF/Mach-O fixtures, loopback `install.sh`, `promote`, `build-zsync`, `xdev` template validation, & `TempDir`; hosted GitHub Actions CI & 4-target release builds have not yet executed on hosted runners |
| `spikes/asc-upload-spike` (`just spike-check`) | `fmt`, `check --all-targets --offline`, `clippy --offline -D warnings`, `doc --offline -D warnings`, `cargo test --offline` | **27** (`23` lib, `4` bin) | Offline & loopback HTTP fixtures; awaiting live `.ipa` + Apple Dev account |
| Release matrix dry-run | `./scripts/build-release.sh --dry-run-matrix --emit-zsync` | **4 targets** | Offline matrix/guardrail check (`linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`) |
| Stage 4.1 `xdev` sibling rehearsal | Isolated `XTOOLBOX_HOME` running `xtoolbox-release build-manifest` + `verify-release --verify-binary-format`, `xtoolbox install xdev --allow-loopback-http`, `which xdev`, `xtoolbox xdev --version`/`doctor`/`plan` | **Passed** (`issues: []`, `pending_packages: []`, plus `lakeside` live USB iPad build and install) | Signed loopback manifest used an ephemeral keypair (`xtoolbox-release`); public tag still awaits `PRODUCTION_MINISIGN_PUBKEY` and hosted CI runners |
| Stage 5 Joint v1.0 rehearsals | Isolated `XTOOLBOX_HOME` running real `install.sh` + `xtoolbox 0.1.0-dev` + `xsim 0.1.0-dev` (`Podman` + `Docker` + `KingfisherApp.app` + `serve`/`rpc` + `run --screenshot` + `recordVideo` + `openurl`) | **Passed** (`7.57 s`/`8.38 s` Podman / `7.26 s` Docker boot, `0` fatal/Tier-1/Tier-2, `22`-frame H.264 MP4, MobileSafari `stackflip.dev`) | Signed loopback manifest used an ephemeral keypair (`xtoolbox-release`); public tag still awaits `PRODUCTION_MINISIGN_PUBKEY` and hosted CI runners |
| Wave F Joint E2E rehearsal (`xtoolbox` + `xdev` + `xsim`) | Isolated `XTOOLBOX_HOME` + `XSIM_STATE_DIR` (read-only iOS 26.5 runtime, `Podman`, `xtoolbox 0.1.0-dev` + `xtoolbox-desktop --dry-run --json` + `xdev 0.1.0-dev` + `xsim 0.1.0-dev` `3c072db`) | **Passed** (`0o600 STATE/rpc.sock`, desktop `connected: true` / `2` devices, `sim.boot` `4.30 s` RPC + `4.3 ms` `bootstatus`, `sim.standby` `7.3 ms`, `xtoolbox run --app ... --dry-run` chose `Standby` over `Shutdown`, `sim.boot` resume `6.7 ms` RPC / `10.4 ms` total, `xdev run:ios --simulator` `HelloSwift` SwiftUI live `a11y wait` `1.52 s` + `1170x2532` PNG, `xdev debug lldb`/`inspector`, `0/0/0` `compat audit --strict` across `26` logs, zero leaked containers) | Interactive GPUI window launch (`ToolboxWindow`, `xtoolbox-app`), `PRODUCTION_MINISIGN_PUBKEY`, hosted CI / `setup-xsim` / 4-target releases, live Apple Account / CDN downloads, and live ASC upload remain external gates |
| Upstream live rehearsal | Loopback `install.sh` + live `xtool 1.24.0` + live `swiftly 1.2.0` probe + live simulator catalog | **Passed** (`XTOOLBOX_HOME` isolated) | Verified live `xtool 1.24.0` download/install/smoke, Pop!_OS `swiftly 1.2.0` fallback/init/`--version`/`list-available 6.4`, and `is_prerelease` on 7 live `Release Candidate` catalog entries; skipped full 1.05 GiB Swift `6.4.3` toolchain download over ~270 KiB/s WAN |
| Static & hygiene (`just scripts-check`) | `sh -n install.sh`, `sh -n scripts/build-release.sh`, `sh -n scripts/build-desktop-release.sh`, `sh -n spikes/macos-setup-spike/probe.sh`, zero `#[allow(` | Clean | Checked across `crates/`, `apps/xtoolbox-app/src/`, `apps/xtoolbox-apple-auth/src/`, `spikes/asc-upload-spike/src/`, and `tools/xtoolbox-release/src/` |
