# Roadmap

Status as of **2026-12-03** on local `main` (unpushed). Every shipped stage upholds the
[ADR-001](adr/0001-product-scope-hard-boundary-and-simctl-parity.md) Hard Boundary with `xsim`,
the [ADR-002](adr/0002-static-binary-layout-manifests-and-stores.md) static layout and non-redistribution rules,
and the [ADR-003](adr/0003-native-app-store-connect-uploader.md) upload contract.

## Overview

| Stage | Status | Scope | Gate / Next Action |
| --- | --- | --- | --- |
| **Stage 0** | **Done** | Repo bootstrap, [TigerStyle guide](STYLE.md), [glossary](../GLOSSARY.md), [dependency allowlist](dependencies.md), ADR-001..003 + 2026-12-03 ADR-002 amendment | Complete (`21833ce`, `138a0f4`, `e1d75dc`, `8a12b75`) |
| **Stage 1 (1.1–1.4)** | **Done (locally validated)** | Static core, XDG/`XTOOLBOX_HOME` store, atomic swaps/rollback, minisign manifests, isolated `swiftly`, `env`/`implode`, `install.sh`, release/CI tooling | Real Linux `xtool`/`swiftly` upstream pins populated and locally rehearsed; remaining gate: operator keygen (`PRODUCTION_MINISIGN_PUBKEY` / `XTOOLBOX_MINISIGN_SECRET_KEY`) and hosted GitHub Actions CI & 4-target release workflows |
| **Stage 2.1** | **Done (fixture-tested)** | Content-addressed Apple Artifact Store, OS keyring, shared IDMSA auth, parallel `ArtifactDownloader`, Apple catalogs & SDK handoff, non-`xsim` `doctor`, resumable `setup` | Live Apple IDMSA/SRP sign-in, real OS keyrings (D-Bus Secret Service / macOS Keychain), and live `mobileAsset` / Apple CDN simulator runtime downloads remain untested until verified with a real Apple Account |
| **Stage 2.2** | **Spike ready** | Standalone `ASSET`-only ASC uploader spike (`spikes/asc-upload-spike/`) supporting `v1` `.p8` JWT and `iris` cookie | Blocked on an Apple Developer account + throwaway `.ipa` for live empirical validation |
| **Stage 2.3** | **Pending** | Native `xtoolbox upload` (`Transporter.app` UX, preflight, 3-tier auth with `APP_MANAGER` `.p8` auto-mint, chunked upload, polling) | Gated on Stage 2.2 empirical findings |
| **Stage 3 (3.1–3.2)** | **Gated on `xsim`** | Refreshed §10 `xsim` release contract (`Podman` default + `Docker` first-class OCI engine), engine onboarding, Linux `simctl` shim wiring, runtime extraction & prefixes | `3.1` gated on `xsim` Metal Step 2+; `3.2` gated on clean `xsim` self-boot & packaging |
| **Stage 4** | **Target** | StackFlip Joint v1.0 release (`xtoolbox` + Metal-backed `xsim` together, Linux-first, then macOS packaging) | Converges with `xsim` Stage 5 |
| **Post-v1** | **Deferred** | JetBrains-Toolbox-style GPUI desktop app over `xtoolbox serve` (`STATE/rpc.sock`), `.xtool-version` pins, automated `nightly` -> `stable` promotion, `xtoolbox run`, `.zsync` deltas, store signing | After Joint v1.0 stabilizes |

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

### Stage 3 — `xsim` Integration (`Gated on xsim`)

- **3.1 — Refreshed §10 `xsim` Release Contract & Container Engine Onboarding:** Align with `xsim` ADR-0002 (no custom `userns`/`bwrap` sandbox runtime; upstream OCI engines with rootless `podman` default and `docker` first-class option running the same signed OCI image): wire `xsim` host tarball + pinned OCI digest schemas into signed manifests; detect `podman` → else reachable `docker` (`docker info`) → else prompt to install `podman` (`sudo` in `xtoolbox setup` CLI, 1-click `pkexec` / PolicyKit in the planned GPUI desktop app, and `podman | docker.io` package deps); persist chosen engine in config with `--engine podman|docker` override.
- **3.2 — `simctl` Shim Wiring & Runtime Extraction:** Once the clean `xsim` product repository achieves self-boot and packaging, wire Linux `xtoolbox simctl` (and optional bare `simctl` shim) to `xsim` with `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, and `XSIM_STATE_DIR` exported, validate against recorded macOS `xcrun simctl` parity fixtures, extract simulator runtime DMGs into `DATA/runtimes/ios/<ver>/`, and manage per-runtime prefixes under `STATE/xsim/prefixes/`.

### Stage 4 — StackFlip Joint v1.0 Release (`Target`)

- First public **v1.0** release shipping `xtoolbox` and Metal-backed `xsim` together (**Linux-first**, followed immediately by macOS packaging).
- End-to-end joint acceptance: one `install.sh` bootstrap installs signed `xtoolbox`, `xtool`, isolated Swift toolchain, `simctl`/`xsim` (Metal-backed simulator display), Apple Artifact Store, and native `xtoolbox upload`, all rollback-safe.

### Post-v1 (`Deferred`)

- JetBrains-Toolbox-style GPUI desktop app speaking to `xtoolbox serve` over `STATE/rpc.sock` (zero business logic absent from the CLI; includes 1-click `pkexec` / PolicyKit component and `podman` setup flows).
- Per-project `.xtool-version` pins, automated `nightly` -> `stable` promotion, `.zsync` delta transfers for `xtool`, one-command `xtoolbox run` (build with `xtool` + boot/launch in `xsim`), and native App Store distribution signing.

---

## Current Verification Baseline

Verified clean locally (unpushed):

| Suite | Command Scope | Passing Tests | Caveats |
| --- | --- | --- | --- |
| Root workspace | `fmt`, `check --workspace --all-targets --locked`, `clippy --locked -D warnings`, `test --workspace --locked`, `doc --locked -D warnings` | **120** (`93` `xtoolbox_core`, `4` `xtoolbox` bin, `8` `cli`, `7` `cli_stage1_3`, `8` `cli_stage2_1`) | Stage 2.1 checks used loopback HTTP servers, synthetic fixtures, and mock `secret-tool`/`xtool` scripts; live Apple IDMSA/SRP, real OS keyrings, and `mobileAsset` runtimes remain untested |
| `spikes/asc-upload-spike` | `fmt`, `check --all-targets --locked`, `clippy --locked -D warnings`, `test --locked`, `doc --locked -D warnings` | **27** (`23` lib, `4` bin) | Offline & loopback HTTP fixtures; awaiting live `.ipa` + Apple Dev account |
| `tools/xtoolbox-release` | `fmt`, `check --all-targets --locked`, `clippy --locked -D warnings`, `test --locked`, `doc --locked -D warnings` | **22** (`17` lib, `5` bin) | Synthetic ELF/Mach-O fixtures, loopback `install.sh`, & `TempDir`; hosted GitHub Actions CI & 4-target Linux musl / macOS release builds have not yet executed on hosted runners |
| Upstream live rehearsal | Loopback `install.sh` + live `xtool 1.24.0` + live `swiftly 1.2.0` probe + live simulator catalog | **Passed** (`XTOOLBOX_HOME` isolated) | Verified live `xtool 1.24.0` download/install/smoke, Pop!_OS `swiftly 1.2.0` fallback/init/`--version`/`list-available 6.4`, and `is_prerelease` on 7 live `Release Candidate` catalog entries; skipped full 1.05 GiB Swift `6.4.3` toolchain download over ~270 KiB/s WAN |
| Static & hygiene | `sh -n install.sh`, `sh -n scripts/build-release.sh`, `#![forbid(unsafe_code)]`, zero `#[allow(` | Clean | All crates and scripts verified locally |
