# xtoolbox

A single-binary iOS development toolbox manager for Linux (with macOS passthrough),
built in Rust by [StackFlip](https://stackflip.dev) (`xtoolbox.dev`).

**Local status**

Stages 1, 2.1 through 2.3, 3 and 4.1 through 4.4 have offline or loopback coverage.
Stage 4.5 release preparation includes four Toolbox build targets.
The `setup-xsim` action supports Linux x86_64 and macOS passthrough
on Intel and Apple silicon. It rejects Linux arm64 because the release
template has no matching `xsim` asset. It never caches Apple Artifacts on
hosted runners.

**macOS setup**

[ADR-0006](docs/adr/0006-macos-auto-setup-and-offline-compat-matrix.md)
host diagnostics and offline planning are available. Provisioning tests use
isolated bundles and simulated host operations. Live provisioning awaits the
[rented-Mac spike](spikes/macos-setup-spike/README.md).

**Release gates**

The joint release still needs the final `xsim` and `xdev` sync, a production
signing key, hosted CI, live action runs and signed builds.
The main CLI includes `xtoolbox upload` and `xtoolbox sign`. Offline and
loopback tests pass (with synthetic ECDSA P-256 fixtures for `xtoolbox sign`),
while an authenticated upload of a signed test IPA to Apple and real-world
Apple distribution certificate, provisioning profile, and App Store acceptance
testing for `xtoolbox sign` remain unverified.

## Goal

- **Automatic iOS development setup on macOS** is the goal. Today, run
  `xtoolbox doctor` to inspect a Mac. Preview setup as a regular user with
  the following command. Dry runs skip background update checks and notices
  in both text and JSON modes.

  ```text
  xtoolbox setup --dry-run [--xcode <version>] [--ios-runtime <version>] [--allow-unverified] [--json]
  ```

  - The bundled `compatibility.json` matrix and `xtoolbox-release compat-check`
    support offline planning. `install.sh` checks `hw.optional.arm64` under
    Rosetta. Read-only discovery in `macos_host.rs` feeds five macOS `doctor`
    checks for the host, Rosetta, Xcode, installed runtimes and compatibility.
    The `geteuid()` guard rejects root for both setup and dry runs.
  - Persistent Apple Account login probes macOS Keychain availability. An in-memory
    cookie handoff supports same-process downloads in tests. A separate
    `apple login --ephemeral` invocation saves no new session for later commands.
    Existing commands include `apple catalog`, `apple download`, `apple import`,
    Linux `apple install-sdk` and macOS `xcrun simctl` passthrough.
  - The planner selects Xcode and an iOS runtime together, labels forced pairs
    as unverified and checks local build, SDK and macOS requirements before
    recommending reuse. Automatic sign-in, downloads, native Xcode expansion
    and activation, license consent, first launch and Simulator runtime
    installation during setup remain gated on the spike.
- **One static binary, zero runtime friction:** a static musl Rust binary on Linux
  (no FUSE requirement, no glibc version pinning) managing versioned installs,
  minisign-verified manifests, atomic activation swaps, and offline rollback.
- **Pinned, tested combinations:** manages `xtool`, the Swift toolchain (always
  managed via isolated `swiftly` in v1 behind a swappable internal interface),
  and `xsim` (host binaries + digest-pinned OCI image + GPL source pin) as one
  tested release set with per-component pins and compatibility checks.
- **Content-addressed Apple Artifact Store & seamless onboarding:** acquires
  `Xcode.xip` and iOS simulator runtime DMGs directly from Apple's official CDN
  using the user's own Apple Account session (`xcodes` model, with parallel
  multi-connection Range acceleration) or via manual `apple import`, and shares
  them safely across tools without ever hosting, redistributing, or modifying
  Apple files. During Linux `xtoolbox setup` (`--ios-runtime`), it recommends the
  native iOS Simulator runtime for the host architecture (`iOS 26.5` on `x86_64`,
  `iOS 27.x` on `arm64`) while letting the user pick explicitly.
- **App Store Connect Build Upload** checks an IPA, looks up the app by
  bundle ID, streams the upload in chunks and optionally polls processing
  with `--wait`. Run `xtoolbox upload App.ipa --dry-run --json` to check
  local credentials and inspect the request plan without contacting Apple.
  The equivalent flag form is `xtoolbox upload --ipa App.ipa --dry-run --json`.
  - For a Team API Key, set `ASC_KEY_ID`, `ASC_PRIVATE_KEY_PATH` and
    `ASC_ISSUER_ID`. For an Individual API Key, omit the issuer or use
    `--individual` to ignore an inherited issuer and sign with `sub: "user"`.
  - For an `iris` session, use `--mode iris --myacinfo-file <path>` or set
    `ASC_MYACINFO` and optionally `ASC_ITCTX`. Cookie credentials select
    `iris` automatically when the key ID and key path are both absent.
- **Unified `PATH` shims for StackFlip tools & Apple `simctl` parity:** default
  `DATA/bin` exposes `xtoolbox`, `xdev`, and `xsim` (with `argv[0]` symlink
  dispatch and `XTOOLBOX_BYPASS`), while `xtool`, `swift`, and `simctl` remain
  prefixed under `xtoolbox <tool>` unless opted in via `xtoolbox env on`.
  `simctl` matches Apple's `xcrun simctl` inputs and delegates to real
  `xcrun simctl` on macOS while dispatching to managed `xsim` on Linux with
  `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`, `XSIM_CONFIG_DIR`,
  and `XSIM_ENGINE` exported.
- **CLI first, unified interfaces second.** A shared 48-command
  `COMMAND_TABLE` drives `xtoolbox schema`, local RPC over `0600 STATE/rpc.sock`,
  MCP and the Browser Hub. The GPUI desktop apps (`xtoolbox-desktop` and
  `xtoolbox-app`) use the same RPC methods.

## Wave 3 interfaces

- Run `xtoolbox mcp` to expose 48 typed tools over stdio with MCP 2025-03-26
  annotations. Run `xtoolbox mcp --print-config` to print the client configuration.
- Run `xtoolbox hub` and open the printed loopback address. The self-contained
  Browser Hub loads no external assets. Manage Components, check USB and
  keyring readiness, inspect a local IPA, and control simulators. The fifth
  tab lets you search commands and run them through RPC or Streamable HTTP
  MCP at `/mcp`. Destructive actions require inline confirmation. The Hub
  checks browser origins and JSON media types, requires a Bearer token
  outside loopback and keeps the browser token in memory only.
- `apps/xtoolbox-desktop` (`xtoolbox-desktop`) is the GPUI 0.2.2 four-tab
  desktop client over `0600 STATE/rpc.sock`. Interactive launch can start the
  local daemon automatically. Four scrollable tabs provide RPC controls for
  Tools, Onboarding, the Apple Artifact Store and Simulators, with inline
  confirmation for destructive actions.
  [Desktop packaging](scripts/build-desktop-release.sh) packages
  `xtoolbox-desktop` separately from the static CLI build. Native macOS and
  Linux ARM64 desktop builds still need live verification.
- `apps/xtoolbox-app` (`xtoolbox-app`) is the standalone `gpui-kit` 1.0.0
  desktop shell over `0600 STATE/rpc.sock` with Cupertino Light/Dark theming,
  bundled `Inter` + `Geist Mono` Linux typography (native `SF Pro` + `SF Mono`
  on macOS), Setup Assistant, interactive Components and Apple Store views,
  and 7 sidebar sections. It is verified offline by `just app-check` and Linux
  CI (`ubuntu-latest`); release packaging remains separate from
  `scripts/build-desktop-release.sh`, and interactive GUI launch awaits live
  verification.
- `apps/xtoolbox-apple-auth` (`xtoolbox-apple-auth`) is the isolated
  out-of-process native Apple Account `WebView` sign-in helper (`WebKitGTK 4.0`
  with a private `0700` temporary profile wiped on exit on Linux; Safari
  `WKWebView` on macOS). It persists captured `myacinfo`, `itctx`, and
  `ADCDownloadAuth` cookies exclusively into `OsKeyring` and emits only
  non-secret status JSON on stdout. It is verified offline by
  `just apple-auth-check` and CI (`macos-latest` plus `ubuntu-22.04` while
  Linux binds `webkit2gtk-4.0` / `libsoup2.4`); live Apple Account sign-in
  awaits real-account verification.

## Wave 2 and 3 hardening

- `doctor` and the `setup` components step verify both cached Manifest files.
  An incomplete pair, redirected link or bad signature fails verification.
  After a channel change, run `xtoolbox update --check` to refresh the cache.
  Until then, `doctor` warns and `setup` marks the step as requiring action.
- `xtoolbox sign` verifies the profile signature against its embedded signer
  (not an Apple root trust chain) and stages app changes privately before
  replacing the bundle. It is verified offline with synthetic ECDSA P-256
  fixtures and still needs real-world Apple distribution certificate,
  provisioning profile, and App Store acceptance testing. Release checks
  compare each packaged archive with the length and SHA-1 in its advertised
  `.zsync` file. `xtoolbox-release` also signs and verifies `SHA256SUMS.minisig`,
  published alongside `SHA256SUMS` so `install.sh` authenticates checksums
  when `minisign` is present or `XTOOLBOX_REQUIRE_SIGNATURE=1` is set. CI
  mirrors `compat-check` and `probe.sh` syntax checks, and tests plus
  `build-release.sh --dry-run-matrix` enforce `install.sh` parity with
  `PRODUCTION_MINISIGN_PUBKEY`. See the [roadmap](docs/roadmap.md) for
  verification limits.

## Hard Boundary with `xsim`

Stage 3 shipped under [ADR-004](docs/adr/0004-xsim-oci-release-contract-and-linux-simctl.md)
and promoted `xsim` to `"status": "stable"` with signed `OciRuntimePin`
release metadata, while `xtoolbox` preserves a strict architectural **Hard
Boundary** against `xsim` internals:

- Zero coupling in `xtoolbox` code, tests, scripts, or config to container
  internals, Darling prefixes, Vulkan/GPU stacks, or host `/mnt/DATA` SMR disk
  paths.
- All `xsim` integration stays strictly on documented interfaces:
  1. The `simctl` shim and `xsim` CLI dispatch (`argv[0] = simctl`,
     `xtoolbox simctl`, `xtoolbox xsim`), with native `xcrun simctl`
     passthrough on macOS.
  2. The environment variable contract (`XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`,
     `XSIM_STATE_DIR`, `XSIM_CONFIG_DIR`, `XSIM_ENGINE`).
  3. The signed `"status": "stable"` `xsim` manifest slot with digest-pinned
     `OciRuntimePin` metadata, host `Podman`/`Docker` onboarding, and prepared
     runtime DMG reference staging (`xtoolbox apple stage-runtime`).

## Workspace layout

```text
xtoolbox/
  Cargo.toml              Workspace root and TigerStyle lint configuration
  rust-toolchain.toml     Pinned stable Rust toolchain
  rustfmt.toml            Formatter rules (max_width = 100)
  clippy.toml             70-line function limit and production safety rules
  CLAUDE.md               Agent operating rules (symlinked by AGENTS.md)
  GLOSSARY.md             Canonical project vocabulary
  install.sh              POSIX installer bootstrap (SHA256SUMS[.minisig] + setup handoff)
  docs/
    STYLE.md              TigerStyle engineering guide for xtoolbox
    roadmap.md            Detailed stage status, gates, and verification baseline
    dependencies.md       Crate dependency allowlist
    releasing.md          Release keygen, pinning, and promotion runbook
    adr/                  Architecture Decision Records (start here)
  .github/workflows/      Linux/macOS CI and 4-target signed release workflows
  actions/
    setup-xsim/           Composite GitHub Action (offline ESM driver + tests)
  apps/
    xtoolbox-app/         Standalone gpui-kit 1.0.0 desktop shell over rpc.sock (excluded)
    xtoolbox-apple-auth/  Standalone native Apple WebView sign-in helper (excluded)
    xtoolbox-desktop/     Standalone GPUI 0.2.2 desktop client over rpc.sock (excluded)
  release/                Component pin spec template for releases
  scripts/
    build-release.sh      Reproducible release build & static musl tarball script
    build-desktop-release.sh  Separate GPUI desktop packaging for Linux GNU and macOS
  crates/
    xtoolbox-core/        Pure Rust core library (stores, manifests, auth, catalogs, setup)
    xtoolbox/             Thin CLI binary entry point
  spikes/
    macos-setup-spike/    Rented-Mac verification runbook and read-only probe
    asc-upload-spike/     Standalone Stage 2.2 ASC ASSET-only upload spike (excluded)
  tools/
    xtoolbox-release/     Standalone minisign manifest & release packaging CLI (excluded)
```

## Roadmap

See [docs/roadmap.md](docs/roadmap.md) for per-substage details, operator checklists, and verification scope.

| Stage | Status | Scope | Gate |
| --- | --- | --- | --- |
| **Stage 0** | **Done** | Repo bootstrap, `docs/STYLE.md`, ADR-001..003, minimal Rust workspace | Complete |
| **Stage 1 (1.1-1.4)** | **Done (locally validated)** | Static core, XDG/`XTOOLBOX_HOME` layout, atomic swaps/rollback, signed manifests, `xtool` + isolated `swiftly`, `tools/xtoolbox-release`, CI/release workflows | Production signing key and hosted CI before the first tag |
| **Stage 2.1** | **Done (fixture-tested)** | Apple Artifact Store, OS keyring, shared IDMSA auth (`apple_auth.rs`), parallel downloader, catalogs/SDK install, non-`xsim` `doctor`/`setup` | `apple_auth.rs` currently uses legacy plaintext `POST /signin` (no SRP-6a/Hashcash/Olympus); live Apple auth, real OS keyrings, and live `mobileAsset` runtimes await live Apple Account verification |
| **Stage 2.2** | **Spike ready** | Standalone ASC `ASSET`-only upload spike (`spikes/asc-upload-spike/`) | Apple Developer account + throwaway `.ipa` |
| **Stage 2.3** | **CLI available (offline/loopback)** | Native `xtoolbox upload` with IPA preflight, Team and Individual API Keys, `iris` cookies, chunked upload and polling | Authenticated live IPA upload to Apple |
| **Stage 3 (3.1-3.2)** | **Done** | Signed `"status": "stable"` `xsim` OCI release contract ([ADR-004](docs/adr/0004-xsim-oci-release-contract-and-linux-simctl.md)), `Podman`/`Docker` + arch-aware runtime onboarding (`setup --engine` / `--ios-runtime`), `doctor` checks, Linux `simctl`/`xsim` dispatch, `apple stage-runtime` | Passed offline checks + live Joint v1.0 iOS 26.5 rehearsal; final joint pin sync awaits Stage 4.5 |
| **Stage 4.1** | **Done** | `xdev` sibling integration (`install xdev`, `xtoolbox xdev`, optional `doctor`, `usbmuxd`-only setup), `.xtool-version` pins, `xtoolbox run`, `serve`/`rpc`, `promote`, [ADR-005](docs/adr/0005-project-pins-run-and-rpc-daemon.md) | Locally rehearsed |
| **Stage 4.2** | **Done (offline/loopback)** | Unauthenticated MobileAsset/Pallas resolver with fail-closed SHA-256 + `--arch`, Linux Swift/LLDB shadow (`lldb-setup`), pure-Rust `.ips` symbolication (`symbolicate`), USB/iOS 27 Tailnet (`device`), multi-distro onboarding (`distro`), experimental `no-xcode` mode | Live Apple CDN / LLDB / iOS 27 device runs |
| **Stage 4.3** | **Wave 3 complete (offline/loopback)** | [48-command schema, stdio MCP, Browser Hub, `xtoolbox-desktop`, `xtoolbox-app`, and `xtoolbox-apple-auth`](#wave-3-interfaces) | Interactive GUI verification (`xtoolbox-desktop`, `xtoolbox-app`, `xtoolbox-apple-auth`), native macOS and Linux ARM64 desktop builds, tagged `xsim`/`xdev` release sync |
| **Stage 4.4** | **Done (offline/loopback)** | Pure-Rust `.zsync` rolling delta upgrades (`zsync.rs`, `xtoolbox-release build-zsync`) + clean-room App Store distribution codesign (`codesign.rs`, `xtoolbox sign`, verified offline with synthetic ECDSA P-256 fixtures) | Live CDN `.zsync` upgrades; real-world Apple distribution certificate, provisioning profile, and App Store acceptance testing for `xtoolbox sign` |
| **Stage 4.5** | **Local prep done - Release gate** | `actions/setup-xsim` composite action + 4-target `--emit-zsync` release prep (`scripts/build-release.sh`, `.github/workflows/release.yml`) | `xsim`/`xdev` re-sync, `PRODUCTION_MINISIGN_PUBKEY`, live hosted CI / `setup-xsim` / 4-target releases, live App Store Connect upload |

## Development

```bash
just check
```

On Linux, `just check` passed **576 offline and loopback tests** across the
workspace (413), release tool (40), upload spike (27), `xtoolbox-desktop` (18),
`xtoolbox-app` (62), `xtoolbox-apple-auth` (6), and setup action (10). An
earlier live Wave F rehearsal covered `xtoolbox`,
`xtoolbox-desktop --dry-run --json`, `xdev`, and `xsim` on Podman iOS 26.5
(`10.4 ms` standby resume, `0/0/0` strict audit). See the
[verification baseline](docs/roadmap.md#current-verification-baseline)
for the scope of each suite.

Or check workspace crates directly:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Documentation

- [GLOSSARY.md](GLOSSARY.md): fixed vocabulary for code, docs, and discussion.
- [docs/STYLE.md](docs/STYLE.md): TigerStyle rules adapted from Voyager7.
- [docs/roadmap.md](docs/roadmap.md): detailed stage status, gates, and verification baseline.
- [docs/releasing.md](docs/releasing.md): release keygen, pinning, and promotion runbook.
- [docs/dependencies.md](docs/dependencies.md): dependency allowlist with reasons.
- [docs/adr/README.md](docs/adr/README.md): Architecture Decision Records.
