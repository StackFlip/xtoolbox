# xtoolbox

A single-binary iOS development toolbox manager for Linux (with macOS passthrough),
built in Rust by [StackFlip](https://stackflip.dev) (`xtoolbox.dev`).

> **Status:** Stages 1, 2.1, 3, 4.1–4.4, and Stage 4.5 local prep are
> complete and verified offline/loopback (`just check` passes across the
> workspace, `tools/xtoolbox-release`, `spikes/asc-upload-spike`,
> `apps/xtoolbox-desktop`, and `actions/setup-xsim`): versioned store,
> `.xtool-version` pins, locks, atomic activation/rollback, signed manifests,
> `xtoolbox-release promote` + `build-zsync`, `.zsync` delta transfers layered
> onto `NativeRangeDownloader`, isolated `swiftly`, `env`/`implode`, background
> update check, `install.sh`, Apple Artifact Store + `apple stage-runtime`,
> unauthenticated MobileAsset/Pallas resolver with fail-closed SHA-256 checks
> (`--arch`), OS keyring + shared IDMSA auth, Linux Swift/LLDB shadow setup,
> pure-Rust `.ips` symbolication, USB/iOS 27 Tailnet + multi-distro onboarding,
> experimental `no-xcode` mode, unified 27-command `COMMAND_TABLE` (`schema` /
> `rpc` / stdio `mcp` / loopback `hub`), standalone GPUI `0.2.2` desktop client
> (`apps/xtoolbox-desktop/`), clean-room App Store distribution codesign
> (`xtoolbox sign`), `actions/setup-xsim`, and 4-target `--emit-zsync` release
> packaging prep. The Stage 2.2 upload spike is ready for live testing.
>
> [ADR-0006](docs/adr/0006-macos-auto-setup-and-offline-compat-matrix.md)
> PRs 1 through 3A are implemented locally. macOS users can check their host
> and use the bundled matrix to plan Xcode and iOS Simulator setup. Live
> provisioning (PRs 3B through 5) awaits the
> [rented-Mac spike](spikes/macos-setup-spike/README.md).
>
> **Parked external gates:** Stage 4.5 `xsim`/`xdev` final re-sync, committing
> `PRODUCTION_MINISIGN_PUBKEY`, live hosted GitHub Actions CI & `setup-xsim`
> runs, and Stage 2.2/2.3 `xtoolbox upload` once an Apple Developer Account is
> ready.

## Goal

- **Automatic iOS development setup on macOS** is the goal. Today, run
  `xtoolbox doctor` to inspect a Mac. Preview setup as a regular user with
  the following command. Add `--json` to skip the CLI's periodic background
  update check and keep the preview offline.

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
  - The dry run previews what to reuse or acquire. Automatic sign-in and
    downloads during setup, native Xcode expansion and activation, license
    consent, first launch and Simulator runtime installation remain gated
    on the spike.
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
- **Native App Store Connect upload (`xtoolbox upload`):** Transporter.app-grade
  UX in pure Rust (zero JVM, zero Ruby/fastlane, zero `iTMSTransporter`): Sign in
  with Apple Account, select team/app, pre-flight the `.ipa`, upload, and watch
  TestFlight processing.
- **Prefixed CLI first with Apple `simctl` parity:** default `PATH` installs only
  `xtoolbox` (`xtoolbox xtool ...`, `xtoolbox swift ...`, `xtoolbox simctl ...`,
  `xtoolbox xsim ...`), while `xtoolbox-core` retains `argv[0]` symlink dispatch
  for optional bare shims. `simctl` matches Apple's `xcrun simctl` inputs
  and Apple's real `xcrun simctl` on macOS while dispatching to managed `xsim`
  on Linux with `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`,
  `XSIM_CONFIG_DIR`, and `XSIM_ENGINE` exported.
- **CLI first, unified interfaces second:** the declarative `COMMAND_TABLE`
  drives `--json` CLI output, `0600 STATE/rpc.sock` JSON RPC, stdio MCP
  (`xtoolbox mcp`), loopback Browser Hub + Streamable HTTP MCP (`xtoolbox hub`),
  and the standalone excluded GPUI desktop client (`apps/xtoolbox-desktop/`,
  adding validated `pkexec` setup UX while keeping core `xtoolbox` static-musl
  clean).

## Hard Boundary with `xsim`

During Stages 0–2, `xtoolbox` keeps a strict **Hard Boundary** against `xsim-linux`:

- Zero code, container, Darling prefix, or `/mnt/DATA` SMR disk coupling.
- Reserved seams only:
  1. The `simctl` shim interface (`argv[0] = simctl` and `xtoolbox simctl`).
  2. The environment variable contract (`XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`,
     `XSIM_STATE_DIR`).
  3. A hidden `"status": "preview"` `xsim` slot in the manifest schema until `xsim`
     Metal Step 2+ locks the host/container release contract.

## Workspace layout

```text
xtoolbox/
  Cargo.toml              Workspace root and TigerStyle lint configuration
  rust-toolchain.toml     Pinned stable Rust toolchain
  rustfmt.toml            Formatter rules (max_width = 100)
  clippy.toml             70-line function limit and production safety rules
  CLAUDE.md               Agent operating rules (symlinked by AGENTS.md)
  GLOSSARY.md             Canonical project vocabulary
  install.sh              POSIX installer bootstrap (SHA256SUMS + setup handoff)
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
    xtoolbox-desktop/     Standalone GPUI 0.2.2 desktop client over rpc.sock (excluded)
  release/                Component pin spec template for releases
  scripts/
    build-release.sh      Reproducible release build & static musl tarball script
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
| **Stage 1 (1.1–1.4)** | **Done (locally validated)** | Static core, XDG/`XTOOLBOX_HOME` layout, atomic swaps/rollback, signed manifests, `xtool` + isolated `swiftly`, `tools/xtoolbox-release`, CI/release workflows | Operator keygen, upstream hash pins & hosted CI execution before first tag |
| **Stage 2.1** | **Done (fixture-tested)** | Apple Artifact Store, OS keyring, shared IDMSA auth, parallel downloader, catalogs/SDK install, non-`xsim` `doctor`/`setup` | Live Apple IDMSA/SRP, real OS keyrings & `mobileAsset` runtimes await live Apple Account verification |
| **Stage 2.2** | **Spike ready** | Standalone ASC `ASSET`-only upload spike (`spikes/asc-upload-spike/`) | Apple Developer account + throwaway `.ipa` |
| **Stage 2.3** | **Pending** | Native `xtoolbox upload` (`Transporter.app` UX, IPA preflight, 3-tier auth, chunked upload, TestFlight polling) | Gated on Stage 2.2 empirical findings |
| **Stage 3 (3.1–3.2)** | **Done** | Signed `xsim` OCI release contract ([ADR-004](docs/adr/0004-xsim-oci-release-contract-and-linux-simctl.md)), `Podman`/`Docker` + arch-aware runtime onboarding (`setup --engine` / `--ios-runtime`), `doctor` checks, Linux `simctl`/`xsim` dispatch, `apple stage-runtime` | Passed offline checks + live Joint v1.0 iOS 26.5 rehearsal |
| **Stage 4.1** | **Done** | `xdev` sibling integration (`install xdev`, `xtoolbox xdev`, optional `doctor`, `usbmuxd`-only setup), `.xtool-version` pins, `xtoolbox run`, `serve`/`rpc`, `promote`, [ADR-005](docs/adr/0005-project-pins-run-and-rpc-daemon.md) | Locally rehearsed |
| **Stage 4.2** | **Done (offline/loopback)** | Unauthenticated MobileAsset/Pallas resolver with fail-closed SHA-256 + `--arch`, Linux Swift/LLDB shadow (`lldb-setup`), pure-Rust `.ips` symbolication (`symbolicate`), USB/iOS 27 Tailnet (`device`), multi-distro onboarding (`distro`), experimental `no-xcode` mode | Live Apple CDN / LLDB / iOS 27 device runs |
| **Stage 4.3** | **Done (offline/loopback)** | Unified 27-command `COMMAND_TABLE` (`schema`), `rpc.rs` Stage G/I parity, stdio `mcp`, loopback HTTP `hub`, standalone excluded GPUI `0.2.2` desktop client (`apps/xtoolbox-desktop/`) | Live GPUI window & `xsim` Stage 4.5 sync |
| **Stage 4.4** | **Done (offline/loopback)** | Pure-Rust `.zsync` rolling delta upgrades (`zsync.rs`, `xtoolbox-release build-zsync`) + clean-room App Store distribution codesign (`codesign.rs`, `xtoolbox sign`) | Live CDN `.zsync` & real Apple Dev cert |
| **Stage 4.5** | **Local prep done · Release gate** | `actions/setup-xsim` composite action + 4-target `--emit-zsync` release prep (`scripts/build-release.sh`, `.github/workflows/release.yml`) | `xsim`/`xdev` re-sync, `PRODUCTION_MINISIGN_PUBKEY`, live hosted CI / `setup-xsim` / 4-target releases, Stage 2.2/2.3 `upload` |

## Development

```bash
just check
```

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
