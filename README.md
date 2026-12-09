# xtoolbox

A single-binary iOS development toolbox manager for Linux (with macOS passthrough),
built in Rust by [StackFlip](https://stackflip.dev) (`xtoolbox.dev`).

> **Status:** Stages 1, 2.1–2.2, 3, 4.1 (`xdev` sibling integration), and
> 5.1–5.2 complete + locally rehearsed with `xsim` `0.1.0-dev` and `xdev`
> `0.1.0-dev` (versioned store, `.xtool-version` pins, locks, atomic
> activation/rollback, signed manifests, `xtoolbox-release promote` (`nightly` ->
> `stable`), isolated `swiftly`, `env`/`implode`, background update check,
> `install.sh`, Apple Artifact Store + `apple stage-runtime`, OS keyring + Apple
> catalog downloads/SDK install, `doctor` w/ OCI & runtime checks, resumable
> `setup` w/ `--engine podman|docker` + `usbmuxd`-only Linux host prep, shared
> IDMSA auth core, parallel `ArtifactDownloader`, live Linux `simctl`/`xsim`
> dispatch, managed `xdev` sibling (`install xdev` / `xtoolbox xdev`),
> `xtoolbox run` (`--terminate-existing` / `--screenshot` / `--open-url`),
> `xtoolbox serve` + `xtoolbox rpc` simulator control over `0600`
> `STATE/rpc.sock`, `simctl io recordVideo`, `simctl openurl`, standalone
> release/promotion CLI & CI workflows, and Stage 2.2 ASC `ASSET`-only upload
> spike). Public v1.0 awaits `xsim` Stages B–D, production signing key setup,
> hosted CI runs, and Stage 2.3 native `xtoolbox upload`.

## Goal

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
  Apple files.
- **Native App Store Connect upload (`xtoolbox upload`):** Transporter.app-grade
  UX in pure Rust (zero JVM, zero Ruby/fastlane, zero `iTMSTransporter`): Sign in
  with Apple Account, select team/app, pre-flight the `.ipa`, upload, and watch
  TestFlight processing.
- **Prefixed CLI first with Apple `simctl` parity:** default `PATH` installs only
  `xtoolbox` (`xtoolbox xtool ...`, `xtoolbox swift ...`, `xtoolbox simctl ...`,
  `xtoolbox xsim ...`), while `xtoolbox-core` retains `argv[0]` symlink dispatch
  for optional bare shims. `simctl` matches Apple's `xcrun simctl` inputs and
  and Apple's real `xcrun simctl` on macOS while dispatching to managed `xsim`
  on Linux with `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`,
  `XSIM_CONFIG_DIR`, and `XSIM_ENGINE` exported.
- **CLI first, GUI second:** every command supports `--json`; the post-v1
  JetBrains-Toolbox-style GPUI desktop app is a thin client over `xtoolbox serve`
  with zero logic absent from the CLI (adding 1-click `pkexec` setup UX).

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
  release/                Component pin spec template for releases
  scripts/
    build-release.sh      Reproducible release build & static musl tarball script
  crates/
    xtoolbox-core/        Pure Rust core library (stores, manifests, auth, catalogs, setup)
    xtoolbox/             Thin CLI binary entry point
  spikes/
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
| **Stage 3 (3.1–3.2)** | **Done** | Signed `xsim` OCI release contract ([ADR-004](docs/adr/0004-xsim-oci-release-contract-and-linux-simctl.md)), `Podman`/`Docker` onboarding (`setup --engine`), `doctor` checks, Linux `simctl`/`xsim` dispatch, `apple stage-runtime` | Passed offline checks + live Joint v1.0 iOS 26.5 rehearsal |
| **Stage 4** | **4.1 Done · Joint v1.0 Linux rehearsed (`xsim` B–D active)** | StackFlip Joint v1.0 release: **Stage 4.1 Done** (`xdev` sibling integration: `install xdev`, `xtoolbox xdev`, optional `doctor`, `usbmuxd`-only setup, pinned `components.template.json`, verified loopback rehearsal); joint `xtoolbox` + `xsim` (`Podman` + `Docker` `KingfisherApp.app`, `.xtool-version`, `xtoolbox run`, `serve`/`rpc`, `promote`, `recordVideo`, `openurl`, [ADR-005](docs/adr/0005-project-pins-run-and-rpc-daemon.md)) | `xsim` Stages B–D, production signing key, hosted CI runs, Stage 2.2/2.3 `upload`, macOS packaging |
| **Post-v1** | **In progress** | `.xtool-version` pins (`Done`), `xtoolbox run` (`Done`), `xtoolbox serve` + `xtoolbox rpc` (`Done`), `nightly` -> `stable` promotion (`Done`); remaining: GPUI desktop app client, `.zsync` deltas, store signing | GPUI frontend & remaining items after Joint v1.0 |

## Development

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
