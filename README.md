# xtoolbox

A single-binary iOS development toolbox manager for Linux (with macOS passthrough),
built in Rust by [StackFlip](https://stackflip.dev) (`xtoolbox.dev`).

> **Status:** Stages 1 & 2.1–2.2 + release tooling (versioned store, locks,
> atomic activation/rollback, signed manifests, isolated `swiftly`,
> `env`/`implode`, background update check, `install.sh`, Apple Artifact Store,
> OS keyring + Apple catalog downloads/SDK install, non-`xsim` `doctor`,
> resumable `setup`, shared IDMSA auth core, parallel `ArtifactDownloader`,
> standalone release/manifest CLI & CI workflows, and Stage 2.2 ASC
> `ASSET`-only upload spike).
> Public v1.0 is a Linux-first joint release with `xsim` once Metal-backed
> simulator rendering and the refreshed `xsim` release contract are locked.

## Goal

- **One static binary, zero runtime friction:** a static musl Rust binary on Linux
  (no FUSE requirement, no glibc version pinning) managing versioned installs,
  minisign-verified manifests, atomic activation swaps, and offline rollback.
- **Pinned, tested combinations:** manages `xtool`, the Swift toolchain (always
  managed via isolated `swiftly` in v1 behind a swappable internal interface),
  and—once Stage 3 lands—`xsim` as one tested release set with per-component
  pins and compatibility checks.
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
  outputs, passing straight through to Apple's real `xcrun simctl` on macOS and
  dispatching to `xsim` on Linux once Stage 3 is wired.
- **CLI first, GUI second:** every command supports `--json`; the post-v1 Tauri GUI
  is a thin client over `xtoolbox serve` with zero logic absent from the CLI.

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

| Stage | Scope | Gate |
| --- | --- | --- |
| **Stage 0** | Repo bootstrap, `docs/STYLE.md`, ADR-001..003, minimal Rust workspace | Architect review of ADRs |
| **Stage 1** | Static core, XDG/`XTOOLBOX_HOME` layout, atomic swaps/rollback, signed manifests, `xtool` + Swift management | Independent parallel track |
| **Stage 2** | Apple Artifact Store, non-`xsim` `doctor`/`setup`, ASC `ASSET`-only upload spike (2.2), native `xtoolbox upload` (2.3) | Independent parallel track |
| **Stage 3** | Refreshed `xsim` release contract, GPU/container `doctor`, Linux `simctl` shim wiring, runtime extraction | Gated on `xsim` Metal Step 2+ & clean self-boot |
| **Stage 4** | StackFlip Joint v1.0 release (`xtoolbox` + `xsim` together) | Converges with `xsim` Stage 5 |
| **Post-v1** | Tauri GUI over `xtoolbox serve` RPC socket, `.xtool-version` pins, nightly promotion, `xtoolbox run`, store signing | After Joint v1.0 stabilizes |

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
- [docs/dependencies.md](docs/dependencies.md): dependency allowlist with reasons.
- [docs/adr/README.md](docs/adr/README.md): Architecture Decision Records.
