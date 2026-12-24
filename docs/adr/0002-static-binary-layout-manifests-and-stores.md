---
status: accepted
date: 2026-12-03
owner-approved: true
---

# Single static Rust binary, XDG layout, minisign-signed manifests, atomic swaps, `xtool` and Swift management, and Apple Artifact Store

This record specifies `xtoolbox`'s runtime packaging, on-disk directory layout,
Manifest trust model, atomic install/rollback protocol, `xtool` and Swift
toolchain management, and content-addressed Apple Artifact Store.

## Context

`xtoolbox` manages components that are themselves heavy or runtime-sensitive:
AppImages (`xtool`), compiler toolchains (Swift), tens of gigabytes of
user-supplied Apple archives (`Xcode.xip`, iOS simulator runtime DMGs), and
later an `xsim` host package plus OCI runtime image. If the manager itself depends
on FUSE, a specific host glibc version, or a Swift/JVM runtime, installation fails
before the user even runs `xtoolbox doctor`.

The installation pattern follows the proven design used by Vite+ and T3 Code: one
small static binary that installs every Component into its own versioned folder,
verifies every download, activates a version with a single atomic pointer rename,
and updates itself the same way.

## Decisions

### 1. Single static Rust binary

- `xtoolbox` is written in Rust (`edition = 2024`, pinned stable toolchain) under
  the TigerStyle discipline in [docs/STYLE.md](../STYLE.md), with
  `#![forbid(unsafe_code)]` across workspace crates and an audited dependency
  allowlist in [docs/dependencies.md](../dependencies.md).
- Linux release artifacts ship as static musl binaries
  (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) in `.tar.gz`
  archives—no FUSE dependency and no glibc floor.
- Why Rust over Swift: managing Swift from a Swift binary creates a bootstrap
  circularity, and fully static Linux distribution with tight binary size and
  compile-time safety is simpler in Rust.

### 2. XDG / `XTOOLBOX_HOME` directory layout

`xtoolbox` splits directories by XDG role by default so users can move large
Apple Artifacts and extracted runtimes (10–60 GiB) onto a secondary drive with
`XTOOLBOX_DATA_DIR`, while `XTOOLBOX_HOME` collapses all four trees under one
root for self-contained installs and isolated tests.

Resolution precedence per directory kind (`DATA`, `CACHE`, `CONFIG`, `STATE`):

1. Explicit per-kind override (`XTOOLBOX_DATA_DIR`, `XTOOLBOX_CACHE_DIR`,
   `XTOOLBOX_CONFIG_DIR`, `XTOOLBOX_STATE_DIR`).
2. Unified home override (`$XTOOLBOX_HOME/{data,cache,config,state}`).
3. Standard XDG variable (`XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`,
   `XDG_STATE_HOME`) joined with `xtoolbox`.
4. Fallback under `$HOME`: `~/.local/share/xtoolbox`, `~/.cache/xtoolbox`,
   `~/.config/xtoolbox`, `~/.local/state/xtoolbox`.

```text
DATA    ($XTOOLBOX_DATA_DIR | ~/.local/share/xtoolbox/)
  current -> versions/<ver>/          active xtoolbox symlink
  versions/<ver>/bin/xtoolbox         versioned xtoolbox binary (keep 2)
  bin/                                placed on PATH
    xtoolbox -> ../current/bin/xtoolbox   (default PATH entry in v1)
    xtool    -> ../current/bin/xtoolbox   (optional bare Shim)
    swift    -> ../current/bin/xtoolbox   (optional bare Shim)
    simctl   -> ../current/bin/xtoolbox   (optional bare Shim)
  tools/
    xtool/<ver>/xtool.AppImage
    xtool/<ver>/.install-complete.json
    xtool/active.json                 {"version": "..."}
    xtool/previous.json               {"version": "..."}
    swift/                            isolated swiftly root (SWIFTLY_HOME_DIR / SWIFTLY_BIN_DIR)
      home/
      bin/
      <ver>/...                       (or native Swift versions if backend swaps later)
      active.json
      previous.json
    xsim/<ver>/...                    (reserved for Stage 3)
  apple/
    blobs/sha256/<sha256>             user-supplied Xcode.xip & runtime DMGs
    index.json                        metadata and reference tracking
  runtimes/
    ios/<ver>/                        extracted iOS runtimes (Stage 3)
    xcode/<ver>/                      shared slim extraction if needed

CACHE   ($XTOOLBOX_CACHE_DIR | ~/.cache/xtoolbox/)
  downloads/                          resumable .part staging (same FS when possible)
  update-check.json                   {checked_at, latest, prompted_at}
  manifest.json                       last verified Manifest
  manifest.json.minisig               detached minisign signature

CONFIG  ($XTOOLBOX_CONFIG_DIR | ~/.config/xtoolbox/)
  config.toml                         channel, pins, shim mode, upload settings
  env, env.fish                       shell environment snippets

STATE   ($XTOOLBOX_STATE_DIR | ~/.local/state/xtoolbox/)
  logs/                               one log file per operation
  locks/                              per-component advisory file locks
  setup.json                          resumable setup wizard step state
  xsim/prefixes/<runtime>/            (reserved for Stage 3)
  rpc.sock                            (reserved for post-v1 GUI daemon)
```

Tool-owned state stays where upstream tools already put it (`~/.config/xtool`,
`~/.swiftpm`). `xtoolbox` never relocates or duplicates those directories;
`xtoolbox doctor` inspects them read-only.

### 3. Prefixed dispatch and optional `argv[0]` Shims

Default v1 `PATH` setup installs only `DATA/bin/xtoolbox`, and wrapped tools run
via prefixed subcommands:

- `xtoolbox xtool ...`: resolves active `xtool` version, prepends `xtoolbox`'s
  managed Swift bin directory to `PATH`, sets `APPIMAGE_EXTRACT_AND_RUN=1` if
  `/dev/fuse` is unavailable, and `exec`s the active `xtool` AppImage with all
  arguments unchanged.
- `xtoolbox swift ...`: dispatches directly to `xtoolbox`'s isolated managed
  Swift toolchain (`SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR` in v1) with all
  arguments unchanged.
- `xtoolbox simctl ...`: macOS passthrough to `xcrun simctl`; Linux Stage 3
  `xsim` dispatch exporting `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, and
  `XSIM_STATE_DIR`.
- `xtoolbox xsim ...`: reserved for future `xsim`-specific maintenance commands
  (gated on Stage 3).

`xtoolbox-core` retains full `argv[0]` symlink dispatch (`xtool`, `swift`,
`simctl`) so bare Shims in `DATA/bin/` can be toggled on later without
rewriting dispatch logic.

**Dispatch invariants:**
- Stdout belongs exclusively to the wrapped tool. Any `xtoolbox` diagnostic or
  update notice writes to stderr.
- `XTOOLBOX_BYPASS=<comma-separated-names>` (for example `XTOOLBOX_BYPASS=xtool`)
  or `XTOOLBOX_BYPASS=all` skips the Shim so recursive exec loops are impossible.

### 4. Minisign-signed Manifests, Channels, and Pins

- A Manifest (`manifest.json`, `"schema": 1`) is published per Channel (`stable`,
  `nightly`) alongside `manifest.json.minisig`.
- The StackFlip minisign public key is compiled directly into the `xtoolbox`
  binary; the signing private key lives only in CI release secrets. `xtoolbox`
  refuses any Manifest whose signature fails verification.
- Because `xtool` upstream does not publish checksum files for its AppImages,
  `xtoolbox`'s release workflow downloads each third-party asset, computes its
  SHA-256 and exact byte length, runs a smoke test, and pins both in the signed
  Manifest.
- The Manifest schema includes:
  - `schema`: integer `1`.
  - `channel`: `"stable"` or `"nightly"`.
  - `published_at`: RFC 3339 UTC timestamp.
  - `xtoolbox`: `{ version, min_version_to_apply, assets }`. An older binary
    whose version is below `min_version_to_apply` refuses to apply the Manifest
    and directs the user to re-run `install.sh`.
  - `components`: entries for `xtool`, `swift`, and a reserved `xsim` entry
    carrying `"status": "preview"` (hidden unless `--preview` is passed) until
    Stage 3 locks §10.
  - `compat`: compatibility matrix rules producing warnings (never silent
    corruption) when a user's `config.toml` Pin pairs incompatible versions.
  - `advisories` (optional): known-bad Component versions, each
    `{ component, known_bad, min_known_good?, reason, remedy? }`. Omitted when
    empty; binaries that predate the field ignore it, so `schema` stays `1`.
    Sibling tools such as `xdev` read advisories from the cached Manifest to
    warn before a build.

**Amendment (2026-12-24): Decoupled manifest-only component refreshes and opt-in `--upstream` escape hatch.**
- Third-party component pins (starting with `xtool`) are no longer welded to full
  `xtoolbox` binary releases. `watch-upstream-components.yml` polls upstream
  `xtool-org/xtool` stable releases (`>=1.24.0, <2.0.0`), hashes both AppImages,
  runs CLI-contract (`sdk --help`, `install --help`) and non-credentialed
  `ds anisette` canaries, auto-publishes the updated manifest to `nightly` via
  `publish-r2.mjs --manifest-only` (without touching `releases/<ver>/*` or
  `releases/<channel>/latest`), and opens a PR bumping
  `release/components.template.json`. Merging that PR triggers
  `publish-manifest-components.yml`, which signs and publishes the manifest-only
  update to `stable` (and syncs `nightly`).
- For users who need a compatible upstream `xtool` release before a signed
  manifest lands, `xtoolbox install xtool [ver] --upstream` and
  `xtoolbox update xtool --upstream [--check]` opt out of the signed manifest,
  enforce the `>=1.24.0, <2.0.0` non-prerelease guard by default (overridable
  via `--allow-major` / `--allow-prerelease`), run CLI-contract smoke checks,
  print the asset SHA-256 and an unverified warning to `stderr`, and record
  `"trust": "upstream_unverified"` in `.install-complete.json` and
  `xtoolbox status` while keeping offline `xtoolbox rollback` unchanged.

### 5. Atomic install, self-update, rollback, and bootstrap

Every Component—including `xtoolbox` itself—uses the exact same 10-step
procedure:

1. Acquire the per-Component advisory lock under `STATE/locks/<component>.lock`;
   re-check whether the target version is already installed and valid.
2. Download to a `.part` file in `CACHE/downloads/` (or staging on the same
   filesystem as `DATA` for atomic move) using **resumable HTTP Range** requests
   with streaming SHA-256 hashing and immediate abort if received bytes exceed
   the Manifest's declared `bytes`. (`.zsync` delta transfers for `xtool` will
   be layered later on top of resumable HTTP Range downloads.)
3. Verify SHA-256 and exact byte count against the signed Manifest. Delete on
   mismatch and retry up to 3 times with bounded backoff; fail immediately on
   HTTP 404.
4. Before extracting any archive, inspect entries and reject absolute paths,
   `..` traversal components, symlink escapes outside the staging root, and
   excessive entry/byte counts. Extract into `tools/<comp>/.staging-<ver>-<pid>/`
   (or `versions/.staging-<ver>-<pid>/` for `xtoolbox`).
5. Run a bounded smoke check (`<tool> --version`) and require an exact version
   match.
6. Write `.install-complete.json` (version, SHA-256, bytes, source URL, timestamp)
   and `sync_all`.
7. Atomically rename the staging directory to `tools/<comp>/<ver>` (or
   `versions/<ver>` for `xtoolbox`).
8. **Activation (single atomic step):** write `active.json.tmp`, `sync_all`, and
   rename over `active.json`. For `xtoolbox` itself, create a `current.new`
   symlink and rename over `current`. The running binary is never overwritten.
9. Record the displaced version in `previous.json` and prune older versions to
   the configured retention count (default: keep 2).
10. Run post-install hooks: refresh `CONFIG/env*` (and any enabled Shims); after
    an `xtool` or `swift` change, inspect `xtool sdk status` and surface an
    actionable prompt if the Darwin SDK needs updating.

- **Rollback (`xtoolbox rollback <component>`):** swaps the active pointer back
  to `previous.json` offline without downloading anything.
- **Package-manager guard:** if `xtoolbox` detects it is owned by Homebrew, Nix,
  or a distro package manager, it refuses self-update and prints the package
  manager's upgrade command.
- **Thin `install.sh` trust boundary (locked):** `install.sh` verifies the
  downloaded `xtoolbox` tarball against `SHA256SUMS` (using only POSIX
  `curl`/`wget` + `sha256sum`/`shasum`), places `versions/<ver>/bin/xtoolbox`,
  and immediately hands off to `xtoolbox setup --from-installer`, where the
  binary enforces full minisign verification on `manifest.json` before
  installing any Component.
- **Background update check:** detached `xtoolbox update --check --background`
  runs at most once per 24 hours; notices print to stderr only on an interactive
  TTY after the user's command exits, and are disabled in CI or when
  `XTOOLBOX_NO_UPDATE_CHECK=1`.

### 6. `xtool` and Swift toolchain management (locked)

- **`xtool`:** downloads pinned `xtool-x86_64.AppImage` / `xtool-aarch64.AppImage`
  via resumable HTTP Range transfer (`.zsync` delta optimization deferred past
  Stage 1.3 MVP), verifies the Manifest SHA-256, and delegates Apple Developer
  login and Darwin SDK installation directly to `xtool auth` and
  `xtool sdk install <xip-path>`.
- **Swift in v1 — always managed via isolated `swiftly` (locked):**
  - `xtoolbox` does **not** check for or defer to a host/system Swift in v1.
  - `xtoolbox` installs/bundles Apple's official `swiftly` binary isolated inside
    `DATA/tools/swift/` by pinning `SWIFTLY_HOME_DIR` and `SWIFTLY_BIN_DIR` under
    `XTOOLBOX_DATA_DIR`, so Swift "just works" across Ubuntu, Debian, Fedora, and
    other supported Linux distros with zero per-distro tarball table maintenance.
  - `swiftly` stays strictly behind an internal `SwiftProvider` trait/module so
    it can be replaced with a native Rust downloader later without changing the
    CLI UX (`xtoolbox swift ...`, `xtoolbox pin swift <ver>`,
    `xtoolbox rollback swift`).

### 7. Content-addressed Apple Artifact Store & Seamless Onboarding (Stage 2.1, amended 2026-12-03)

- **No redistribution, never modified:** `xtoolbox` **never** hosts, mirrors, or
  redistributes Apple files (`Xcode.xip`, iOS simulator runtime DMGs) and
  **never** patches, re-signs, or modifies them.
- **Seamless user-authenticated direct download (`XcodesOrg/xcodes` model):**
  During `xtoolbox setup` (and the future optional GUI onboarding flow), after
  the user signs in with their own Apple Account—reusing the shared IDMSA
  authentication module specified in ADR-003—`xtoolbox` can download required
  Apple Artifacts directly from Apple's official servers using the user's own
  session:
  - `Xcode.xip` via authenticated Apple Developer session (`ADCDownloadAuth`
    against `download.developer.apple.com`).
  - `iOS Simulator.dmg` via Apple's official `dvtdownloadableindex` /
    `updates.cdn-apple.com` CDN.
  - `ADCDownloadAuth` cookies follow the same secret-handling rules as
    `myacinfo` / `itctx` (never logged, never printed in `--json`, never
    persisted on headless hosts without a Secret Service keyring).
- **Fast parallel multi-connection downloads & CDN edge selection:** To bring
  10–15+ GB Apple downloads from multi-hour single-stream transfers down to
  ~15–20 minutes, Stage 2.1 places large Apple downloads behind a clean internal
  `ArtifactDownloader` trait/module supporting:
  - Multi-connection parallel HTTP Range transfers—via `aria2c` (bundled or
    managed as an optional/default accelerator, as in `xcodes`) or a native Rust
    multi-connection Range engine behind the same trait.
  - Official Apple CDN edge / mirror latency probing to pick the fastest edge.
  - Disk-space floor checks before starting, resumable staging, and streaming
    SHA-256 verification before committing into `DATA/apple/blobs/sha256/<sha256>`.
- **CLI-first, GUI-ready core:** All authentication prompts, CDN edge/mirror
  selection, and download progress events live in `xtoolbox-core` and emit
  structured events / `--json`, so both CLI `xtoolbox setup` and the post-v1
  GUI onboarding screen share the exact same implementation with zero duplicated
  logic.
- **Manual / offline import preserved (`xtoolbox apple import`):**
  `xtoolbox apple import <path> [--copy] [--yes]` remains first-class for users
  who already have local Apple archives or work offline. It runs a disk-space
  floor check, streams the file to compute SHA-256 while inspecting the XIP
  table of contents or DMG header to detect artifact kind and version, places it
  at `DATA/apple/blobs/sha256/<sha256>`, and atomically updates
  `DATA/apple/index.json`:
  - **Same filesystem (default):** atomic `rename(2)` move (or stream-copy when
    `--copy` is passed).
  - **Cross-filesystem (`EXDEV`, locked):** stream-copy to a sibling `.part`
    file in `DATA/apple/blobs/sha256/`, verify SHA-256, `sync_all`, atomically
    rename into place, then delete the source only after explicit confirmation
    (or immediately when `--yes` is passed; preserved when `--copy` is passed).
- `xtoolbox apple list` reports kind, version, hash prefix, size, and active
  references; `xtoolbox apple remove <hash>` refuses deletion while any installed
  runtime or tool record still references the blob.
- `xtoolbox` feeds imported or directly downloaded `Xcode.xip` blobs to
  `xtool sdk install <blob-path>` and reserves `XSIM_APPLE_STORE`,
  `XSIM_RUNTIMES_DIR`, and `XSIM_STATE_DIR` for Stage 3 `xsim` extraction.

## Consequences

- Every install, update, and self-update is crash-safe and reversible offline.
- Static musl binaries eliminate Linux distro library drift for `xtoolbox` itself
  while keeping dispatch overhead sub-millisecond.
- Isolated `swiftly` eliminates distro-specific Swift tarball maintenance in v1
  while the `SwiftProvider` abstraction keeps future native replacement low-risk.
- Onboarding becomes single-flow (`xtoolbox setup` signs in once and pulls
  `Xcode.xip` + `iOS Simulator.dmg` directly from Apple's CDN at multi-connection
  speed) while keeping zero Apple redistribution risk and full offline
  `apple import` support.
- Sharing the IDMSA authentication module between Stage 2.1 Apple Artifact
  downloads and Stage 2.3 `xtoolbox upload` avoids duplicating Apple sign-in
  and 2FA code.
- Cross-filesystem `apple import` never risks losing a 15–30 GiB user download:
  source deletion happens strictly after verified SHA-256 + `sync_all` and user
  confirmation (or `--yes`).
- Maintaining `xtool` and `swiftly` asset hashes requires a manifest release CI
  workflow before Stage 1 ships.
