---
status: proposed
date: 2026-12-02
owner-approved: false
---

# Single static Rust binary, XDG layout, minisign-signed manifests, atomic swaps, `xtool` and Swift management, and Apple Artifact Store

This record specifies `xtoolbox`'s runtime packaging, on-disk directory layout,
Manifest trust model, atomic install/rollback protocol, `xtool` and Swift
toolchain management, and content-addressed Apple Artifact Store.

## Context

`xtoolbox` manages components that are themselves heavy or runtime-sensitive:
AppImages (`xtool`), distro-specific compiler tarballs (Swift), tens of gigabytes
of user-supplied Apple archives (`Xcode.xip`, iOS simulator runtime DMGs), and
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
    xtoolbox -> ../current/bin/xtoolbox
    xtool    -> ../current/bin/xtoolbox
    simctl   -> ../current/bin/xtoolbox
    swift    -> ../current/bin/xtoolbox   (only in managed-swift mode)
  tools/
    xtool/<ver>/xtool.AppImage
    xtool/<ver>/.install-complete.json
    xtool/active.json                 {"version": "..."}
    xtool/previous.json               {"version": "..."}
    swift/<ver>/usr/bin/swift ...
    swift/active.json
    swift/previous.json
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
  config.toml                         channel, pins, swift mode, upload settings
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

### 3. `argv[0]` Shims and loop safety

Every entry in `DATA/bin/` symlinks to `DATA/current/bin/xtoolbox`. At startup,
`xtoolbox` inspects the basename of `argv[0]`:

- `xtoolbox`: normal CLI.
- `xtool`: resolves active `xtool` version (or future project pin), prepends the
  managed Swift toolchain's `bin/` to `PATH` when active, sets
  `APPIMAGE_EXTRACT_AND_RUN=1` if `/dev/fuse` is unavailable, and `exec`s the
  AppImage with all arguments unchanged.
- `swift`: present only in `managed` Swift mode; `exec`s the active managed
  `swift` binary. Absent in `system-first` mode so system Swift runs directly.
- `simctl`: macOS passthrough to `xcrun simctl`; Linux Stage 3 `xsim` dispatch
  (exporting `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`).

**Shim invariants:**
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

### 5. Atomic install, self-update, rollback, and bootstrap

Every Component—including `xtoolbox` itself—uses the exact same 10-step
procedure:

1. Acquire the per-Component advisory lock under `STATE/locks/<component>.lock`;
   re-check whether the target version is already installed and valid.
2. Download to a `.part` file in `CACHE/downloads/` (or staging on the same
   filesystem as `DATA` for atomic move) with HTTP Range resume, streaming
   SHA-256 hashing, and immediate abort if received bytes exceed the Manifest's
   declared `bytes`. For `xtool`, use `.zsync` delta transfer against the active
   AppImage when available.
3. Verify SHA-256 and exact byte count against the signed Manifest. For Swift,
   also verify the `swift.org` `.sig` PGP signature against a vendored keyring.
   Delete on mismatch and retry up to 3 times with backoff; fail immediately on
   HTTP 404.
4. Before extracting any archive, inspect entries and reject absolute paths,
   `..` traversal components, symlink escapes outside the staging root, and
   excessive entry/byte counts. Extract into `tools/<comp>/.staging-<ver>-<pid>/`.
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
10. Run post-install hooks: regenerate Shims and `CONFIG/env*`; after an `xtool`
    or `swift` change, inspect `xtool sdk status` and surface an actionable
    prompt if the Darwin SDK needs updating.

- **Rollback (`xtoolbox rollback <component>`):** swaps the active pointer back
  to `previous.json` offline without downloading anything.
- **Package-manager guard:** if `xtoolbox` detects it is owned by Homebrew, Nix,
  or a distro package manager, it refuses self-update and prints the package
  manager's upgrade command.
- **Thin `install.sh`:** only downloads and verifies the Manifest and `xtoolbox`
  binary (using `curl`/`wget` and `sha256sum`/`shasum` + bundled public key check),
  places `versions/<ver>/bin/xtoolbox`, and hands off to
  `xtoolbox setup --from-installer`.
- **Background update check:** detached `xtoolbox update --check --background`
  runs at most once per 24 hours; notices print to stderr only on an interactive
  TTY after the user's command exits, and are disabled in CI or when
  `XTOOLBOX_NO_UPDATE_CHECK=1`.

### 6. `xtool` and Swift toolchain management

- **`xtool`:** downloads pinned `xtool-x86_64.AppImage` / `xtool-aarch64.AppImage`,
  verifies the Manifest SHA-256, and delegates Apple Developer login and Darwin
  SDK installation directly to `xtool auth` and `xtool sdk install <xip-path>`.
- **Swift:** installs pinned `swift.org` tarballs verified via Manifest SHA-256
  and vendored `swift.org` PGP keys. Supports two modes in `config.toml`:
  - `managed` (default when no compatible system Swift is found): creates
    `DATA/bin/swift` and prepends managed Swift on `xtool` invocations.
  - `system-first`: omits `DATA/bin/swift` and uses the host's Swift when it
    satisfies the Manifest's `compat` entry.

### 7. Content-addressed Apple Artifact Store

- `xtoolbox` **never downloads Apple files** (`Xcode.xip`, iOS simulator runtime
  DMGs) and **never modifies them**.
- `xtoolbox apple import <path> [--copy]` performs a disk-space floor check,
  streams the file to compute its SHA-256 while inspecting the XIP table of
  contents or DMG header to detect artifact kind and version, moves the file
  (default, because archives are 10–60 GiB; `--copy` preserves the source) into
  `DATA/apple/blobs/sha256/<sha256>`, and atomically updates
  `DATA/apple/index.json`.
- `xtoolbox apple list` reports kind, version, hash prefix, size, and active
  references; `xtoolbox apple remove <hash>` refuses deletion while any installed
  runtime or tool record still references the blob.
- `xtoolbox` feeds imported `Xcode.xip` blobs to `xtool sdk install <blob-path>`
  and reserves `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, and `XSIM_STATE_DIR` for
  Stage 3 `xsim` extraction.

## Consequences

- Every install, update, and self-update is crash-safe and reversible offline.
- Static musl binaries eliminate Linux distro library drift for `xtoolbox` itself
  while keeping the binary small and fast to start (`argv[0]` Shim overhead stays
  sub-millisecond).
- Moving large Apple Artifacts on import avoids doubling 15–30 GiB files on disk,
  and honoring `XTOOLBOX_DATA_DIR` keeps large blobs off constrained root
  partitions.
- Maintaining `xtool` asset hashes and Swift distro tarballs requires an
  automated release-manifest CI workflow in this repository before Stage 1 ships.

## Open architect questions

1. **Swift on non-Ubuntu Linux distros:** `swift.org` publishes distro-specific
   Linux tarballs (`ubuntu24.04`, `debian12`, `fedora39`, `rhel9`, plus static
   Linux SDKs). Should Stage 1.3 ship a curated distro-mapping table in the
   Manifest with automatic fallback to `system-first` (or optional `swiftly`
   delegation) on unmapped distros such as Arch?
2. **Stage 1.3 `zsync` scope:** Should Stage 1.3 implement a minimal pure-Rust
   `.zsync` range client right away, or land HTTP Range resumable downloads first
   and add `.zsync` delta transfers as an optimization once the updater works?
3. **Cross-filesystem `apple import` move:** When `~/Downloads/Xcode.xip` is on
   a different mount from `XTOOLBOX_DATA_DIR`, `rename(2)` returns `EXDEV`.
   Should default `apple import` stream-copy + verify SHA-256 + delete source
   only after `sync_all` succeeds (confirming unless `--yes`), or keep the
   source and print a hint when crossing filesystems?
4. **Minisign verification in `install.sh`:** Pure POSIX `install.sh` cannot
   verify Ed25519 minisign signatures without `minisign` or `openssl` present on
   the host. Should `install.sh` verify `SHA256SUMS` + optionally verify minisign
   when available, then immediately let the downloaded `xtoolbox` binary self-
   verify the signed Manifest during `xtoolbox setup --from-installer`?
