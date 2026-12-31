---
title: Security, Verification & Updates
description: Understand xtoolbox's minisign trust chain, atomic installs, .zsync delta upgrades, ADR-002 non-redistribution policy, and secret handling.
---

# Security, Verification & Updates

`xtoolbox` is built in pure Rust (`#![forbid(unsafe_code)]`) with bounded reads, fail-closed signature verification, atomic filesystem swaps, and strict separation from Apple's proprietary archives.

## Minisign Trust Model

Every release artifact and Manifest is authenticated with Ed25519 **minisign** signatures:

### 1. Bootstrap (`install.sh` + `SHA256SUMS.minisig`)

- `xtoolbox-release` signs `SHA256SUMS` and publishes `SHA256SUMS.minisig` alongside release tarballs under `https://xtoolbox.dev/releases/<version>/`.
- `install.sh` verifies `SHA256SUMS.minisig` automatically whenever `minisign` is on `PATH` (using StackFlip's embedded public key or `XTOOLBOX_MINISIGN_PUBKEY`), aborting on any invalid or missing signature. Set `XTOOLBOX_REQUIRE_SIGNATURE=1` to fail closed if `minisign` is absent rather than falling back to HTTPS + SHA-256.
- After staging the binary, `install.sh` hands off to `xtoolbox setup --from-installer` on Linux, while skipping automatic setup on macOS until live macOS provisioning (ADR-0006) is enabled; pure-Rust Ed25519 verification guards every fetched `manifest.json`.

### 2. Runtime Manifests (`manifest.json.minisig`)

- `xtoolbox` compiles in `PRODUCTION_MINISIGN_PUBKEY` and verifies every fetched or cached `manifest.json` against its detached `manifest.json.minisig` (`minisign-verify`, bounded to `1 MiB` manifest / `4 KiB` signature).
- **Dual-file cache integrity:** The downloader publishes `CACHE/manifest.json` and `CACHE/manifest.json.minisig` together. `doctor` and `setup` verify both files, accepting only regular files or managed relative links under `CACHE/downloads/manifest/`. Missing partners, redirected directories, chained symlinks, or invalid signatures fail verification.
- **Channel mismatch protection:** Switching `channel` in `CONFIG/config.toml` causes `doctor` to warn and `setup` to mark `components` as requiring action until `xtoolbox update --check` refreshes the signed Manifest pair for the new Channel.
- **Minimum Toolbox version gate (`min_version_to_apply`):** If a Manifest requires a newer `xtoolbox` binary than currently installed, `xtoolbox` refuses to apply it and directs you to re-run `install.sh`.

## 10-Step Atomic Install & Offline Rollback

Every Component, including `xtoolbox` itself, uses the same crash-safe 10-step pipeline:

1. Acquire per-Component advisory lock (`STATE/locks/<component>.lock`).
2. Download via resumable HTTP Range requests (or `.zsync` delta) into `.part` staging with streaming SHA-256 and strict byte-length ceiling from the signed Manifest.
3. Verify exact SHA-256 and byte count (delete and retry up to 3 times on transient errors; fail fast on HTTP 404).
4. Inspect archive entries before extraction: reject absolute paths, `..` traversal, symlink escapes outside staging, and oversized payloads.
5. Run a bounded smoke check (`<tool> --version` or `bin/xsim version --json`) requiring an exact version match.
6. Write `.install-complete.json` and `sync_all`.
7. Atomically rename staging directory into `<component_dir>/<version>`.
8. **Atomic Activation:** Write `active.json.tmp`, `sync_all`, and rename over `active.json` (and atomically swap `DATA/current` symlink for `xtoolbox`). The running binary is never overwritten in place.
9. Record the displaced version in `previous.json` and prune older versions down to `keep_versions` (default `2`).
10. Refresh `CONFIG/env*`, sync enabled Shims, and check `xtool sdk status` after `xtool`/`swift` changes.

- **Offline Rollback:** `xtoolbox rollback <component>` swaps `active.json` (or `DATA/current`) back to `previous.json` with zero network access.
- **Package-manager guard:** If `xtoolbox` detects it is managed by Homebrew, Nix, or a distro package manager, it refuses self-update and prints the package manager's upgrade command.

## Pure-Rust `.zsync` Delta Upgrades

For large `xtool` AppImage upgrades, `xtoolbox` layers a clean-room **RFC 1320 MD4 + zsync `0.6.2`** rolling checksum delta engine (`zsync.rs`) directly onto `NativeRangeDownloader`:

- Scans the currently installed local AppImage as a seed file, coalesces missing byte spans into bounded HTTP Range requests (max `4,096` ranges, default `4 KiB` block size), and reassembles the target locally.
- Release packaging (`xtoolbox-release build-zsync` and `verify-release`) validates each archive's exact length and SHA-1 against its published `.zsync` control file.
- **Fail-closed fallback:** If a `.zsync` file is missing, malformed, offers zero bandwidth savings, or fails final SHA-256 / byte-length verification against the minisign-signed Manifest, `xtoolbox` falls back automatically to a full verified download.

## Apple Artifact Policy (ADR-002)

- **Zero hosting or redistribution:** Release manifests and `tools/xtoolbox-release` strictly enforce that **no** `url`, `zsync`, `sig`, or `gpl_source_url` field in any Manifest ever points to a `.xip` or `.dmg` file.
- **Zero mutation:** `xtoolbox` never patches, modifies, or re-signs `Xcode.xip` or simulator runtime `.dmg` files.
- **User-acquired only:** Apple Artifacts enter `DATA/apple/blobs/sha256/<sha256>` exclusively through user-authenticated Apple Developer CDN downloads, unauthenticated Apple MobileAsset/Pallas runtime downloads, or local `xtoolbox apple import`.
- **Zero hosted CI caching:** `stackflip/setup-xsim` never caches Apple Artifacts in hosted GitHub Actions caches.

## Secret & Credential Hygiene

`xtoolbox` enforces strict zero-leakage rules across CLI text output, `--json` stdout, stderr diagnostics, logs, and `Debug` implementations:

- Passwords, 2FA security codes, `myacinfo` / `itctx` / `ADCDownloadAuth` cookies, `.p8` ASC private keys, codesign private keys (`SecretPem`), Hub Bearer tokens, JWTs, and presigned upload URLs/headers are **zeroized in memory** and never printed or logged.
- Interactive sessions refuse persistence on headless hosts lacking an unlocked OS keyring (Linux Secret Service / macOS Keychain).
- `xtoolbox serve` binds `STATE/rpc.sock` with mode `0600` inside a `0700` directory; `xtoolbox hub` enforces loopback binds, browser `Origin` checks, JSON media-type checks, and in-memory-only Bearer tokens (mandatory for non-loopback binds).

## Release Gates & Verification Transparency

All workspace crates (`441` tests), `tools/xtoolbox-release` (`62` tests), `spikes/asc-upload-spike` (`27` tests), `apps/xtoolbox-app` (`192` headless tests), `apps/xtoolbox-apple-auth` (`8` tests), `actions/setup-xsim` (`10` tests), and `infra/cloudflare-worker` (`25` tests) pass offline and loopback verification (`765` total tests via `just check`).

Before the first public `v1.0` tag is cut, the following external gates remain tracked in `docs/roadmap.md`:

- Production minisign keypair generation (`PRODUCTION_MINISIGN_PUBKEY` / `XTOOLBOX_MINISIGN_SECRET_KEY`).
- Final `xsim` and `xdev` release sync and live hosted GitHub Actions CI / 4-target release runs.
- Live Apple Developer account verification for IDMSA/SRP sign-in, live CDN downloads, and authenticated App Store Connect IPA upload.
- Real-world testing of `xtoolbox sign` beyond synthetic ECDSA P-256 and RSA-2048 test fixtures, including real Apple RSA-2048 distribution certificates and `.mobileprovision` profiles, certificate chains, Apple CDHash signed attributes, RFC 3161 timestamps, universal Mach-O binaries, and nested frameworks or extensions for production App Store submissions.
- Rented-Mac spike before enabling live automated macOS Xcode/runtime provisioning in `xtoolbox setup`.
