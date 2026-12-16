---
title: Apple Artifact Store
description: Store unmodified Xcode.xip and iOS simulator runtime DMGs content-addressed under DATA/apple, download directly from Apple's CDN, or import offline archives.
---

# Apple Artifact Store

The **Apple Artifact Store** (`DATA/apple/blobs/sha256/<sha256>` plus `DATA/apple/index.json`) stores official Apple archives once by SHA-256 content hash and shares them safely across `xtool`, `xsim`, and `xtoolbox`.

::: important Zero redistribution (ADR-002)
`xtoolbox` **never** hosts, mirrors, patches, re-signs, or modifies Apple files (`Xcode.xip` or iOS simulator runtime `.dmg` archives). Blobs are user data, acquired directly from Apple's official CDN or imported locally, and are never silently evicted.
:::

## Apple Account Authentication (`apple login` / `logout` / `status`)

Downloading `Xcode.xip` from `download.developer.apple.com` requires signing in with your own Apple Account (shared zeroizing IDMSA authentication pinned to `https://idmsa.apple.com`). Simulator runtime downloads via MobileAsset/Pallas do **not** require Apple Account login.

### Interactive Sign-In

```sh
xtoolbox apple login
# Or pre-fill your account email:
xtoolbox apple login --account dev@example.com
```

Password and 2FA prompts disable terminal echo via `/dev/tty` and never log secrets or print cookies in `--json` output.

### Session Persistence & Headless Hosts

- **Linux:** Stores sessions in your D-Bus Secret Service keyring (`secret-tool`).
- **macOS:** Probes `security show-keychain-info` first and stores sessions in macOS Keychain.
- **Headless / SSH hosts without an unlocked keyring:** `xtoolbox apple login` refuses to persist credentials to disk. Pass `--ephemeral` for a session held only in zeroized memory during that process, unlock your Keychain interactively, or import local archives offline with `xtoolbox apple import`.

### Non-Interactive Pipe Login

```sh
printf '%s\n%s\n' "$APPLE_PASSWORD" "$TWO_FACTOR_CODE" | \
  xtoolbox apple login --account dev@example.com --password-stdin --code-stdin --ephemeral
```

### Check Status & Sign Out

```sh
xtoolbox apple status
xtoolbox apple status --account dev@example.com --json
xtoolbox apple logout --account dev@example.com
```

## Browsing Apple Catalogs (`apple catalog`)

Inspect available iOS/iPadOS/tvOS/watchOS/visionOS simulator runtimes (from Apple's unauthenticated `dvtdownloadableindex`) and Xcode `.xip` releases (when `--account` has a saved session):

```sh
# List simulator runtimes (no Apple Account required)
xtoolbox apple catalog --kind simulator

# Filter by platform and architecture
xtoolbox apple catalog --kind simulator --platform ios --arch x86_64
xtoolbox apple catalog --kind simulator --platform ios --arch arm64 --json

# Include Xcode.xip entries using a saved Apple Account session
xtoolbox apple catalog --kind all --account dev@example.com
xtoolbox apple catalog --kind xip --account dev@example.com --json
```

Filter by `--kind` (`simulator`, `xip`, `all`), `--arch` (`universal`, `arm64`, `x86_64`, `all`), and `--platform` (`ios`, `ipados`, `tvos`, `watchos`, `visionos`, `all`). See [CLI & Schema Reference](/reference/cli-commands#apple-artifact-store-xtoolbox-apple) for exact syntax.

## Direct Apple CDN Downloads (`apple download`)

Download an official Apple archive directly from Apple's CDN into the content-addressed Apple Artifact Store using parallel HTTP Range transfers (`NativeRangeDownloader`):

```sh
# Download an iOS Simulator runtime (unauthenticated MobileAsset/Pallas or direct URL)
xtoolbox apple download 26.5 --kind simulator --arch x86_64
xtoolbox apple download 27.0 --kind simulator --arch arm64 --connections 8

# Download the latest direct-URL simulator runtime
xtoolbox apple download latest --kind simulator

# Download Xcode.xip with your saved Apple Account session
xtoolbox apple download 26.6 --kind xip --account dev@example.com --connections 8
```

### Verification & Safety Floors

- **MobileAsset v2 / Pallas (`gdmf.apple.com/v2/assets` → `updates.cdn-apple.com`):** Enforces a **20 GiB free disk-space floor** and **fail-closed cryptographic SHA-256 verification** before committing the blob into `DATA/apple/blobs/sha256/<sha256>`.
- **Direct URL transfers:** Use strong `ETag` (`If-Match`) representation binding across parallel HTTP Range connections.

*(Note: Live Apple IDMSA sign-in and live Apple CDN downloads are tracked as pre-`v1.0` [release gates](/reference/security-and-updates#release-gates-verification-transparency); all offline and loopback flows pass today.)*

## Offline & Local Import (`apple import`)

If you already downloaded `Xcode.xip` or a simulator runtime `.dmg` manually (or work in an air-gapped environment), import it directly:

```sh
xtoolbox apple import ~/Downloads/Xcode_26.6.xip
xtoolbox apple import ~/Downloads/iOS_26.5_Simulator_Runtime.dmg --copy
```

- Checks available disk space before starting.
- Streams the archive to compute SHA-256 while inspecting the XIP table of contents or DMG header to detect artifact kind (`xcode_xip` or `simulator_runtime_dmg`) and version.
- **Same filesystem (default):** Atomic `rename(2)` move into `DATA/apple/blobs/sha256/<sha256>`, or stream-copy when `--copy` is passed.
- **Cross-filesystem (`EXDEV`):** Copies to a sibling `.part` file, verifies SHA-256 and `sync_all`, atomically renames into place, and deletes the original only after explicit confirmation (or automatically with `--yes`; always preserved with `--copy`).

## Listing & Removing Artifacts (`apple list` / `apple remove`)

```sh
# Inspect stored blobs, sizes, versions, and active reference counts
xtoolbox apple list
xtoolbox apple list --json

# Remove an unreferenced artifact by full SHA-256 or unique prefix
xtoolbox apple remove <sha256-or-prefix>
```

`xtoolbox apple remove` refuses deletion whenever an active reference (such as `xtool-sdk` or `xsim-runtime-26.5`) still depends on the blob.

## Installing the Darwin SDK for `xtool` (`apple install-sdk`)

Hand an imported `Xcode.xip` blob to `xtool sdk install` while atomically updating the `xtool-sdk` blob reference:

```sh
# Uses the latest imported Xcode.xip in the store (or specify a hash prefix)
xtoolbox apple install-sdk
xtoolbox apple install-sdk <hash-prefix> --json
```

## Staging an iOS Simulator Runtime (`apple stage-runtime`)

Create the runtime directory (`DATA/runtimes/ios/<version>`) and `xsim` prefix directory (`STATE/xsim/prefixes/ios-<version>`) while attaching an `xsim-runtime-<version>` reference that protects the backing DMG from accidental deletion:

```sh
xtoolbox apple stage-runtime <dmg-sha256-or-prefix> 26.5
```

## Experimental `no-xcode` SDK Mode (`apple sdk-mode`)

Inspect or toggle experimental SDK-free (`no-xcode`) sysroot mode and validate `.tbd` stub / header counts in a local sysroot directory:

```sh
# Inspect current SDK mode
xtoolbox apple sdk-mode --json

# Switch between full (Xcode.xip) and experimental no-xcode mode
xtoolbox apple sdk-mode no-xcode --sysroot /path/to/ios-sysroot
xtoolbox apple sdk-mode full
```
