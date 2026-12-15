# Dependency allowlist

Every external crate `xtoolbox` depends on, with the reason it earned its place
([docs/STYLE.md](STYLE.md)). Adding a crate means adding a row here in the same
change. Keep the transitive tree minimal and static-musl friendly (prefer pure
Rust TLS and crypto over OpenSSL/C toolchains).

## Runtime

| Crate | Pulled in by | Why |
| --- | --- | --- |
| `serde` `=1.0.229` (`derive`) | `xtoolbox-core`, `xtoolbox` | Structured serialization for `manifest.json`, `config.toml`, install sentinels, and `--json` CLI output. |
| `serde_json` `=1.0.154` | `xtoolbox-core`, `xtoolbox` | Parsing and writing signed manifests, pointers, sentinels, and machine-readable `--json` CLI output. |
| `toml` `=1.1.2` | `xtoolbox-core` | Reading and atomically writing `CONFIG/config.toml` (channel, pins, retention, bare-shim toggle). |
| `semver` `=1.0.28` | `xtoolbox-core` | Comparing `min_version_to_apply` and evaluating `compat` version requirements. |
| `sha2` `=0.10.9` | `xtoolbox-core` | Pure-Rust streaming SHA-256 verification for downloads and staged files. |
| `minisign-verify` `=0.3.0` | `xtoolbox-core` | Zero-dependency pure-Rust Ed25519 minisign signature verification for signed manifests. |
| `ureq` `=3.4.0` (`rustls`, `gzip`, no default features) | `xtoolbox-core` | Synchronous, `#![forbid(unsafe_code)]` HTTP/HTTPS client using `rustls` + `ring` + `webpki-roots` for manifests and resumable HTTP Range downloads without an async runtime. |
| `flate2` `=1.1.11` (`rust_backend`, no default features) | `xtoolbox-core` | Pure-Rust gzip decompression (`miniz_oxide`) for `.tar.gz` component archives and zlib XIP TOC inspection. |
| `plist` `=1.10.5` (`serde`, no default features) | `xtoolbox-core` | XML/binary `dvtdownloadableindex` parsing for Apple simulator catalogs and `Info.plist` parsing for IPA preflight. |
| `tar` `=0.4.46` (no default features) | `xtoolbox-core` | Pure-Rust tar extraction with bounded path-traversal and symlink-escape validation. |
| `rustix` `=1.1.6` (`fs`, `process`, `std`, no default features) | `xtoolbox-core` | Safe `statvfs` filesystem capacity inspection, `geteuid()` root guard for `xtoolbox setup`, and nonblocking pipe configuration for bounded OS keyring subprocesses (already locked via `tempfile`). |
| `zeroize` `=1.9.2` (`alloc`, no default features) | `xtoolbox-core` | Securely wiping Apple Account passwords, 2FA codes, session cookies (`myacinfo`, `itctx`, `ADCDownloadAuth`), ASC Key PEMs, JWTs, and distribution signing keys in memory on drop (already locked via `ring`/`scrypt`). |
| `p256` `=0.13.2` (`ecdsa`, `pkcs8`, `pem`, no default features) | `xtoolbox-core` | Pure-Rust ECDSA P-256 signing and verification for native App Store distribution code signatures (`LC_CODE_SIGNATURE` CMS `SignedData`) and ES256 JWTs for Team and Individual API Keys. |
| `der` `=0.7.10` (`alloc`, `oid`, `pem`, no default features) | `xtoolbox-core` | Pure-Rust ASN.1 DER parsing and encoding for `.mobileprovision` CMS envelopes, X.509 certificates, CMS `SignedData`, and DER entitlements. |
| `spki` `=0.7.3` (`alloc`, no default features) | `xtoolbox-core` | Extracting and encoding X.509 `SubjectPublicKeyInfo` structures when verifying distribution signing certificates. |
| `pem-rfc7468` `=0.7.0` (`alloc`, no default features) | `xtoolbox-core` | Pure-Rust RFC 7468 PEM decoding and encoding for X.509 distribution certificates. |
| `base64` `=0.23.1` | `xtoolbox-core` | Base64 for code-signing metadata and certificate payloads, plus unpadded base64url for App Store Connect JWTs. |
| `zip` `=8.6.0` (`deflate`, no default features) | `xtoolbox-core` | Pure-Rust bounded `.ipa` (`Payload/<App>.app`) ZIP assembly after distribution code signing and archive inspection before upload. |
| `md-5` `=0.10.6` | `xtoolbox-core` | Streaming MD5 for the `sourceFileChecksums` field required by App Store Connect `ASSET` upload commits when using `--checksum-algo md5`. SHA-256 remains the default. |
| `sha1` `=0.10.6` | `xtoolbox-core` | Pure-Rust SHA-1 digest for `.zsync` control file `SHA-1` verification and v1 `CodeResources` manifest entries. |

File locks (`STATE/locks/<component>.lock`) and Unix `exec` use Rust's standard
library (`std::fs::File::lock`, `std::os::unix::process::CommandExt::exec`) with
zero external crates and zero `unsafe`.

## Build and test only (root workspace)

| Crate | Pulled in by | Why |
| --- | --- | --- |
| `tempfile` `=3.27.0` | `xtoolbox-core`, `xtoolbox` | Isolated temporary `XTOOLBOX_HOME` directories for offline unit and integration tests. |
| `minisign` `=0.10.0` | `xtoolbox-core`, `xtoolbox` (dev-only) | Generating real Ed25519 minisign keypairs and signed manifest fixtures in offline tests. **Never linked into the shipped `xtoolbox` binary** (which only verifies signatures via `minisign-verify`); used as a runtime dependency only inside the standalone operator/CI tool `tools/xtoolbox-release`. |

## Standalone crates

Stage 2.3 promotes the upload client into `xtoolbox-core` for `xtoolbox upload`.
The original Stage 2.2 `ASSET`-only reference crate remains outside the workspace
with its own [dependency pins](../spikes/asc-upload-spike/Cargo.toml) and tests.

> **Note (`tools/xtoolbox-release/`):** The standalone Stage 1.4 release &
> minisign signing CLI (`xtoolbox-release`) is excluded from root workspace
> `members` and is never shipped to end users. It uses `minisign` `=0.10.0` at
> runtime for operator key generation and CI manifest signing, alongside cached
> workspace crates (`xtoolbox-core`, `flate2`, `tar`, `sha2`, `serde`,
> `serde_json`, `zeroize`, and `tempfile`) pinned inside
> [tools/xtoolbox-release/Cargo.toml](../tools/xtoolbox-release/Cargo.toml).

## `apps/xtoolbox-desktop` (excluded GPUI desktop client)

Excluded from root workspace `members` so the shipped `xtoolbox` CLI binary
remains static-musl clean with zero GUI, X11, Wayland, or Vulkan linkage.
Communicates exclusively with `xtoolbox serve` over `0600 STATE/rpc.sock`.

| Crate | Pulled in by | Why |
| --- | --- | --- |
| `gpui` `=0.2.2` | `xtoolbox-desktop` | Hardware-accelerated JetBrains-Toolbox-style desktop UI (`Render` / `div` flex chrome) isolated from core CLI musl builds. |
| `serde` `=1.0.229` (`derive`) | `xtoolbox-desktop` | Typed deserialization of RPC responses and `--dry-run --json` probe output. |
| `serde_json` `=1.0.154` | `xtoolbox-desktop` | JSON payload encoding/decoding over `STATE/rpc.sock`. |
| `xtoolbox-core` (workspace path) | `xtoolbox-desktop` | Reuses typed RPC transport (`send_rpc_request`), `PolicyKit` constants, and `ToolboxPaths`. |
| `tempfile` `=3.27.0` (dev-only) | `xtoolbox-desktop` | Isolated temporary `XTOOLBOX_HOME` and `0600` UNIX socket tests. |

## `apps/xtoolbox-app` (excluded clean-slate GPUI desktop app)

Excluded from root workspace `members` so the shipped `xtoolbox` CLI binary
remains static-musl clean with zero GUI, X11, Wayland, or Vulkan linkage.
Communicates exclusively with `xtoolbox serve` over `0600 STATE/rpc.sock`.

| Crate | Pulled in by | Why |
| --- | --- | --- |
| `gpui-kit` `=1.0.0` | `xtoolbox-app` | Hardware-accelerated GPUI runtime and component kit (`Root`, `Theme`, `Switch`, `Sheet`, `Notification`, `Icon`) isolated from core CLI musl builds. |
| `serde` `=1.0.229` (`derive`) | `xtoolbox-app` | Typed serialization for `<CONFIG>/desktop.toml` preferences and RPC payloads. |
| `serde_json` `=1.0.154` | `xtoolbox-app` | JSON encoding/decoding for `STATE/rpc.sock` RPC calls and `--dry-run --json` output. |
| `toml` `=1.1.2` | `xtoolbox-app` | Reading and atomically writing `<CONFIG>/desktop.toml` preferences. |
| `xtoolbox-core` (workspace path) | `xtoolbox-app` | Shared RPC transport (`send_rpc_request`), `ToolboxPaths`, shim installation, and `config.toml` persistence. |
| `tempfile` `=3.27.0` (dev-only) | `xtoolbox-app` | Isolated temporary `XTOOLBOX_HOME` and `0600` UNIX socket tests. |

## `apps/xtoolbox-apple-auth` (excluded cross-platform Apple WebView sign-in helper)

Excluded from root workspace `members` (`apps/*`) and isolated as a separate
subprocess binary so neither the `xtoolbox` CLI nor `apps/xtoolbox-app` links
GTK or `WebKit`. Linux uses ephemeral `WebKitGTK` (`webkit2gtk-4.0`), and macOS
uses Apple's native Safari `WKWebView` (`WebKit.framework` + `AppKit` via
`macos/AppleAuthWebView.swift`, requiring zero extra Rust crates), keeping GPUI's
event loop and static-musl CLI builds clean.

| Crate | Pulled in by | Why |
| --- | --- | --- |
| `webkit2gtk` `=0.18.2` (`v2_20`, Linux-only target dep) | `xtoolbox-apple-auth` | Ephemeral WebKitGTK (`webkit2gtk-4.0`) view and `CookieManager` (`HttpOnly` cookie capture for `myacinfo` / `ADCDownloadAuth`). |
| `gtk` `=0.15.5` (Linux-only target dep) | `xtoolbox-apple-auth` | Native floating sign-in window hosting WebKitGTK on Linux. |
| `gio` `=0.15.12` (Linux-only target dep) | `xtoolbox-apple-auth` | `Cancellable` handle for async `WebKitCookieManager` queries. |
| `glib` `=0.15.12` (Linux-only target dep) | `xtoolbox-apple-auth` | Main-loop timeout and callback integration for GTK / WebKitGTK. |
| `soup2` `=0.2.0` (Linux-only target dep) | `xtoolbox-apple-auth` | Reading `SoupCookie` names and values from `WebKitCookieManager` (`webkit2gtk-4.0` / `libsoup-2.4`). |
| `serde` `=1.0.229` (`derive`) | `xtoolbox-apple-auth` | Non-secret JSON result serialization. |
| `serde_json` `=1.0.154` | `xtoolbox-apple-auth` | Machine-readable stdout handoff to `apps/xtoolbox-app`. |
| `xtoolbox-core` (workspace path) | `xtoolbox-apple-auth` | Shared `AppleSessionCookies`, `SecretString`, `OsKeyring`, `persist_session_if_supported`, and `fetch_xcode_catalog_with_session`. |
