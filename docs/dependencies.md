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
| `flate2` `=1.1.11` (`rust_backend`, no default features) | `xtoolbox-core` | Pure-Rust gzip decompression (`miniz_oxide`) for `.tar.gz` component archives. |
| `tar` `=0.4.46` (no default features) | `xtoolbox-core` | Pure-Rust tar extraction with bounded path-traversal and symlink-escape validation. |

File locks (`STATE/locks/<component>.lock`) and Unix `exec` use Rust's standard
library (`std::fs::File::lock`, `std::os::unix::process::CommandExt::exec`) with
zero external crates and zero `unsafe`.

## Build and test only

| Crate | Pulled in by | Why |
| --- | --- | --- |
| `tempfile` `=3.27.0` | `xtoolbox-core`, `xtoolbox` | Isolated temporary `XTOOLBOX_HOME` directories for offline unit and integration tests. |
| `minisign` `=0.10.0` | `xtoolbox-core`, `xtoolbox` | Generating real Ed25519 minisign keypairs and signed manifest fixtures in offline tests; never linked into shipped binaries. |

## Planned candidates (not yet added)

These are expected in Stage 2 and will be evaluated and pinned individually when
Stage 2 begins:

- **Stage 2 (Apple store & `xtoolbox upload`):** ZIP/plist inspection (`zip`,
  `plist`), ECDSA P-256 JWT signing (`p256`, `pkcs8`, `base64`), MD5 (`md-5` if
  required by Apple's `sourceFileChecksums`), secret zeroization (`zeroize`), OS
  keyring integration (`keyring` or direct D-Bus Secret Service).
