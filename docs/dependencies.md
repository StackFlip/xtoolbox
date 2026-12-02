# Dependency allowlist

Every external crate `xtoolbox` depends on, with the reason it earned its place
([docs/STYLE.md](STYLE.md)). Adding a crate means adding a row here in the same
change. Keep the transitive tree minimal and static-musl friendly (prefer pure
Rust TLS and crypto over OpenSSL/C toolchains).

## Runtime

| Crate | Pulled in by | Why |
| --- | --- | --- |
| _(none in Stage 0)_ | — | Stage 0 uses only the Rust standard library. |

## Build and test only

| Crate | Pulled in by | Why |
| --- | --- | --- |
| _(none in Stage 0)_ | — | Stage 0 tests use only the Rust standard library. |

## Planned candidates (not yet added)

These are expected in Stages 1–2 and will be evaluated and pinned individually
when their stage begins:

- **Stage 1 (core, manifests, installers):** JSON/TOML parsing (`serde`,
  `serde_json`, `toml`), minisign verification (`minisign-verify`), SHA-256
  (`sha2`), HTTP with pure-Rust TLS (`ureq` or `reqwest` + `rustls`), archive
  unpacking (`flate2`, `tar`), Unix `exec`/`flock` (`rustix` or `libc` in one
  audited boundary).
- **Stage 2 (Apple store & `xtoolbox upload`):** ZIP/plist inspection (`zip`,
  `plist`), ECDSA P-256 JWT signing (`p256`, `pkcs8`, `base64`), MD5 (`md-5` if
  required by Apple's `sourceFileChecksums`), secret zeroization (`zeroize`), OS
  keyring integration (`keyring` or direct D-Bus Secret Service).
