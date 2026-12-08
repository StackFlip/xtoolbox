# xtoolbox style

Adapted from [TigerStyle](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md)
via StackFlip's `Voyager7` style guide on 2026-12-02 for a single-binary Rust
toolchain manager and App Store Connect uploader. Where a TigerBeetle rule is
changed, the change and its reason are stated. Tools enforce what they can; the
rest is review.

## Priorities

Safety, then performance, then developer experience. A change that improves the
third at the cost of the first two is rejected. Readability is a means to safety,
not a goal on its own.

## Simplicity and debt

- Spend design time before code. The simple design is usually the last revision; be
  willing to throw a draft away.
- No known showstoppers ship: no unbounded loop, no unbounded download or archive
  extraction, no non-atomic state write "for now". Missing features are fine;
  shipped features meet the goals.
- Do the work once. A "fix later" comment is a defect.

## Control flow

- Simple, explicit control flow. No recursion. No clever iterator chains where a
  loop with a bound reads better.
- Every loop, retry sequence, and poll cycle has a fixed upper bound. A long-lived
  loop (such as `xtoolbox serve` RPC handling post-v1) states its per-iteration
  invariants with assertions and does bounded work per iteration.
- Split compound conditions into nested branches. Consider whether every `if` needs
  an `else`, and state invariants positively (`if index < count`).
- Push `if`s up and loops down: the parent holds control flow and state, helpers
  compute without applying side effects.
- Functions run to completion. No function leaves half-written files or partial
  activations behind on error.

## Limits

Everything that can grow has a cap, and the cap is named. Manifest file size,
config file size, download size (pinned in the Manifest), archive entry count,
archive path depth, uncompressed extraction size, ZIP/IPA metadata size, HTTP
connect/read timeouts, retry attempts, chunk upload concurrency, TestFlight poll
iterations, and bypass list length. Caps come from config with a safe default or
from a constant with a comment saying why that number.

## Assertions

- Assertions catch programmer errors and broken internal invariants. They stay on
  in release builds.
- Assert arguments, return values, preconditions, postconditions, and invariants.
  Aim for two per function on average.
- One condition per assertion: `assert!(a); assert!(b);` not `assert!(a && b)`.
  Implications read `if a { assert!(b); }`.
- Assert the same property on two paths: when writing a Manifest or index record
  and when reading it back; when hashing a streamed download and when verifying
  the staged file before Activation.
- Assert the negative space too. Tests feed malformed manifests, truncated archives,
  path-traversal entries, bad signatures, and missing environment variables.
- A true but surprising assertion may replace a comment.

**Change from TigerStyle:** Rust `debug_assert!` is not used except in a measured
hot loop where the release assertion is shown to cost, with a comment giving the
measurement.

## Memory and I/O

Stream large artifacts—`Xcode.xip`, iOS simulator runtime DMGs, AppImages, Swift
tarballs, and `.ipa` archives—through fixed-size reusable I/O buffers. Never read
an artifact, download, or upload payload wholly into memory. Bounded in-memory
allocations are allowed for small structured metadata (Manifests, `config.toml`,
`index.json`, `Info.plist`, API JSON responses), each guarded by an explicit byte
cap before reading.

**Change from TigerStyle:** "static at startup" became "bounded metadata + fixed-
buffer streaming", because a CLI tool handles variable paths, HTTP payloads, and
multi-gigabyte archives whose sizes are known only at invocation time.

## Errors

- Every error is handled. `unwrap`, `expect`, and `panic!` are denied outside tests.
- An error from the OS, network, remote API, archive, or child process is a normal
  event, not a programmer error: a 404 download, a hash mismatch, an expired
  `myacinfo` cookie, a full disk, a missing FUSE device. These are handled,
  surfaced with actionable context, and never asserted.
- Slice indexing without a prior bounds check is denied; use `.get(...)` or assert
  the bound first.
- Stdout belongs to wrapped tools (in Shims) and machine-readable `--json` output.
  Diagnostics, progress, and update notices go to stderr.

## Types and arithmetic

- Stored and wire data uses explicitly sized integers (`u16`, `u32`, `u64`, `i64`).
  `usize` appears only at the indexing boundary.
  **Change from TigerStyle:** Rust requires `usize` for indexing, so the rule is
  narrowed rather than dropped.
- Index, count, and size are different things. Add one to turn an index into a
  count; multiply by the unit to turn a count into a size. Name them so the reader
  can tell (`chunk_index`, `chunk_count`, `size_bytes`).
- Use checked or saturating arithmetic (`checked_add`, `checked_mul`, `saturating_sub`)
  for byte offsets, file sizes, and disk-space budgets. Never rely on wrapping or
  overflow panics; `[profile.release]` also keeps `overflow-checks = true` as a
  defense-in-depth safety net.
- Make rounding explicit: `div_ceil`, `div_floor`, or a named helper.

## Functions

- At most 70 lines (enforced by Clippy). Few parameters, a simple return type.
  Prefer `()` over `bool` over `u32` over `Option` over `Result` when the simpler
  one is honest.
- Pure parsing, validation, and path-resolution functions take explicit inputs
  rather than reading process globals (`std::env`) directly, so every edge case is
  unit-testable without mutating global state.
- Declare variables in the smallest scope. Compute a value where it is used.
- No duplicate state. One owner per fact; derive, do not copy.

## Security and filesystem integrity

- Verify minisign signatures before trusting any Manifest, and verify streaming
  SHA-256 hashes and exact byte sizes before activating any Component.
- Validate archive entries before extraction: reject absolute paths, `..` traversal
  segments, and symlinks escaping the staging root.
- Write durable state files (`active.json`, `previous.json`, `index.json`,
  `config.toml`, `setup.json`) atomically: write sibling temporary file, flush and
  `sync_all`, then atomic rename.
- Never log, print, or serialize secrets (Apple passwords, 2FA codes, `myacinfo` /
  `itctx` / `ADCDownloadAuth` cookies, `.p8` PEM keys, presigned upload URLs or
  authorization headers).
- Never host, redistribute, or modify Apple Artifacts; direct downloads from
  Apple's official CDN occur only with the user's own authenticated session
  (ADR-002).

## Naming

- `snake_case` for functions, variables, modules, and files. Types `CamelCase`.
  Acronyms keep their standard capitalization in types (`AscKey` or `Sha256Digest`
  per Rust/Clippy `doc_markdown` and `upper_case_acronyms` conventions; external
  protocol names follow the upstream spelling in comments and wire strings).
- No abbreviations except conventional loop indices.
- Units and qualifiers last, most significant first: `timeout_ms_max`,
  `manifest_bytes_max`, `chunk_bytes_size`.
- Related names have equal length where possible: `source`/`target`.
- Helpers are prefixed with their caller's name when private to one workflow.
- Nouns over adjectives. Long flags in scripts (`--force`).
- Use the vocabulary in [GLOSSARY.md](../GLOSSARY.md); the words under _Avoid_ do
  not appear in code.

## Comments and commits

- Comments say why, in full sentences with a period. End-of-line comments may be
  phrases.
- Commit messages are for readers and stand alone; one logical change per commit.
- Every `unsafe` block has a `// SAFETY:` comment stating the invariant that makes
  it sound.

## Formatting and lints

Enforced by tools (run locally via `just check`), failing the build:

- Rust toolchain pinned in `rust-toolchain.toml` (`1.100.1`, `rust-version = "1.100"`),
  with `[profile.dev]` (`panic = "abort"`, `debug = "line-tables-only"`) and
  `[profile.release]` (`panic = "abort"`, `overflow-checks = true`, `lto = true`,
  `codegen-units = 1`, `strip = true`).
- `rustfmt` with `max_width = 100`, four-space indentation.
- `clippy::pedantic`, `clippy::nursery`, `clippy::cargo`, and strict restriction lints
  with warnings denied, including `clippy::unwrap_used`, `clippy::expect_used`,
  `clippy::panic`, `clippy::unreachable`, `clippy::indexing_slicing`,
  `clippy::let_underscore_must_use`, `clippy::str_to_string`, and
  `clippy::disallowed_methods` (banning ambient `std::env::*`, `temp_dir`,
  `current_dir`, `home_dir`, and `std::process::abort` outside explicit boundary seams).
- `clippy.toml` structural bounds: `too-many-lines-threshold = 70`,
  `excessive-nesting-threshold = 5`, `stack-size-threshold = 131072`,
  `max-include-file-size = 65536`, `avoid-breaking-exported-api = false`, and
  `check-inconsistent-struct-field-initializers = true`. Standalone crates
  (`tools/xtoolbox-release` and `spikes/asc-upload-spike`) mirror the root `[lints]`
  and load the root `clippy.toml` via `CLIPPY_CONF_DIR=../..`.
- `#[allow(...)]` is denied (`clippy::allow_attributes = "deny"` and CI grep guard).
  Genuine boundary exceptions (such as capturing `std::env::args` in `main` or
  `EnvSnapshot::from_process`) use self-expiring `#[expect(..., reason = "...")]`
  with a concrete justification.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items` enforces
  clean intra-doc links and rustdoc warnings across public and private items.
- `#![forbid(unsafe_code)]` in every crate. If a future platform crate needs an OS
  syscall wrapper (for example `flock` or `exec` without a safe wrapper crate),
  allowing `unsafe` requires an explicit ADR naming the crate and bounding its
  surface.

## Dependencies and scripts

- Dependencies are an allowlist with a reason per entry:
  [dependencies.md](dependencies.md).
  **Change from TigerStyle:** zero dependencies is not practical once TLS/HTTP,
  minisign, SHA-256, ECDSA P-256, and archive extraction enter in Stages 1–2; the
  allowlist keeps the intent and rejects bloated transitive trees.
- New repo tooling is a Rust CLI (`tools/` or `cargo xtask`), not ad-hoc shell
  scripts. Only two minimal POSIX shell scripts are permitted:
  - `install.sh`: the sole shipped user-facing bootstrap script.
  - `scripts/build-release.sh`: a thin CI and local release build helper that
    invokes `cargo build --release --locked`, runs static-linkage and version
    checks, and delegates deterministic `.tar.gz` packaging and verification to
    `tools/xtoolbox-release`.

## Testing

- Write tests before the code they test.
- Unit tests cover pure logic and negative space (malformed input, boundary values,
  overflows, traversal attempts).
- Integration tests run against isolated temporary `XTOOLBOX_HOME` directories and
  never read or modify the developer's home directory.
- `simctl` parity tests assert exact agreement against recorded real macOS
  `xcrun simctl` fixtures.
