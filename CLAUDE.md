# xtoolbox: agent operating rules

`xtoolbox` (`xtoolbox.dev`) is StackFlip's single-binary Rust manager for Linux iOS
development (with macOS passthrough). It owns `xtool`, the Swift toolchain, the
content-addressed Apple Artifact Store, native App Store Connect uploads, its own
updates and rollback, and—once Stage 3 unlocks—`xsim` orchestration behind Apple's
`simctl` interface.

## Read first

1. [README.md](README.md): product goal, workspace layout, and staged roadmap.
2. [GLOSSARY.md](GLOSSARY.md): canonical terms and banned synonyms (`Avoid`).
3. [docs/STYLE.md](docs/STYLE.md): TigerStyle engineering rules enforced by tools and review.
4. [docs/adr/README.md](docs/adr/README.md): Architecture Decision Records (`0001`–`0003`).
5. [docs/dependencies.md](docs/dependencies.md): dependency allowlist; every new crate needs a row.

## Hard rules

1. **Hard Boundary with `xsim-linux`.** Never couple `xtoolbox` code, tests, scripts,
   or config to `xsim-linux` containers, Darling prefixes, or the `/mnt/DATA` SMR disk.
   Only three seams are reserved before Stage 3:
   - The `simctl` shim interface (`argv[0] = simctl` and `xtoolbox simctl`).
   - The environment contract: `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`, `XSIM_STATE_DIR`.
   - A hidden `"status": "preview"` `xsim` slot in the manifest schema.
   Do not implement Linux `xsim` runtime orchestration or container checks until
   `xsim` Metal Step 2+ locks the refreshed release contract (ADR-001).
2. **Never push.** This repository stays local and private until the owner pushes.
   Never run `git push`, create remote branches, or publish artifacts without an
   explicit request from the owner.
3. **Never host, redistribute, or modify Apple files.** `xtoolbox` never hosts
   or mirrors `Xcode.xip` or iOS simulator runtime DMGs and never patches,
   re-signs, or mutates Apple artifacts. In Stage 2.1+, user-authenticated
   direct downloads from Apple's official CDN (`download.developer.apple.com` /
   `updates.cdn-apple.com`, `xcodes` model) are permitted alongside manual
   `xtoolbox apple import` (ADR-002).
4. **Never invent custom simulator interfaces.** Apple's `xcrun simctl` is the CLI
   specification (ADR-001). Match real macOS inputs, flags, exit codes, and JSON
   outputs recorded as fixtures.
5. **Respect TigerStyle and lints.** Do not weaken `[workspace.lints]`, `clippy.toml`,
   `#![forbid(unsafe_code)]`, or `docs/STYLE.md`. Write tests before implementation,
   including negative-space tests. Never add `unwrap()`, `expect()`, `panic!()`,
   `#[allow(...)]`, or unchecked slice indexing in production code; use
   `#[expect(..., reason = "...")]` only at genuine process-boundary seams.
6. **Protect credentials and secrets.** Never log, print in `--json`, or commit Apple
   passwords, 2FA codes, `myacinfo` / `itctx` / `ADCDownloadAuth` cookies, `.p8`
   private keys, or presigned upload URLs/headers.
7. **Keep stdout clean.** In shim invocations, stdout belongs exclusively to the
   wrapped tool; `xtoolbox` diagnostics go to stderr. In `--json` commands, stdout
   emits only valid JSON.
8. **Scope discipline.** Keep work scoped to the active stage (one ADR or PR at a
   time). Do not jump ahead into unapproved stages or speculative features.

## Verification

Run the unified verification recipe before committing (runs formatting, check,
Clippy with root `clippy.toml`, tests, private-item rustdoc, POSIX script checks,
and the `#[allow(` guard across the workspace, `tools/xtoolbox-release`, and
`spikes/asc-upload-spike`):

```bash
just check
```

Equivalent workspace-level checks:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
```

Keep tests offline and deterministic using isolated temporary `XTOOLBOX_HOME`
directories; never touch the user's real `~/.local/share/xtoolbox`, `~/.config/xtool`,
or `~/.swiftpm` in automated tests.

## Commits

- Commit cleanly on `main` with one logical change per commit. Never push.
- Write standalone commit messages explaining *what* changed and *why*.
- AI attribution is mandatory on every AI-created commit. End the message with one
  `Co-Authored-By: <Provider> <Exact Model> <attribution-email>` trailer for the
  model making the commit and each contributing subagent model, e.g.:

```text
Co-Authored-By: Google gemini-4-neon <noreply@google.com>
```
