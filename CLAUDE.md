# xtoolbox: agent operating rules

`xtoolbox` (`xtoolbox.dev`) is StackFlip's single-binary Rust manager for Linux iOS
development (with macOS passthrough). It owns `xtool`, the Swift toolchain, the
content-addressed Apple Artifact Store, native App Store Connect uploads, its own
updates and rollback, sibling `xdev` dispatch, and `xsim` release management and
Linux dispatch behind Apple's `simctl` interface.

## Read first

1. [README.md](README.md): product goal, workspace layout, and staged roadmap.
2. [GLOSSARY.md](GLOSSARY.md): canonical terms and banned synonyms (`Avoid`).
3. [docs/STYLE.md](docs/STYLE.md): TigerStyle engineering rules enforced by tools and review.
4. [docs/adr/README.md](docs/adr/README.md): Architecture Decision Records (`0001`-`0006`).
5. [docs/dependencies.md](docs/dependencies.md): dependency allowlist; every new crate needs a row.

## Hard rules

1. **Hard Boundary with `xsim` internals.** Never couple `xtoolbox` code, tests,
   scripts, or config to `xsim` container internals, Darling prefixes, Vulkan/GPU
   stacks, or host `/mnt/DATA` SMR disk paths. Stage 3 (ADR-004) promoted `xsim`
   to `"status": "stable"` with a digest-pinned `OciRuntimePin`, host
   `Podman`/`Docker` onboarding, and runtime DMG reference staging strictly
   across these documented interfaces:
   - The `simctl` shim and `xsim` CLI dispatch (`argv[0] = simctl`, `xtoolbox simctl`,
     `xtoolbox xsim`; macOS `xcrun simctl` passthrough).
   - The environment contract: `XSIM_APPLE_STORE`, `XSIM_RUNTIMES_DIR`,
     `XSIM_STATE_DIR`, `XSIM_CONFIG_DIR`, `XSIM_ENGINE`.
   - The signed `"status": "stable"` `xsim` manifest slot with `OciRuntimePin`
     metadata and prepared-runtime reference protection.
   Keep container execution, Darling runtime details, and graphics internals
   inside `xsim`.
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
`actions/setup-xsim` tests, and the `#[allow(` guard across the workspace,
`apps/`, `tools/xtoolbox-release`, and `spikes/asc-upload-spike`):

```bash
just check
```

While iterating, run the affected recipe (for example, `just app-check`) or
a focused test. When agents share a checkout, coordinate one full `just check`
on the final tree before committing. Concurrent copies compete for Cargo locks
and run the same tests again. On a busy host, try
`CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 just check` to limit peak CPU and RAM.
Run timing-sensitive simulator measurements separately from builds.

For desktop daemon, setup, launch and preference changes, `just app-logic-test`
runs the library tests without compiling GPUI. Append a filter such as
`just app-logic-test setup_flow::` to narrow the run. Use `just app-check`
for rendering, theme and binary changes. Keep `just check` as the final gate.

Equivalent workspace-level checks:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
```

For long commands, keep the original process handle and use its completion
notification or a bounded wait for its exit status. A fixed sleep before
reading a log delays feedback and can hide a failed command. If a log is the
only signal, bound the wait and check for failure as well as success.

Keep tests offline and deterministic using isolated temporary `XTOOLBOX_HOME`
directories; never touch the user's real `~/.local/share/xtoolbox`, `~/.config/xtool`,
or `~/.swiftpm` in automated tests.

## Commits

- Commit cleanly on `main` with one logical change per commit. Never push.
- Write standalone commit messages explaining *what* changed and *why*.
- A commit that changes something for users adds a line to the top section of
  [CHANGELOG.md](CHANGELOG.md), which becomes the GitHub release notes. Say what the
  user notices, not how it was done, on one line without wrapping or em dashes.
  Under `Breaking changes`, also say what to do. If that version already has a tag, start
  a section for the next version.
- AI attribution is mandatory on every AI-created commit. End the message with one
  `Co-Authored-By: <Provider> <Exact Model> <attribution-email>` trailer for the
  model making the commit and each contributing subagent model, e.g.:

```text
Co-Authored-By: Google gemini-4-neon <noreply@google.com>
```
