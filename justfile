# Reuse dependencies across the five Cargo roots while keeping final outputs separate.
target_dir := env("CARGO_TARGET_DIR", env("CARGO_BUILD_TARGET_DIR", justfile_directory() / "target"))
export CARGO_BUILD_BUILD_DIR := env("CARGO_BUILD_BUILD_DIR", target_dir)

# Print the list of available tasks
default:
    just --list

# Check Rust workspace formatting, lints, docs, and tests offline
rust-check:
    cargo fmt --check
    cargo check --workspace --all-targets --offline
    cargo clippy --workspace --all-targets --offline -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --offline
    cargo test --workspace --offline

# Check standalone release tool crate offline
tools-check:
    cd tools/xtoolbox-release && cargo fmt --check
    cd tools/xtoolbox-release && cargo check --all-targets --offline
    cd tools/xtoolbox-release && CLIPPY_CONF_DIR=../.. cargo clippy --all-targets --offline -- -D warnings
    cd tools/xtoolbox-release && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --offline
    cd tools/xtoolbox-release && cargo test --offline
    cd tools/xtoolbox-release && cargo run --offline -- compat-check --file ../../crates/xtoolbox-core/data/compatibility.json --require-embedded-match --json >/dev/null

# Check standalone App Store Connect upload spike offline
spike-check:
    cd spikes/asc-upload-spike && cargo fmt --check
    cd spikes/asc-upload-spike && cargo check --all-targets --offline
    cd spikes/asc-upload-spike && CLIPPY_CONF_DIR=../.. cargo clippy --all-targets --offline -- -D warnings
    cd spikes/asc-upload-spike && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --offline
    cd spikes/asc-upload-spike && cargo test --offline

# Run desktop logic tests without compiling GPUI or linking the window system
[positional-arguments]
app-logic-test *args:
    cd apps/xtoolbox-app && cargo test --offline --locked --lib --no-default-features "$@"

# Check standalone gpui-kit desktop app offline
app-check:
    cd apps/xtoolbox-app && cargo fmt --check
    cd apps/xtoolbox-app && cargo check --all-targets --offline
    cd apps/xtoolbox-app && CLIPPY_CONF_DIR=../.. cargo clippy --all-targets --offline -- -D warnings
    cd apps/xtoolbox-app && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --offline
    cd apps/xtoolbox-app && cargo test --offline

# Check standalone Apple WebView sign-in helper offline
apple-auth-check:
    cd apps/xtoolbox-apple-auth && cargo fmt --check
    cd apps/xtoolbox-apple-auth && cargo check --all-targets --offline
    cd apps/xtoolbox-apple-auth && CLIPPY_CONF_DIR=../.. cargo clippy --all-targets --offline -- -D warnings
    cd apps/xtoolbox-apple-auth && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --offline
    cd apps/xtoolbox-apple-auth && cargo test --offline

# Check setup-xsim GitHub Action tests offline
actions-check:
    node --test actions/setup-xsim/scripts/setup-xsim.test.mjs actions/setup-xsim/scripts/boot-check.test.mjs

# Check Cloudflare Worker and R2 publisher tests offline
worker-check:
    node --test infra/cloudflare-worker/test/*.test.mjs

# Verify the changelog, POSIX shell scripts and lint-suppression hygiene
scripts-check:
    python3 -B scripts/release_notes.py
    python3 -B scripts/test_release_notes.py
    sh -n install.sh
    sh -n scripts/build-release.sh
    sh -n scripts/build-desktop-release.sh
    sh -n spikes/macos-setup-spike/probe.sh
    ! grep -rn '#\[allow(' crates/ apps/xtoolbox-app/src/ apps/xtoolbox-apple-auth/src/ spikes/asc-upload-spike/src/ tools/xtoolbox-release/src/

# Print the GitHub release notes that a version would get
release-notes version:
    python3 -B scripts/release_notes.py {{version}}

# Run full offline verification suite
check: rust-check tools-check spike-check app-check apple-auth-check actions-check worker-check scripts-check
