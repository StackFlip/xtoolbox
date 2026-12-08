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

# Check standalone App Store Connect upload spike offline
spike-check:
    cd spikes/asc-upload-spike && cargo fmt --check
    cd spikes/asc-upload-spike && cargo check --all-targets --offline
    cd spikes/asc-upload-spike && CLIPPY_CONF_DIR=../.. cargo clippy --all-targets --offline -- -D warnings
    cd spikes/asc-upload-spike && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --offline
    cd spikes/asc-upload-spike && cargo test --offline

# Verify POSIX shell scripts and lint-suppression hygiene
scripts-check:
    sh -n install.sh
    sh -n scripts/build-release.sh
    ! grep -rn '#\[allow(' crates/ spikes/asc-upload-spike/src/ tools/xtoolbox-release/src/

# Run full offline verification suite
check: rust-check tools-check spike-check scripts-check
