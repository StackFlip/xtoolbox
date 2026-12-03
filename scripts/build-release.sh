#!/bin/sh
set -eu

# Reproducible release build & tarball packaging script for xtoolbox (ADR-002).
# Builds the `xtoolbox` binary, verifies static linkage for Linux musl targets,
# packages a deterministic `.tar.gz` via `tools/xtoolbox-release`, and updates
# `<out-dir>/SHA256SUMS`. Never attempts network toolchain installs.

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd)

TARGET=""
OUT_DIR="dist"
SKIP_STATIC_CHECK=0

usage() {
    cat >&2 <<'EOF'
Usage: scripts/build-release.sh [--target <triple>] [--out-dir <dir>] [--skip-static-check]

Options:
  --target <triple>      Rust target triple (e.g. x86_64-unknown-linux-musl,
                         aarch64-unknown-linux-musl, x86_64-apple-darwin,
                         aarch64-apple-darwin). Defaults to host target.
  --out-dir <dir>        Output directory for tarballs and SHA256SUMS (default: dist).
  --skip-static-check    Skip static linkage verification on *-unknown-linux-musl targets.
  -h, --help             Show this help message.
EOF
}

die() {
    printf 'build-release.sh: %s\n' "$1" >&2
    exit 1
}

detect_host_target() {
    if command -v rustc >/dev/null 2>&1; then
        host=$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2; exit}')
        if [ -n "${host}" ]; then
            printf '%s' "${host}"
            return 0
        fi
    fi
    raw_os=$(uname -s)
    raw_arch=$(uname -m)
    case "${raw_os}:${raw_arch}" in
        Linux:x86_64|Linux:amd64) printf 'x86_64-unknown-linux-gnu' ;;
        Linux:aarch64|Linux:arm64) printf 'aarch64-unknown-linux-gnu' ;;
        Darwin:x86_64|Darwin:amd64) printf 'x86_64-apple-darwin' ;;
        Darwin:aarch64|Darwin:arm64) printf 'aarch64-apple-darwin' ;;
        *) die "unable to determine host target for ${raw_os}/${raw_arch}" ;;
    esac
}

map_target_to_asset_key() {
    case "$1" in
        x86_64-unknown-linux-musl|x86_64-unknown-linux-gnu) printf 'linux-x86_64' ;;
        aarch64-unknown-linux-musl|aarch64-unknown-linux-gnu) printf 'linux-aarch64' ;;
        x86_64-apple-darwin) printf 'macos-x86_64' ;;
        aarch64-apple-darwin) printf 'macos-aarch64' ;;
        *) die "unsupported release target triple '$1'" ;;
    esac
}

check_target_installed() {
    triple="$1"
    if command -v rustup >/dev/null 2>&1; then
        if ! rustup target list --installed 2>/dev/null | grep -Fx -- "${triple}" >/dev/null 2>&1; then
            die "Rust target '${triple}' is not installed locally (install manually via: rustup target add ${triple})"
        fi
    fi
}

verify_static_musl_binary() {
    bin="$1"
    checked=0
    if command -v file >/dev/null 2>&1; then
        file_out=$(file "${bin}" 2>/dev/null || true)
        case "${file_out}" in
            *"dynamically linked"*|*"interpreter "*)
                die "expected static musl binary, but 'file' reported dynamic linkage: ${file_out}"
                ;;
            *"statically linked"*|*"static-pie linked"*)
                checked=1
                ;;
            *)
                die "could not confirm static linkage from 'file' output: ${file_out}"
                ;;
        esac
    fi
    if command -v ldd >/dev/null 2>&1; then
        ldd_out=$(ldd "${bin}" 2>&1 || true)
        case "${ldd_out}" in
            *"not a dynamic executable"*|*"statically linked"*)
                checked=1
                ;;
            *".so"*)
                die "expected static musl binary, but 'ldd' reported shared libraries: ${ldd_out}"
                ;;
        esac
    fi
    if [ "${checked}" -eq 0 ]; then
        die "cannot verify static linkage: neither 'file' nor 'ldd' is installed (pass --skip-static-check to override)"
    fi
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file}" | awk '{print $1}' | tr 'A-Z' 'a-z'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file}" | awk '{print $1}' | tr 'A-Z' 'a-z'
    else
        die "neither sha256sum nor shasum is installed"
    fi
}

update_sha256sums() {
    out_dir="$1"
    archive_name="$2"
    digest="$3"
    sums_path="${out_dir}/SHA256SUMS"
    tmp_path="${out_dir}/.SHA256SUMS.tmp.$$"

    rm -f "${tmp_path}"
    if [ -f "${sums_path}" ] && [ ! -L "${sums_path}" ]; then
        awk -v target="${archive_name}" 'NF >= 2 && $2 != target { print }' "${sums_path}" > "${tmp_path}"
    else
        : > "${tmp_path}"
    fi
    printf '%s  %s\n' "${digest}" "${archive_name}" >> "${tmp_path}"
    LC_ALL=C sort -k2,2 "${tmp_path}" > "${tmp_path}.sorted"
    mv -f "${tmp_path}.sorted" "${sums_path}"
    rm -f "${tmp_path}"
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --target)
                [ "$#" -ge 2 ] || die "--target requires a value"
                TARGET="$2"
                shift 2
                ;;
            --out-dir)
                [ "$#" -ge 2 ] || die "--out-dir requires a value"
                OUT_DIR="$2"
                shift 2
                ;;
            --skip-static-check)
                SKIP_STATIC_CHECK=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument '$1'"
                ;;
        esac
    done
}

main() {
    parse_args "$@"

    explicit_target=0
    if [ -n "${TARGET}" ]; then
        explicit_target=1
        check_target_installed "${TARGET}"
    else
        TARGET=$(detect_host_target)
    fi

    asset_key=$(map_target_to_asset_key "${TARGET}")
    archive_name="xtoolbox-${asset_key}.tar.gz"
    mkdir -p "${OUT_DIR}"
    abs_out_dir=$(CDPATH='' cd -- "${OUT_DIR}" && pwd)
    tarball_path="${abs_out_dir}/${archive_name}"

    export CARGO_INCREMENTAL=0
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"

    if [ "${explicit_target}" -eq 1 ]; then
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --locked --bin xtoolbox --target "${TARGET}"
        bin_path="${REPO_ROOT}/target/${TARGET}/release/xtoolbox"
    else
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --locked --bin xtoolbox
        bin_path="${REPO_ROOT}/target/release/xtoolbox"
    fi

    [ -f "${bin_path}" ] || die "expected built binary at '${bin_path}'"

    case "${TARGET}" in
        *-unknown-linux-musl)
            if [ "${SKIP_STATIC_CHECK}" -eq 0 ]; then
                verify_static_musl_binary "${bin_path}"
            fi
            ;;
    esac

    cargo run --manifest-path "${REPO_ROOT}/tools/xtoolbox-release/Cargo.toml" --locked --quiet -- \
        package-tarball --bin "${bin_path}" --out "${tarball_path}"

    digest=$(compute_sha256 "${tarball_path}")
    update_sha256sums "${abs_out_dir}" "${archive_name}" "${digest}"

    printf 'Built and packaged %s (%s)\n' "${tarball_path}" "${digest}" >&2
}

main "$@"
