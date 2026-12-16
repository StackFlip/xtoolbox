#!/bin/sh
set -eu

# Thin POSIX installer for xtoolbox (ADR-002).
# Authenticates SHA256SUMS when minisign is available or required, verifies
# the release tarball SHA-256 against it, places the versioned
# binary atomically under DATA/versions/<ver>, swaps DATA/current and
# DATA/bin/xtoolbox, and on Linux hands off to `xtoolbox setup --from-installer`
# (which enforces full minisign verification on manifest.json; skipped on macOS
# until ADR-0006 live provisioning lands).

TMP_DIR=""
STAGING_DIR=""
BACKUP_DIR=""
SWAP_TARGET_DIR=""
LINK_STAGING_DIR=""

LATEST_MAX_BYTES=1024
SUMS_MAX_BYTES=65536
SUMS_SIG_MAX_BYTES=4096
ARCHIVE_MAX_BYTES=268435456
EXTRACTED_MAX_BYTES=536870912

cleanup() {
    if [ -n "${BACKUP_DIR}" ] && [ -e "${BACKUP_DIR}" ] && [ -n "${SWAP_TARGET_DIR}" ] && [ ! -e "${SWAP_TARGET_DIR}" ]; then
        mv "${BACKUP_DIR}" "${SWAP_TARGET_DIR}" || true
    fi
    if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
        rm -rf "${TMP_DIR}"
    fi
    if [ -n "${STAGING_DIR}" ] && [ -d "${STAGING_DIR}" ]; then
        rm -rf "${STAGING_DIR}"
    fi
    if [ -n "${LINK_STAGING_DIR}" ] && [ -d "${LINK_STAGING_DIR}" ]; then
        rm -rf "${LINK_STAGING_DIR}"
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

die() {
    printf 'xtoolbox install.sh: %s\n' "$1" >&2
    exit 1
}

validate_channel() {
    case "$1" in
        stable|nightly) ;;
        *) die "invalid XTOOLBOX_CHANNEL '$1' (expected stable or nightly)" ;;
    esac
}

validate_version() {
    ver="$1"
    [ -n "${ver}" ] || die "version must not be empty"
    [ "${#ver}" -le 64 ] || die "version exceeds 64 characters"
    case "${ver}" in
        .*) die "invalid version '${ver}' (starts with '.')" ;;
        *..*) die "invalid version '${ver}' (contains '..')" ;;
    esac
    bad_chars=$(printf '%s' "${ver}" | tr -d 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-')
    [ -z "${bad_chars}" ] || die "invalid version '${ver}' (disallowed character)"
}

validate_base_url() {
    url="$1"
    case "${url}" in
        https://*) ;;
        http://127.0.0.1:*|http://localhost:*|"http://[::1]:"*) ;;
        *) die "disallowed XTOOLBOX_RELEASE_BASE_URL '${url}' (must use https:// or loopback http://)" ;;
    esac
    case "${url}" in
        *\"*|*\\*) die "invalid characters in XTOOLBOX_RELEASE_BASE_URL" ;;
    esac
}

detect_os() {
    raw_os=$(uname -s)
    case "${raw_os}" in
        Linux) printf 'linux' ;;
        Darwin) printf 'macos' ;;
        *) die "unsupported OS '${raw_os}'" ;;
    esac
}

darwin_has_arm64() {
    sysctl_bin="${XTOOLBOX_SYSCTL_BIN:-/usr/sbin/sysctl}"
    [ -x "${sysctl_bin}" ] || return 1
    [ "$("${sysctl_bin}" -in hw.optional.arm64 2>/dev/null || true)" = "1" ]
}

detect_arch() {
    raw_arch=$(uname -m)
    if [ "$(uname -s)" = "Darwin" ] && [ "${raw_arch}" = "x86_64" ] && darwin_has_arm64; then
        printf 'aarch64'
        return 0
    fi
    case "${raw_arch}" in
        x86_64|amd64) printf 'x86_64' ;;
        aarch64|arm64) printf 'aarch64' ;;
        *) die "unsupported architecture '${raw_arch}'" ;;
    esac
}

resolve_data_dir() {
    if [ "${XTOOLBOX_DATA_DIR+set}" = "set" ]; then
        [ -n "${XTOOLBOX_DATA_DIR}" ] || die "XTOOLBOX_DATA_DIR is set but empty"
        case "${XTOOLBOX_DATA_DIR}" in
            /*) printf '%s' "${XTOOLBOX_DATA_DIR%/}" ;;
            *) die "XTOOLBOX_DATA_DIR must be an absolute path" ;;
        esac
        return 0
    fi
    if [ "${XTOOLBOX_HOME+set}" = "set" ]; then
        [ -n "${XTOOLBOX_HOME}" ] || die "XTOOLBOX_HOME is set but empty"
        case "${XTOOLBOX_HOME}" in
            /*) printf '%s/data' "${XTOOLBOX_HOME%/}" ;;
            *) die "XTOOLBOX_HOME must be an absolute path" ;;
        esac
        return 0
    fi
    if [ -n "${XDG_DATA_HOME:-}" ]; then
        case "${XDG_DATA_HOME}" in
            /*)
                printf '%s/xtoolbox' "${XDG_DATA_HOME%/}"
                return 0
                ;;
        esac
    fi
    [ -n "${HOME:-}" ] || die "cannot determine data directory: HOME is unset"
    case "${HOME}" in
        /*) printf '%s/.local/share/xtoolbox' "${HOME%/}" ;;
        *) die "HOME must be an absolute path" ;;
    esac
}

fetch_file() {
    url="$1"
    dest="$2"
    max_bytes="$3"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --max-time 120 --max-filesize "${max_bytes}" -o "${dest}" "${url}" || die "download failed: ${url}"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 120 -O "${dest}" "${url}" || die "download failed: ${url}"
    else
        die "neither curl nor wget is installed"
    fi
    got_bytes=$(wc -c < "${dest}" | tr -d ' \t\r\n')
    [ "${got_bytes}" -le "${max_bytes}" ] || die "downloaded payload exceeds ${max_bytes} byte limit: ${url}"
}

refuse_symlink() {
    path="$1"
    label="$2"
    if [ -L "${path}" ]; then
        die "refusing symlink at ${label} '${path}'"
    fi
}

inspect_tar_safety() {
    archive="$1"
    max_bytes="$2"
    tar_list="${TMP_DIR}/tar.list"
    tar_verbose="${TMP_DIR}/tar.verbose"
    tar -tzf "${archive}" > "${tar_list}"
    while IFS= read -r entry; do
        case "${entry}" in
            /*) die "unsafe absolute path in '${archive}': ${entry}" ;;
            ..|../*|*/..|*/../*) die "unsafe traversal path in '${archive}': ${entry}" ;;
        esac
    done < "${tar_list}"

    tar -tvzf "${archive}" > "${tar_verbose}"
    awk -v limit="${max_bytes}" '
        NF > 0 {
            kind = substr($1, 1, 1)
            if (kind != "-" && kind != "d") {
                exit 2
            }
            if ($2 ~ /\// && $3 ~ /^[0-9]+$/) {
                sz = $3 + 0
            } else if ($5 ~ /^[0-9]+$/) {
                sz = $5 + 0
            } else {
                exit 3
            }
            total += sz
            if (total > limit) {
                exit 4
            }
        }
    ' "${tar_verbose}" || die "archive '${archive}' contains disallowed entry type or exceeds ${max_bytes} byte limit"
}

write_pointer_json() {
    dir="$1"
    filename="$2"
    ver="$3"
    refuse_symlink "${dir}/${filename}" "${filename}"
    ptr_tmp="${dir}/.${filename}.tmp.$$"
    refuse_symlink "${ptr_tmp}" "temp ${filename}"
    printf '{\n  "version": "%s"\n}\n' "${ver}" > "${ptr_tmp}"
    mv -f "${ptr_tmp}" "${dir}/${filename}"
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

extract_expected_sha256() {
    sums_file="$1"
    target_name="$2"
    awk -v target="${target_name}" '
        NF >= 2 {
            name = $2
            sub(/^\*/, "", name)
            sub(/^\.\//, "", name)
            if (name == target) {
                print $1
                exit
            }
        }
    ' "${sums_file}" | tr 'A-Z' 'a-z'
}

swap_symlink() {
    target="$1"
    link_path="$2"
    link_dir=$(dirname "${link_path}")
    link_base=$(basename "${link_path}")
    mkdir -p "${link_dir}"
    # Keep the temporary link on the destination filesystem for a single rename.
    LINK_STAGING_DIR=$(mktemp -d "${link_dir}/.${link_base}.new.XXXXXX")
    tmp_link="${LINK_STAGING_DIR}/link"
    ln -s "${target}" "${tmp_link}"
    if ! mv -T -f "${tmp_link}" "${link_path}" 2>/dev/null; then
        # BSD mv needs -h to replace a directory symlink without following it.
        if [ -d "${link_path}" ]; then
            [ -L "${link_path}" ] || die "refusing to replace directory '${link_path}'"
            mv -f -h "${tmp_link}" "${link_path}"
        else
            mv -f "${tmp_link}" "${link_path}"
        fi
    fi
    rmdir "${LINK_STAGING_DIR}"
    LINK_STAGING_DIR=""
}

main() {
    channel="${XTOOLBOX_CHANNEL:-stable}"
    validate_channel "${channel}"

    base_url="${XTOOLBOX_RELEASE_BASE_URL:-https://xtoolbox.dev/releases}"
    base_url="${base_url%/}"
    validate_base_url "${base_url}"

    data_dir=$(resolve_data_dir)
    os=$(detect_os)
    arch=$(detect_arch)
    archive_name="xtoolbox-${os}-${arch}.tar.gz"

    if [ -n "${XTOOLBOX_INSTALL_BIN_DIR:-}" ]; then
        case "${XTOOLBOX_INSTALL_BIN_DIR}" in
            /*) ;;
            *) die "XTOOLBOX_INSTALL_BIN_DIR must be an absolute path" ;;
        esac
    fi

    verify_signature=0
    if command -v minisign >/dev/null 2>&1; then
        verify_signature=1
    elif [ "${XTOOLBOX_REQUIRE_SIGNATURE:-0}" = "1" ]; then
        die "XTOOLBOX_REQUIRE_SIGNATURE=1 requires minisign on PATH"
    else
        printf '%s\n' \
            "xtoolbox install.sh: minisign unavailable, falling back to TLS + SHA-256." \
            "Install minisign and set XTOOLBOX_REQUIRE_SIGNATURE=1 to enforce signature verification." >&2
    fi

    TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/xtoolbox-install.XXXXXX")

    version="${XTOOLBOX_VERSION:-latest}"
    if [ "${version}" = "latest" ]; then
        latest_file="${TMP_DIR}/latest"
        fetch_file "${base_url}/${channel}/latest" "${latest_file}" "${LATEST_MAX_BYTES}"
        version=$(tr -d ' \t\r\n' < "${latest_file}")
    fi
    validate_version "${version}"

    sums_url="${base_url}/${version}/SHA256SUMS"
    archive_url="${base_url}/${version}/${archive_name}"
    sums_file="${TMP_DIR}/SHA256SUMS"
    archive_file="${TMP_DIR}/${archive_name}"

    fetch_file "${sums_url}" "${sums_file}" "${SUMS_MAX_BYTES}"
    if [ "${verify_signature}" = "1" ]; then
        pubkey="${XTOOLBOX_MINISIGN_PUBKEY:-RWRnWsxbtW+bAQOUz+x4G/QwZuaQHKS+QxKnklz8K40gr3lqXBZfYAaH}"
        sums_sig_file="${TMP_DIR}/SHA256SUMS.minisig"
        fetch_file "${sums_url}.minisig" "${sums_sig_file}" "${SUMS_SIG_MAX_BYTES}"
        minisign -V -q -P "${pubkey}" -m "${sums_file}" -x "${sums_sig_file}" ||
            die "signature verification failed for SHA256SUMS.minisig"
    fi
    fetch_file "${archive_url}" "${archive_file}" "${ARCHIVE_MAX_BYTES}"

    expected_sha=$(extract_expected_sha256 "${sums_file}" "${archive_name}")
    bad_hex=$(printf '%s' "${expected_sha}" | tr -d '0123456789abcdef')
    if [ "${#expected_sha}" -ne 64 ] || [ -n "${bad_hex}" ]; then
        die "missing or invalid SHA256SUMS entry for '${archive_name}'"
    fi

    actual_sha=$(compute_sha256 "${archive_file}")
    if [ "${actual_sha}" != "${expected_sha}" ]; then
        die "SHA-256 mismatch for '${archive_name}': expected ${expected_sha}, got ${actual_sha}"
    fi

    archive_bytes=$(wc -c < "${archive_file}" | tr -d ' \t\r\n')
    inspect_tar_safety "${archive_file}" "${EXTRACTED_MAX_BYTES}"

    extract_dir="${TMP_DIR}/extract"
    mkdir -p "${extract_dir}"
    tar -xzf "${archive_file}" -C "${extract_dir}"

    if [ -f "${extract_dir}/bin/xtoolbox" ] && [ ! -L "${extract_dir}/bin/xtoolbox" ]; then
        extracted_bin="${extract_dir}/bin/xtoolbox"
    elif [ -f "${extract_dir}/xtoolbox" ] && [ ! -L "${extract_dir}/xtoolbox" ]; then
        extracted_bin="${extract_dir}/xtoolbox"
    else
        die "archive '${archive_name}' does not contain bin/xtoolbox"
    fi

    versions_dir="${data_dir}/versions"
    refuse_symlink "${data_dir}" "data_dir"
    refuse_symlink "${versions_dir}" "versions_dir"
    refuse_symlink "${data_dir}/bin" "bin_dir"
    target_dir="${versions_dir}/${version}"
    refuse_symlink "${target_dir}" "version target"

    STAGING_DIR="${versions_dir}/.staging-${version}-$$"
    rm -rf "${STAGING_DIR}"
    mkdir -p "${STAGING_DIR}/bin"
    cp "${extracted_bin}" "${STAGING_DIR}/bin/xtoolbox"
    chmod 0755 "${STAGING_DIR}/bin/xtoolbox"

    now_unix=$(date -u +%s 2>/dev/null || printf '0')
    cat > "${STAGING_DIR}/.install-complete.json" <<EOF
{
  "version": "${version}",
  "sha256": "${actual_sha}",
  "bytes": ${archive_bytes},
  "source_url": "${archive_url}",
  "installed_at_unix": ${now_unix}
}
EOF

    BACKUP_DIR=""
    SWAP_TARGET_DIR="${target_dir}"
    if [ -e "${target_dir}" ]; then
        BACKUP_DIR="${versions_dir}/.old-${version}-$$"
        refuse_symlink "${BACKUP_DIR}" "backup directory"
        rm -rf "${BACKUP_DIR}"
        mv "${target_dir}" "${BACKUP_DIR}"
    fi
    if ! mv "${STAGING_DIR}" "${target_dir}"; then
        if [ -n "${BACKUP_DIR}" ] && [ -e "${BACKUP_DIR}" ]; then
            mv "${BACKUP_DIR}" "${target_dir}" || true
        fi
        die "failed to activate version directory '${target_dir}'"
    fi
    STAGING_DIR=""
    SWAP_TARGET_DIR=""
    if [ -n "${BACKUP_DIR}" ] && [ -e "${BACKUP_DIR}" ]; then
        rm -rf "${BACKUP_DIR}"
        BACKUP_DIR=""
    fi

    prev_version=""
    if [ -L "${data_dir}/current" ]; then
        current_link_target=$(readlink "${data_dir}/current" 2>/dev/null || true)
        case "${current_link_target}" in
            versions/*)
                candidate_prev="${current_link_target#versions/}"
                candidate_prev="${candidate_prev%%/*}"
                if [ -n "${candidate_prev}" ] && [ "${candidate_prev}" != "${version}" ]; then
                    validate_version "${candidate_prev}"
                    prev_version="${candidate_prev}"
                fi
                ;;
        esac
    fi

    if [ -n "${prev_version}" ]; then
        write_pointer_json "${versions_dir}" "previous.json" "${prev_version}"
    fi
    write_pointer_json "${versions_dir}" "active.json" "${version}"

    swap_symlink "versions/${version}" "${data_dir}/current"
    swap_symlink "../current/bin/xtoolbox" "${data_dir}/bin/xtoolbox"
    swap_symlink "../current/bin/xtoolbox" "${data_dir}/bin/xdev"
    swap_symlink "../current/bin/xtoolbox" "${data_dir}/bin/xsim"

    if [ -n "${XTOOLBOX_INSTALL_BIN_DIR:-}" ]; then
        swap_symlink "${data_dir}/bin/xtoolbox" "${XTOOLBOX_INSTALL_BIN_DIR%/}/xtoolbox"
        swap_symlink "${data_dir}/bin/xdev" "${XTOOLBOX_INSTALL_BIN_DIR%/}/xdev"
        swap_symlink "${data_dir}/bin/xsim" "${XTOOLBOX_INSTALL_BIN_DIR%/}/xsim"
    fi

    printf 'Installed xtoolbox %s to %s/bin/xtoolbox\n' "${version}" "${data_dir}" >&2

    if [ "${XTOOLBOX_SKIP_SETUP:-0}" != "1" ]; then
        if [ "${os}" = "macos" ]; then
            printf '%s\n' \
                "xtoolbox install.sh: skipping automatic 'xtoolbox setup' on macOS (live macOS provisioning is not yet enabled)." \
                "Run 'xtoolbox env setup', 'xtoolbox doctor', or 'xtoolbox setup --dry-run'." >&2
        else
            "${data_dir}/bin/xtoolbox" setup --from-installer
        fi
    fi
}

main "$@"
