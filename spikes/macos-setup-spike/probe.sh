#!/bin/sh
# Read-only empirical probe for macOS auto-setup verification (ADR-0006).
# Never logs credentials, never prompts for passwords, and avoids calling
# /usr/bin/xcrun before a full Xcode.app is found (to avoid GUI CLT prompts).
set -eu

out_file=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --out)
            shift
            [ "$#" -gt 0 ] || {
                printf 'probe.sh: --out requires a path\n' >&2
                exit 2
            }
            out_file="$1"
            ;;
        -h|--help)
            printf 'usage: probe.sh [--out <path>]\n'
            exit 0
            ;;
        *)
            printf 'probe.sh: unknown option %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

emit_report() {
    os_name=$(uname -s)
    raw_arch=$(uname -m)
    euid_val=$(id -u)
    printf 'os=%s\n' "${os_name}"
    printf 'uname_m=%s\n' "${raw_arch}"
    printf 'uid=%s\n' "${euid_val}"
    if [ "${os_name}" = "Darwin" ]; then
        prod_ver=$(/usr/bin/sw_vers -productVersion 2>/dev/null || printf 'unknown')
        build_ver=$(/usr/bin/sw_vers -buildVersion 2>/dev/null || printf 'unknown')
        arm64_cap=$(/usr/sbin/sysctl -in hw.optional.arm64 2>/dev/null || printf '0')
        rosetta_flag=$(/usr/sbin/sysctl -in sysctl.proc_translated 2>/dev/null || printf '0')
        printf 'macos_version=%s\n' "${prod_ver}"
        printf 'macos_build=%s\n' "${build_ver}"
        printf 'hw_optional_arm64=%s\n' "${arm64_cap}"
        printf 'proc_translated=%s\n' "${rosetta_flag}"

        dev_dir=$(/usr/bin/xcode-select -p 2>/dev/null || printf 'unset')
        printf 'xcode_select_p=%s\n' "${dev_dir}"

        found_xcode=0
        for candidate in /Applications/Xcode*.app "$HOME"/Applications/Xcode*.app; do
            if [ -d "${candidate}" ]; then
                found_xcode=1
                ver_plist="${candidate}/Contents/version.plist"
                info_plist="${candidate}/Contents/Info.plist"
                short_ver=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "${info_plist}" 2>/dev/null || printf 'unknown')
                build_id=$(/usr/libexec/PlistBuddy -c 'Print :ProductBuildVersion' "${ver_plist}" 2>/dev/null || printf 'unknown')
                min_os=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "${info_plist}" 2>/dev/null || printf 'unknown')
                printf 'installed_xcode=%s|ver=%s|build=%s|min_macos=%s\n' "${candidate}" "${short_ver}" "${build_id}" "${min_os}"
            fi
        done
        if [ "${found_xcode}" = "0" ]; then
            printf 'installed_xcode=none\n'
        fi

        if [ -f "${HOME}/Library/Keychains/login.keychain-db" ]; then
            if /usr/bin/security show-keychain-info "${HOME}/Library/Keychains/login.keychain-db" >/dev/null 2>&1; then
                printf 'keychain_status=unlocked\n'
            else
                kc_rc=$?
                printf 'keychain_status=locked_or_error(rc=%s)\n' "${kc_rc}"
            fi
        else
            printf 'keychain_status=missing\n'
        fi

        if sudo -n true >/dev/null 2>&1; then
            printf 'sudo_noninteractive=true\n'
        else
            printf 'sudo_noninteractive=false\n'
        fi

        if [ -x /usr/bin/xip ]; then
            printf 'xip_tool=/usr/bin/xip\n'
        fi
    fi

    printf 'disk_free_kib:\n'
    df -Pk / "${HOME}" 2>/dev/null || true
}

if [ -n "${out_file}" ]; then
    emit_report > "${out_file}"
else
    emit_report
fi
