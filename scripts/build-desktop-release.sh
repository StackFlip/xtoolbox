#!/bin/sh
# The GPUI build has its own dynamic targets, archives, installers, and checksum list.
set -eu
export LC_ALL=C TZ=UTC COPYFILE_DISABLE=1
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
app="$root/apps/xtoolbox-app"
auth="$root/apps/xtoolbox-apple-auth"
target_dir=${CARGO_TARGET_DIR:-"$app/target"}
entry=dev.stackflip.xtoolbox.desktop
desktop="$root/packaging/linux/$entry"
icon_name=dev.stackflip.xtoolbox.svg
icon="$root/assets/brand/xtoolbox.svg"
icon_png="$app/assets/brand/xtoolbox-160.png"
target=
out=dist-desktop
expected=
matrix=0
tarball_only=0

die() {
    printf 'build-desktop-release.sh: %s\n' "$1" >&2
    exit 1
}

asset_key() {
    case "$1" in
        x86_64-unknown-linux-gnu) printf linux-x86_64 ;;
        aarch64-unknown-linux-gnu) printf linux-aarch64 ;;
        x86_64-apple-darwin) printf macos-x86_64 ;;
        aarch64-apple-darwin) printf macos-aarch64 ;;
        *-musl*) die "refusing musl target '$1': GPUI requires dynamic Linux GNU linkage" ;;
        *) die "unsupported desktop target '$1'" ;;
    esac
}

installer_ext_for_key() {
    case "$1" in
        linux-*) printf AppImage ;;
        macos-*) printf dmg ;;
        *) die "unsupported desktop asset key '$1'" ;;
    esac
}

appimage_arch_for_key() {
    case "$1" in
        linux-x86_64) printf x86_64 ;;
        linux-aarch64) printf aarch64 ;;
        *) die "not a Linux desktop asset key '$1'" ;;
    esac
}

# ADR-002: reject all .xip files and all non-canonical .dmg files (including symlinks/subdirs).
# Keep the case statement in a top-level helper so macOS /bin/sh (Bash 3.2) parses $(...) cleanly.
filter_non_canonical_adr002() {
    _prefix="$1"
    while IFS= read -r _entry; do
        case "$_entry" in
            "$_prefix/xtoolbox-app-macos-x86_64.dmg"|"$_prefix/xtoolbox-app-macos-aarch64.dmg")
                if [ -L "$_entry" ] || [ ! -f "$_entry" ]; then
                    printf '%s\n' "$_entry"
                fi
                ;;
            *) printf '%s\n' "$_entry" ;;
        esac
    done
}

check_out_dir_adr002() {
    _dir="$1"
    [ -d "$_dir" ] || return 0
    if [ "$_dir" = "/" ]; then
        _prefix=""
    else
        _prefix="$_dir"
    fi
    _bad=$(find "$_dir" \( -name '*.[Xx][Ii][Pp]' -o -name '*.[Dd][Mm][Gg]' \) -print | filter_non_canonical_adr002 "$_prefix")
    [ -z "$_bad" ] || die "refusing Apple artifact (.xip/.dmg) in desktop output"
}

compute_sha256_line() {
    _file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$_file"
    else
        shasum -a 256 "$_file"
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --target|--target-dir|--out-dir|--expected-version)
            case "${2:-}" in ''|-*) die "$1 requires a value" ;; esac
            case "$1" in
                --target) target=$2 ;;
                --target-dir) target_dir=$2 ;;
                --out-dir) out=$2 ;;
                --expected-version) expected=$2 ;;
            esac
            shift 2 ;;
        --dry-run-matrix) matrix=1; shift ;;
        --tarball-only) tarball_only=1; shift ;;
        -h|--help)
            cat <<'HELP'
Usage: scripts/build-desktop-release.sh [--target <triple>] [--target-dir <dir>]
       [--out-dir <dir>] [--expected-version <ver>]
       [--tarball-only] [--dry-run-matrix] [-h|--help]
Build xtoolbox-app + xtoolbox-apple-auth for the host by default and write
both the deterministic .tar.gz and platform installer (.AppImage or .dmg)
to dist-desktop alongside SHA256SUMS.
Use --tarball-only to skip .AppImage / .dmg packaging.
Use --dry-run-matrix to list supported dynamic targets and check inputs offline.
HELP
            exit 0 ;;
        *) die "unknown argument '$1'" ;;
    esac
done

# ADR-002 also applies to existing output directories during offline checks.
[ -f "$desktop" ] && [ ! -L "$desktop" ] || die "missing or symlinked $entry"
[ -f "$icon" ] && [ ! -L "$icon" ] || die "missing or symlinked $icon_name"
[ -f "$icon_png" ] && [ ! -L "$icon_png" ] || die "missing or symlinked fallback icon $icon_png"
[ ! -L "$out" ] || die "refusing symlinked output directory"
out_check=${out%/}
[ -n "$out_check" ] || out_check=/
check_out_dir_adr002 "$out_check"

if [ -n "$target" ]; then
    key=$(asset_key "$target")
fi
if [ "$matrix" -eq 1 ]; then
    for triple in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu \
                  x86_64-apple-darwin aarch64-apple-darwin; do
        key=$(asset_key "$triple")
        if [ "$tarball_only" -eq 1 ]; then
            printf 'matrix target=%s asset_key=%s artifact=xtoolbox-app-%s.tar.gz\n' \
                "$triple" "$key" "$key"
        else
            ext=$(installer_ext_for_key "$key")
            printf 'matrix target=%s asset_key=%s artifact=xtoolbox-app-%s.tar.gz installer=xtoolbox-app-%s.%s\n' \
                "$triple" "$key" "$key" "$key" "$ext"
        fi
    done
    exit 0
fi

# Resolve target and fail fast on missing packaging tools before building.
set -- --release --locked --target-dir "$target_dir"
if [ -n "$target" ]; then
    set -- "$@" --target "$target"
    target_dir="$target_dir/$target"
else
    host=$(rustc -vV | awk '/^host:/ {print $2}')
    key=$(asset_key "$host")
fi

appimagetool_bin=
if [ "$tarball_only" -eq 0 ]; then
    case "$key" in
        linux-*)
            appimagetool_bin=${APPIMAGETOOL:-}
            if [ -z "$appimagetool_bin" ]; then
                appimagetool_bin=$(command -v appimagetool 2>/dev/null || true)
            fi
            [ -n "$appimagetool_bin" ] && [ -x "$appimagetool_bin" ] ||
                die "missing appimagetool (set APPIMAGETOOL=/path/to/appimagetool, install appimagetool, or pass --tarball-only)"
            ;;
        macos-*)
            command -v hdiutil >/dev/null 2>&1 ||
                die "missing macOS hdiutil for .dmg packaging (or pass --tarball-only)"
            command -v iconutil >/dev/null 2>&1 ||
                die "missing macOS iconutil for .icns generation (or pass --tarball-only)"
            if ! command -v rsvg-convert >/dev/null 2>&1 && ! command -v sips >/dev/null 2>&1; then
                die "missing rsvg-convert or sips for macOS icon conversion (or pass --tarball-only)"
            fi
            ;;
    esac
fi

export CARGO_INCREMENTAL=0 SOURCE_DATE_EPOCH=0
cargo build --manifest-path "$app/Cargo.toml" --bin xtoolbox-app "$@"
cargo build --manifest-path "$auth/Cargo.toml" --bin xtoolbox-apple-auth "$@"
binary="$target_dir/release/xtoolbox-app"
helper="$target_dir/release/xtoolbox-apple-auth"
[ -f "$helper" ] && [ -x "$helper" ] && [ ! -L "$helper" ] || die "missing or invalid Apple sign-in helper"
[ -f "$binary" ] && [ -x "$binary" ] && [ ! -L "$binary" ] || die "missing or invalid desktop binary"
if [ -n "$expected" ]; then
    actual=$("$binary" --version) || die "could not run desktop version check"
    [ "$actual" = "xtoolbox-app $expected" ] || die "desktop version mismatch (expected $expected)"
    app_version=$expected
else
    app_version=$(awk -F '"' '/^version[[:space:]]*=/{print $2; exit}' "$app/Cargo.toml")
fi
[ -n "$app_version" ] || die "unable to determine xtoolbox-app version"
case "$app_version" in
    *'<'*|*'>'*|*'&'*|*'"'*) die "unsafe characters in xtoolbox-app version '$app_version'" ;;
esac

mkdir -p "$out"
out=$(CDPATH='' cd "$out" && pwd)
check_out_dir_adr002 "$out"
archive="xtoolbox-app-$key.tar.gz"
installer=
if [ "$tarball_only" -eq 0 ]; then
    installer="xtoolbox-app-$key.$(installer_ext_for_key "$key")"
fi
tmp_base=${TMPDIR:-/tmp}
tmp=$(mktemp -d "${tmp_base%/}/xtoolbox-desktop.XXXXXXXX")
locked=0
cleanup() {
    if [ "$locked" -eq 1 ]; then rmdir "$out/.desktop.lock"; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Build deterministic .tar.gz with only explicitly named files.
tar_stage="$tmp/tar-stage"
mkdir -p "$tar_stage"
cp "$binary" "$tar_stage/xtoolbox-app"
cp "$helper" "$tar_stage/xtoolbox-apple-auth"
chmod 755 "$tar_stage/xtoolbox-app" "$tar_stage/xtoolbox-apple-auth"
set -- xtoolbox-app xtoolbox-apple-auth
case "$key" in
    linux-*)
        cp "$desktop" "$tar_stage/$entry"
        cp "$icon" "$tar_stage/$icon_name"
        chmod 644 "$tar_stage/$entry" "$tar_stage/$icon_name"
        set -- "$@" "$entry" "$icon_name" ;;
esac
(
    cd "$tar_stage"
    touch -t 197001010000.00 "$@"
    case "$(tar --version)" in
        *bsdtar*) tar --format=ustar --uid 0 --gid 0 --uname root --gname root -cf "$tmp/payload.tar" "$@" ;;
        *) tar --format=ustar --owner=0 --group=0 --numeric-owner -cf "$tmp/payload.tar" "$@" ;;
    esac
    gzip -n -9 -c "$tmp/payload.tar" > "$tmp/$archive"
)

if [ -n "$installer" ]; then
    case "$key" in
        linux-*)
            appdir="$tmp/xtoolbox.AppDir"
            mkdir -p "$appdir/usr/bin"
            cp "$binary" "$appdir/usr/bin/xtoolbox-app"
            cp "$helper" "$appdir/usr/bin/xtoolbox-apple-auth"
            chmod 755 "$appdir/usr/bin/xtoolbox-app" "$appdir/usr/bin/xtoolbox-apple-auth"
            cp "$desktop" "$appdir/$entry"
            cp "$icon" "$appdir/$icon_name"
            cp "$icon" "$appdir/.DirIcon"
            chmod 644 "$appdir/$entry" "$appdir/$icon_name" "$appdir/.DirIcon"
            cat > "$appdir/AppRun" <<'APPRUN'
#!/bin/sh
set -eu
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export PATH="${HERE}/usr/bin:${PATH}"
exec "${HERE}/usr/bin/xtoolbox-app" "$@"
APPRUN
            chmod 755 "$appdir/AppRun"
            find "$appdir" -exec touch -t 197001010000.00 {} +
            appimage_arch=$(appimage_arch_for_key "$key")
            ARCH="$appimage_arch" APPIMAGE_EXTRACT_AND_RUN=1 \
                "$appimagetool_bin" --no-appstream "$appdir" "$tmp/$installer" >&2
            [ -f "$tmp/$installer" ] && [ -s "$tmp/$installer" ] && [ ! -L "$tmp/$installer" ] ||
                die "appimagetool failed to produce $installer"
            chmod 755 "$tmp/$installer"
            ;;
        macos-*)
            dmg_src="$tmp/dmg-src"
            app_bundle="$dmg_src/xtoolbox.app"
            mkdir -p "$app_bundle/Contents/MacOS" "$app_bundle/Contents/Resources"
            cp "$binary" "$app_bundle/Contents/MacOS/xtoolbox-app"
            cp "$helper" "$app_bundle/Contents/MacOS/xtoolbox-apple-auth"
            chmod 755 "$app_bundle/Contents/MacOS/xtoolbox-app" "$app_bundle/Contents/MacOS/xtoolbox-apple-auth"

            iconset="$tmp/xtoolbox.iconset"
            mkdir -p "$iconset"
            render_icon_png() {
                _sz="$1"
                _dst="$2"
                if command -v rsvg-convert >/dev/null 2>&1; then
                    rsvg-convert -w "$_sz" -h "$_sz" "$icon" -o "$_dst"
                else
                    sips -z "$_sz" "$_sz" "$icon_png" --out "$_dst" >/dev/null
                fi
            }
            render_icon_png 16 "$iconset/icon_16x16.png"
            render_icon_png 32 "$iconset/icon_16x16@2x.png"
            cp "$iconset/icon_16x16@2x.png" "$iconset/icon_32x32.png"
            render_icon_png 64 "$iconset/icon_32x32@2x.png"
            render_icon_png 128 "$iconset/icon_128x128.png"
            render_icon_png 256 "$iconset/icon_128x128@2x.png"
            cp "$iconset/icon_128x128@2x.png" "$iconset/icon_256x256.png"
            render_icon_png 512 "$iconset/icon_256x256@2x.png"
            cp "$iconset/icon_256x256@2x.png" "$iconset/icon_512x512.png"
            render_icon_png 1024 "$iconset/icon_512x512@2x.png"
            iconutil -c icns "$iconset" -o "$app_bundle/Contents/Resources/xtoolbox.icns"
            chmod 644 "$app_bundle/Contents/Resources/xtoolbox.icns"

            cat > "$app_bundle/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>xtoolbox</string>
    <key>CFBundleExecutable</key>
    <string>xtoolbox-app</string>
    <key>CFBundleIconFile</key>
    <string>xtoolbox</string>
    <key>CFBundleIdentifier</key>
    <string>dev.stackflip.xtoolbox</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>xtoolbox</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${app_version}</string>
    <key>CFBundleVersion</key>
    <string>${app_version}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST
            chmod 644 "$app_bundle/Contents/Info.plist"
            if command -v plutil >/dev/null 2>&1; then
                plutil -lint "$app_bundle/Contents/Info.plist" >/dev/null
            fi
            find "$app_bundle" -exec touch -t 197001010000.00 {} +
            if command -v codesign >/dev/null 2>&1; then
                codesign --force --sign - "$app_bundle/Contents/MacOS/xtoolbox-apple-auth" >&2
                codesign --force --sign - "$app_bundle" >&2
                codesign --verify --deep --strict "$app_bundle" >&2
            fi
            ln -s /Applications "$dmg_src/Applications"
            touch -h -t 197001010000.00 "$dmg_src/Applications"

            raw_dmg="$tmp/raw.dmg"
            hdiutil create -volname "xtoolbox" -srcfolder "$dmg_src" -fs HFS+ -format UDRW -ov "$raw_dmg" >/dev/null
            hdiutil convert "$raw_dmg" -format UDZO -imagekey zlib-level=9 -ov -o "$tmp/$installer" >/dev/null
            rm -f "$raw_dmg"
            [ -f "$tmp/$installer" ] && [ -s "$tmp/$installer" ] && [ ! -L "$tmp/$installer" ] ||
                die "hdiutil failed to produce $installer"
            chmod 644 "$tmp/$installer"
            ;;
    esac
fi

(
    cd "$tmp"
    compute_sha256_line "$archive" > digest
    if [ -n "$installer" ]; then
        compute_sha256_line "$installer" >> digest
    fi
)

# Serialize concurrent local builds and commit artifacts + SHA256SUMS atomically on out_dir.
attempts=0
while ! mkdir "$out/.desktop.lock" 2>/dev/null; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 60 ] || die "timed out waiting for checksum lock"
    sleep 1
done
locked=1
check_out_dir_adr002 "$out"
for path in "$out/$archive" "$out/SHA256SUMS"; do
    [ ! -L "$path" ] || die "refusing symlinked output '$path'"
    [ ! -e "$path" ] || [ -f "$path" ] || die "invalid output '$path'"
done
if [ -n "$installer" ]; then
    path="$out/$installer"
    [ ! -L "$path" ] || die "refusing symlinked output '$path'"
    [ ! -e "$path" ] || [ -f "$path" ] || die "invalid output '$path'"
fi
if [ -f "$out/SHA256SUMS" ]; then
    awk -v a="$archive" -v b="$installer" 'NF >= 2 && $2 != a && (b == "" || $2 != b)' "$out/SHA256SUMS" >> "$tmp/digest"
fi
LC_ALL=C sort -k2,2 "$tmp/digest" > "$tmp/SHA256SUMS"
mv -f "$tmp/$archive" "$out/$archive"
if [ -n "$installer" ]; then
    mv -f "$tmp/$installer" "$out/$installer"
fi
mv -f "$tmp/SHA256SUMS" "$out/SHA256SUMS"
if [ -n "$installer" ]; then
    printf 'Packaged %s/%s and %s/%s\n' "$out" "$archive" "$out" "$installer" >&2
else
    printf 'Packaged %s/%s\n' "$out" "$archive" >&2
fi
