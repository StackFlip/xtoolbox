#!/bin/sh
# The GPUI build has its own dynamic targets, archives and checksum list.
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
target=
out=dist-desktop
expected=
matrix=0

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
        -h|--help)
            cat <<'HELP'
Usage: scripts/build-desktop-release.sh [--target <triple>] [--target-dir <dir>]
       [--out-dir <dir>]
       [--expected-version <ver>] [--dry-run-matrix] [-h|--help]
Build for the host by default and write to dist-desktop.
Use --dry-run-matrix to list supported dynamic targets and check inputs offline.
HELP
            exit 0 ;;
        *) die "unknown argument '$1'" ;;
    esac
done

# ADR-002 also applies to existing output directories during offline checks.
[ -f "$desktop" ] && [ ! -L "$desktop" ] || die "missing or symlinked $entry"
[ -f "$icon" ] && [ ! -L "$icon" ] || die "missing or symlinked $icon_name"
[ ! -L "$out" ] || die "refusing symlinked output directory"
if [ -d "$out" ]; then
    forbidden=$(find "$out" \( -name '*.[Xx][Ii][Pp]' -o -name '*.[Dd][Mm][Gg]' \) -print)
    [ -z "$forbidden" ] || die "refusing Apple artifact (.xip/.dmg) in desktop output"
fi
if [ -n "$target" ]; then
    key=$(asset_key "$target")
fi
if [ "$matrix" -eq 1 ]; then
    for triple in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu \
                  x86_64-apple-darwin aarch64-apple-darwin; do
        key=$(asset_key "$triple")
        printf 'matrix target=%s asset_key=%s artifact=xtoolbox-app-%s.tar.gz\n' "$triple" "$key" "$key"
    done
    exit 0
fi

# Both standalone crates must use the same target and output directory.
set -- --release --locked --target-dir "$target_dir"
if [ -n "$target" ]; then
    set -- "$@" --target "$target"
    target_dir="$target_dir/$target"
else
    host=$(rustc -vV | awk '/^host:/ {print $2}')
    key=$(asset_key "$host")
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
fi

mkdir -p "$out"
out=$(CDPATH='' cd "$out" && pwd)
archive="xtoolbox-app-$key.tar.gz"
tmp=$(mktemp -d "$out/.desktop.XXXXXXXX")
locked=0
cleanup() {
    if [ "$locked" -eq 1 ]; then rmdir "$out/.desktop.lock"; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Only these explicitly named files can enter the archive.
cp "$binary" "$tmp/xtoolbox-app"
cp "$helper" "$tmp/xtoolbox-apple-auth"
chmod 755 "$tmp/xtoolbox-app" "$tmp/xtoolbox-apple-auth"
set -- xtoolbox-app xtoolbox-apple-auth
case "$key" in
    linux-*)
        cp "$desktop" "$tmp/$entry"
        cp "$icon" "$tmp/$icon_name"
        chmod 644 "$tmp/$entry" "$tmp/$icon_name"
        set -- "$@" "$entry" "$icon_name" ;;
esac
(
    cd "$tmp"
    touch -t 197001010000.00 "$@"
    case "$(tar --version)" in
        *bsdtar*) tar --format=ustar --uid 0 --gid 0 --uname root --gname root -cf payload.tar "$@" ;;
        *) tar --format=ustar --owner=0 --group=0 --numeric-owner -cf payload.tar "$@" ;;
    esac
    gzip -n -9 -c payload.tar > "$archive"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$archive" > digest
    else
        shasum -a 256 "$archive" > digest
    fi
)

# Serialize concurrent local builds and rename both files on the output filesystem.
attempts=0
while ! mkdir "$out/.desktop.lock" 2>/dev/null; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 60 ] || die "timed out waiting for checksum lock"
    sleep 1
done
locked=1
for path in "$out/$archive" "$out/SHA256SUMS"; do
    [ ! -L "$path" ] || die "refusing symlinked output '$path'"
    [ ! -e "$path" ] || [ -f "$path" ] || die "invalid output '$path'"
done
if [ -f "$out/SHA256SUMS" ]; then
    awk -v archive="$archive" 'NF >= 2 && $2 != archive' "$out/SHA256SUMS" >> "$tmp/digest"
fi
sort -k2,2 "$tmp/digest" > "$tmp/SHA256SUMS"
mv -f "$tmp/$archive" "$out/$archive"
mv -f "$tmp/SHA256SUMS" "$out/SHA256SUMS"
printf 'Packaged %s/%s\n' "$out" "$archive" >&2
