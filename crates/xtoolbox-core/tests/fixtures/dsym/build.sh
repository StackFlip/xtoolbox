#!/bin/sh
# Rebuild the test bundle. Needs clang, lld and dsymutil 19. Update the addresses in the test after a change.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
clang-19 --target=arm64-apple-ios17.0 -O1 -gdwarf-5 -ffile-prefix-map="$PWD"=/src \
    -fdebug-compilation-dir=/src -c "$PWD/crash.c" -o "$work/crash.o"
ld64.lld-19 -arch arm64 -platform_version ios 17.0 17.0 -undefined dynamic_lookup -e _main \
    "$work/crash.o" -o "$work/Crash"
dsymutil-19 "$work/Crash" -o "$work/Crash.app.dSYM"
rm -rf Crash.app.dSYM
mkdir -p Crash.app.dSYM/Contents/Resources/DWARF
cp "$work/Crash.app.dSYM/Contents/Resources/DWARF/Crash" Crash.app.dSYM/Contents/Resources/DWARF/
llvm-objdump-19 -d "$work/Crash"
