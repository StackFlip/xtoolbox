# TODO

Finished work is marked **to be reviewed**. Only the owner checks an item off.

## xtoolbox

- [ ] Manage `swbuild` and expose it to `xdev`
- [ ] Test first-run setup on Windows with WSL2 and WSLg
- [ ] Verify Xcode imports still work after disconnecting the source drive — **to be reviewed** (`85e3f3d`)
- [ ] Test recovery from interrupted downloads and imports — **to be reviewed** (`4e4d17d`, `85e3f3d`)
- [ ] Support App Store uploads without a `.p8` key
- [ ] Automate signing certificates and provisioning profiles
- [ ] Verify distribution signing with a real App Store build
- [ ] Resolve crash reports to source lines with `.dSYM` and DWARF — **to be reviewed** (`8478bda`, `28f0264`)
- [ ] Add privacy controls and PostHog error reporting to the desktop app

## xsim

- [ ] Integrate Linux onboarding with the latest boot changes — **to be reviewed**
- [ ] Rebuild the runtime image so Docker can prepare runtimes from the DMG — **to be reviewed**
- [ ] Retest fresh installs on Docker and Podman after integration — **to be reviewed**
- [ ] Fix the intermittent `xsim-simctl` unit test failures — **to be reviewed**
- [ ] Fix `simctl launch` in runtimes prepared from the DMG (missing `appctl` bridge) — **to be reviewed**
- [ ] Preview 4: publish the rebuilt runtime image and update its pin
- [ ] Preview 4: decide whether to trim the compilers in the runtime image (about 480 MB unpacked) or move them to a second image
- [ ] Preview 4: offer to delete the DMG once a runtime is prepared, with deletion as the recommended choice (saves about 10 GB) — **to be reviewed** (`dd5e810`)
- [ ] Refresh a prepared runtime from its own files after an `xsim` update, so the deleted DMG is not needed again
- [ ] Measure disk use and boot time for a compressed read-only runtime (EROFS, SquashFS) and for booting from the DMG, against today's 23 GB copy
- [ ] Keep `simctl openurl` and `simctl launch` from restarting an app that is slow to start — **to be reviewed**
- [ ] Fix the cause of the false "has since exited" report on an app's first start: SpringBoard records the process before its final exec, and Darling then replaces the task (`simctl openurl` works around it in about 6 s)
- [ ] Verify upgrades and rollback to preview.3 with existing runtimes
- [ ] Bring cold boot below 30 seconds
- [ ] Boot iOS 27 on native ARM64 Linux
- [ ] Boot iOS 27 on x86_64 Linux
- [ ] Unblock x86_64 runtimes on Ubuntu and Fedora ARM64
- [ ] Verify app launches on real ARM64 hardware
- [ ] Test iPad apps in portrait, landscape, and Split View
- [ ] Test Apple TV (tvOS) app launch and remote navigation
- [ ] Test Apple Watch (watchOS) pairing and companion apps
- [ ] Test Apple Vision Pro (visionOS) boot and app launch
- [ ] Test AMD and Intel GPUs on real hardware
- [ ] Compare WSL2 graphics performance with and without GPU acceleration
- [ ] Check Calendar icon flicker when swiping between Home screens
- [ ] Retest Maps globe tiles and widgets after a device reset
- [ ] Verify sharded XCTest runs and device recovery under load
- [ ] Measure memory and frame rates with 3–6 simulators

## xdev

- [ ] Add a device picker to `run:ios -d` with simulator selected by default — **to be reviewed** (xdev `c03cd31`)
- [ ] Verify Expo connects to Metro on first launch without a reload
- [ ] Check Expo error overlays and button taps in the simulator
- [ ] Finish the 72-app compatibility checklist
- [ ] Test Flutter apps (C46–C53)
- [ ] Test Kotlin Multiplatform apps (C54–C61)
- [ ] Test Rust iOS apps (C62–C66)
- [ ] Test .NET and MAUI apps (C67–C69)
- [ ] Recheck Bare Expo binary `Info.plist` after USB signing
- [ ] Verify Push and Keychain entitlements on iPad
- [ ] Retest the Bare Expo Worklets debug crash
- [ ] Recheck Bare Expo file permissions, uploads, and linking
- [ ] Compile Hermes bytecode for release builds
- [ ] Strip release binaries and generate `.dSYM` bundles
- [ ] Automate build numbers and Expo Updates channel selection
