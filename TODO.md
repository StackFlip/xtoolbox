# TODO

## xtoolbox

- [ ] Manage `swbuild` and expose it to `xdev`
- [ ] Test first-run setup on Windows with WSL2 and WSLg
- [ ] Verify Xcode imports still work after disconnecting the source drive
- [ ] Test recovery from interrupted downloads and imports
- [ ] Support App Store uploads without a `.p8` key
- [ ] Automate signing certificates and provisioning profiles
- [ ] Verify distribution signing with a real App Store build
- [ ] Resolve crash reports to source lines with `.dSYM` and DWARF
- [ ] Add privacy controls and PostHog error reporting to the desktop app

## xsim

- [x] Integrate Linux onboarding with the latest boot changes
- [x] Rebuild the runtime image so Docker can prepare runtimes from the DMG
- [x] Retest fresh installs on Docker and Podman after integration
- [x] Fix the intermittent `xsim-simctl` unit test failures
- [ ] Publish the rebuilt runtime image and update its pin
- [ ] Find out why `simctl launch` does not bring an app to the front on slow machines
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

- [ ] Add a device picker to `run:ios -d` with simulator selected by default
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
