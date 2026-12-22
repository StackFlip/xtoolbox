---
title: Debugging, Devices & Distros
description: Set up an isolated Linux Swift/LLDB shadow tree, symbolicate .ips crash logs in pure Rust, check USB and iOS 27 Tailnet devices, and get Linux distro guidance.
---

# Debugging, Devices & Distros

Beyond toolchain management and simulator execution, `xtoolbox` includes native utilities for Linux LLDB debugging, offline crash symbolication, physical iPhone/iPad workflows, and Linux distribution onboarding.

## Linux Swift/LLDB Shadow Setup (`xtoolbox lldb-setup`)

Debugging iOS binaries with Swift LLDB on Linux requires pairing the Swift toolchain's `lldb` and `liblldb.so` with the Darwin Swift resource tree (`iPhoneOS.sdk`) and, where needed, an isolated Python runtime. `xtoolbox lldb-setup` prepares an idempotent shadow tree under `CACHE/lldb-ios/<hash>/usr` stamped with `.stamp`:

```sh
xtoolbox lldb-setup
xtoolbox lldb-setup --json
```

By default, `lldb-setup` discovers the active Swift toolchain and Darwin SDK (`XTOOLBOX_DARWIN_SDK` or `~/.swiftpm/swift-sdks/darwin.artifactbundle`), hard-linking `lldb` and `liblldb.so` (override with `--toolchain`, `--sdk`, `--python-home`, or `--copy`). `--json` returns the ready-to-use `lldb_bin`, `ios_sdk_path`, `env_vars`, and recommended `lldb_commands`.

## Pure-Rust `.ips` Crash Symbolication (`xtoolbox symbolicate`)

Symbolicate Apple JSON `.ips` crash reports directly on Linux or macOS without Xcode or `atos`. It reads function names from 64-bit Mach-O binaries, and source files, lines and inlined functions from `.dSYM` bundles. `swift-demangle` is optional:

```sh
xtoolbox symbolicate ./MyApp-2026-12-14.ips --binary ./build/MyApp.app/MyApp

# A .dSYM next to the binary or its .app is found automatically. You can also name it.
xtoolbox symbolicate ./crash.ips --binary ./archive/dSYMs/MyApp.app.dSYM

# A folder of .dSYM bundles covers the app and its frameworks, for example the one that
# `xdev build --release` writes beside the .ipa.
xtoolbox symbolicate ./crash.ips --binary ./dist/MyApp-1.2.dSYMs

# Supply multiple 64-bit Mach-O binaries and an explicit Swift demangler
xtoolbox symbolicate ./crash.ips \
  --binary ./MyApp \
  --binary ./Frameworks/CoreKit.framework/CoreKit \
  --demangler swift-demangle \
  --json
```

- Supports bounded inputs (`16 MiB` max `.ips` report, `256 MiB` max Mach-O binary, `2 GiB` max `.dSYM` debug file).
- Outputs app metadata, OS version, incident ID, exception type, symbolicated faulting thread frames, and `lastExceptionBacktrace` in text or `--json` mode.
- With a `.dSYM`, a frame reads `MyApp  load()+0x20 at Store.swift:12 > checked(_:) at Limits.swift:6`: line 12 of `load()` calls `checked(_:)`, which the compiler inlined, and the crash is on its line 6. In `--json` these positions are in `source_frames`, innermost first.
- The binary, the `.dSYM` and the crash report must come from the same build. They are matched by `LC_UUID`.

## Physical Devices (`xtoolbox device`)

### USB Readiness (`xtoolbox device usb`)

Inspect Linux `usbmuxd` socket readiness (`/var/run/usbmuxd` / `/run/usbmuxd`) and generate ordered device workflow steps without requiring Node, Bun, Ruby, or extra `libimobiledevice-utils` wrappers:

```sh
xtoolbox device usb
xtoolbox device usb --udid <device-udid> --package ./MyApp.ipa --bundle-id com.example.app --json
```

### iOS 27+ Wireless Tailnet Planning (`xtoolbox device tailnet`)

Plan wireless RemotePairing workflows over routed Tailnet IP addresses for **iOS 27+** devices (default RemotePairing port `49152`, scan range `49152..=49167`):

```sh
xtoolbox device tailnet 100.64.0.42
xtoolbox device tailnet 100.64.0.42 \
  --port 49152 \
  --udid <device-udid> \
  --ios-version 27.0 \
  --package ./MyApp.ipa \
  --bundle-id com.example.app \
  --console 30 \
  --symbolicate ./crash-reports \
  --json
```

::: note iOS 26 wireless limitation
iOS 26 and earlier bind per-host encrypted `_rp-tunnel._tcp` tunnels with no device-side pairing screen for Linux hosts. Use USB (or a Mac `tunneld` bridge) for iOS 26 devices, and direct Tailnet RemotePairing (`49152`) on iOS 27+.
:::

See [CLI & Schema Reference](/reference/cli-commands#simulator-run-debugging-physical-devices) for all `xtoolbox device` flags (`--rsd-host`, `--rsd-port`, `--console`, `--symbolicate`, etc.).

## Multi-Distro Linux Onboarding (`xtoolbox distro`)

Detect your Linux distribution from `/etc/os-release` and print exact package commands for Podman/Docker, `usbmuxd`, PolicyKit (`dev.stackflip.xsim.install-engine`), and Swift/AppImage notes:

```sh
xtoolbox distro
xtoolbox distro --json

# Test guidance against an alternate os-release file
xtoolbox distro --os-release /path/to/os-release --json
```

Supported distribution families:

- **Debian / Ubuntu** (including Pop!_OS and derivatives)
- **Fedora / RHEL**
- **Arch / Omarchy**
- **openSUSE**
- **NixOS** (includes a ready-to-paste `nix_module_snippet` for declarative `configuration.nix` setup)
