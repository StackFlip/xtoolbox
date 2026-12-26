<div align="center">

<img src="site/public/icons/xtoolbox.svg" width="84" alt="xtoolbox" />

# xtoolbox

**Build and run iOS apps on Linux. Native Xcode passthrough on macOS.**

One static Rust binary from [StackFlip](https://stackflip.dev) that installs, verifies, and updates
your whole iOS toolchain: `xtool`, Swift, the `xsim` iOS Simulator, and `xdev`.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Linux & macOS](https://img.shields.io/badge/Platform-Linux%20%26%20macOS-informational.svg)](https://xtoolbox.dev/getting-started/installation)
[![Status: Developer Preview](https://img.shields.io/badge/Status-Developer%20Preview-orange.svg)](docs/roadmap.md)
[![Docs: xtoolbox.dev](https://img.shields.io/badge/Docs-xtoolbox.dev-0a7ea4.svg)](https://xtoolbox.dev)
[![Discord](https://img.shields.io/badge/Discord-Join%20us-5865F2.svg?logo=discord&logoColor=white)](https://discord.gg/DMDtXZbm6T)

[Install](#install) · [Quick Start](#quick-start) · [What's Included](#whats-included) · [Architecture](#architecture) · [Docs](https://xtoolbox.dev) · [Discord](https://discord.gg/DMDtXZbm6T)

</div>

---

## Install

`xtoolbox` is in **Developer Preview** on the Nightly Channel:

```sh
curl -fsSL https://xtoolbox.dev/install.sh | XTOOLBOX_CHANNEL=nightly sh
```

- **Platforms:** Linux (`x86_64`, `aarch64`) and macOS (Apple silicon, Intel).
- **Stable** ships with v1.0. Until then, use Nightly.
- **Strict verification:** add `XTOOLBOX_REQUIRE_SIGNATURE=1` to fail closed when `minisign` is
  not on `PATH`, instead of falling back to HTTPS plus SHA-256:

  ```sh
  curl -fsSL https://xtoolbox.dev/install.sh | XTOOLBOX_CHANNEL=nightly XTOOLBOX_REQUIRE_SIGNATURE=1 sh
  ```

More options (isolated installs, CI, version selection) are in the
[installation guide](https://xtoolbox.dev/getting-started/installation).

## Quick Start

```sh
xtoolbox setup                          # guided, resumable onboarding
xtoolbox doctor                         # check host, Components, and simulator readiness
xtoolbox simctl boot "iPhone 16 Pro"    # Apple's simctl interface, backed by xsim on Linux
xdev run:ios --simulator                # build, install, and launch your app
xtoolbox hub                            # open the local Browser Hub
```

On Linux, `install.sh` starts `xtoolbox setup` for you, and `setup`, `doctor`, and `status` accept
`--json` for clean, machine-readable stdout. The [quickstart](https://xtoolbox.dev/getting-started/quickstart) and the
[simulator guide](https://xtoolbox.dev/guides/simulator-and-simctl) walk through each step,
including creating your first simulator device.

### Simulator downloads and storage

In the desktop app, open **Xcode & Runtimes** and select **Choose Runtime…** to load
Apple’s public iOS catalog. Choose a version and architecture. The picker recommends
26.5 on x86_64 and 27.x on arm64. **Any** means the catalog omits architecture metadata.
The Toolbox accepts direct DMGs and extracts a single runtime DMG from supported
Pallas AppleArchives. Allow about 40 GiB free for the archive, extracted DMG and
20 GiB reserve. For other formats,
import a matching DMG with `xtoolbox apple import <path>`.

**Choose Storage Folder…** selects an existing directory. The Toolbox creates an
`xtoolbox` subfolder for the Apple Artifact Store, resumable Apple downloads and
prepared runtimes. The CLI and desktop share the `storage_folder` setting in
`CONFIG/config.toml`. Changing folders leaves existing files in place. Select their
original folder or **Use Default** to see them again. Keep the drive mounted while
using the Toolbox. If it is unavailable, remount it or remove the `storage_folder`
line from the configuration.

## What's Included

| Tool | What it does |
| --- | --- |
| **`xtoolbox`** | The Toolbox itself. Installs, verifies, updates, and rolls back every Component, owns the Apple Artifact Store, and ships `xtoolbox sign` plus native App Store Connect uploads (`xtoolbox upload`). |
| **`xsim`** | The iOS Simulator on Linux, driven through Apple's `simctl` interface. Assets ship for Linux `x86_64` today. |
| **`xdev`** | Build, test, debug, and run iOS apps from the command line across simulators, iPhones, and iPads. |
| **`xtool` and Swift** | The managed build toolchain. Swift is installed in isolation, and each version is pinned by the signed Manifest. |
| **`xtoolbox-app`** (optional) | A GPUI desktop app over the same local RPC as the CLI. Distributed separately, so GUI dependencies stay out of the static binary. |

Beyond the CLI, one 49-command schema also drives a local RPC daemon, an MCP server
(`xtoolbox mcp`), and the loopback Browser Hub (`xtoolbox hub`).

## Key Principles

- **One static binary, zero friction.** A single static musl binary on Linux with no FUSE
  requirement and no glibc version pinning. macOS gets a native binary.
- **Zero Apple file redistribution or mutation.** `xtoolbox` never hosts, mirrors, patches, or
  re-signs `Xcode.xip` or simulator runtime DMGs. You download them from Apple with your own Apple
  Account, or import local copies with `xtoolbox apple import`.
- **Apple `simctl` parity.** No custom simulator CLI. `xtoolbox simctl` matches Apple's
  `xcrun simctl` inputs, exit codes, and JSON output, running `xsim` on Linux and passing straight
  through to `xcrun simctl` on macOS.
- **Isolated layout, clean exit.** The default layout uses XDG directories (or one `XTOOLBOX_HOME`).
  Each Activation is an atomic rename, `xtoolbox rollback` restores the previous version offline,
  and `xtoolbox uninstall` removes it cleanly.

## Architecture

```text
   CLI  ·  local RPC  ·  MCP  ·  Browser Hub  ·  desktop app
                 (one shared command schema)
                              |
                          xtoolbox
        +----------------+----+-----------+------------------+
        |                |                |                  |
  xtool + Swift        xdev             xsim        Apple Artifact Store
                                  (simctl interface)  (content-addressed)
```

- `crates/xtoolbox-core` is the pure Rust core library (stores, Manifests, auth, setup), and
  `crates/xtoolbox` is the thin CLI entry point.
- Every Component is checked against a minisign-signed Manifest before Activation.
- A strict **Hard Boundary** keeps `xtoolbox` decoupled from `xsim` internals. Integration happens
  only through the `simctl` and `xsim` CLI dispatch, the `XSIM_*` environment contract, and the
  signed Manifest.

The [Architecture Decision Records](docs/adr/README.md) explain the reasoning behind each choice.

## Current Status & Caveats

- **Developer Preview on Nightly.** Interfaces can still change before v1.0, and Stable is not
  published yet.
- **Live macOS `xtoolbox setup` is blocked** until automated provisioning finishes verification on
  a real Mac. On macOS today, `xtoolbox setup --dry-run`, `xtoolbox doctor`, `xtoolbox env setup`,
  and `xtoolbox simctl` passthrough all work.
- **`xtoolbox sign` has only been tested on synthetic fixtures so far.** Real Apple distribution
  certificates, provisioning profiles, and App Store acceptance are still unverified.

Full status, release gates, and history live in [docs/roadmap.md](docs/roadmap.md) and at
[xtoolbox.dev](https://xtoolbox.dev).

## Documentation & Community

Open pull requests against `develop`. Releases are tagged on `main`.
See the [release guide](docs/releasing.md#branches-and-release-notes) and
[release notes](https://github.com/StackFlip/xtoolbox/releases).

- [xtoolbox.dev](https://xtoolbox.dev): guides, CLI reference, and security model.
- [docs/roadmap.md](docs/roadmap.md): stage status, release gates, and verification baseline.
- [docs/adr/README.md](docs/adr/README.md): Architecture Decision Records.
- [GLOSSARY.md](GLOSSARY.md): the fixed vocabulary used in code, docs, and discussion.
- [docs/STYLE.md](docs/STYLE.md): TigerStyle engineering rules. Run `just check` before sending a change.
- [Discord](https://discord.gg/DMDtXZbm6T): questions, feedback, and Developer Preview chat.

## License

[MIT](LICENSE) © 2026 StackFlip
