---
title: CI & GitHub Actions
description: Provision xtoolbox, xsim (Linux x86_64), or macOS xcrun simctl passthrough in GitHub Actions with stackflip/setup-xsim.
---

# CI & GitHub Actions (`setup-xsim`)

The composite GitHub Action **`stackflip/setup-xsim`** (`actions/setup-xsim/`) provisions `xtoolbox`, configures Linux OCI simulator execution (`Podman` or `Docker`) on `linux-x86_64` or native `xcrun simctl` passthrough on macOS, and stages iOS simulator runtimes cleanly in CI.

## Supported Runners & Design Guarantees

- **Supported platforms:**
  - `linux-x86_64` (`ubuntu-latest`) — installs `xtoolbox`, configures `podman` (default) or `docker`, enables the `simctl` Shim, installs `xsim`, and optionally resolves/stages an iOS runtime.
  - `macos-aarch64` (`macos-latest`) and `macos-x86_64` — installs `xtoolbox` and configures native `/usr/bin/xcrun simctl` passthrough with zero Linux containers.
  - **`linux-aarch64` is explicitly rejected** (even in `dry-run` mode) because the release template currently pins Linux `x86_64` `xsim` assets only.
- **No unpacking 45 GB DMGs (`read-only-dmg: "true"`):** Refuses `read-only-dmg: "false"`. Imports runtime DMGs read-only (`--copy`) into `DATA/apple/blobs/sha256/<sha256>` and stages a reference via `xtoolbox apple stage-runtime`.
- **Zero `Xcode.xip` & zero interactive login (`no-xcode-touch: "true"`):** Refuses `no-xcode-touch: "false"` and `.xip` paths in `runtime-dmg-path`. Runs with `CI=true` and `XTOOLBOX_NO_UPDATE_CHECK=1`, using unauthenticated MobileAsset/Pallas downloads or a pre-staged `.dmg`.
- **Zero hosted caching of Apple Artifacts:** Apple Artifacts are never uploaded to hosted GitHub Actions caches (ADR-002). The legacy `cache-runtimes` input is deprecated and ignored.

## Usage Examples

### Linux `x86_64` (`ubuntu-latest`)

```yaml
jobs:
  ios-sim-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: stackflip/setup-xsim@v1
        id: xsim
        with:
          engine: podman
          ios-runtime: "26.5"
          runtime-arch: universal
          read-only-dmg: "true"
          no-xcode-touch: "true"

      - run: |
          xtoolbox doctor --json
          simctl list runtimes --json
```

### macOS Passthrough (`macos-latest`)

```yaml
jobs:
  ios-macos-test:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4

      - uses: stackflip/setup-xsim@v1
        with:
          engine: auto
          no-xcode-touch: "true"

      - run: xtoolbox simctl list devices --json
```

### Offline Dry-Run Plan Check

Emit a deterministic JSON setup plan without network calls or container launches:

```yaml
- uses: stackflip/setup-xsim@v1
  with:
    engine: podman
    ios-runtime: "26.5"
    dry-run: "true"
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `latest` | `xtoolbox` release version to install (e.g. `0.1.0` or `latest`). |
| `channel` | `stable` | Manifest release Channel (`stable` or `nightly`). |
| `engine` | `auto` | Linux OCI engine (`auto`, `podman`, or `docker`; `auto` resolves to `podman` on Linux and `macos-passthrough` on macOS). |
| `ios-runtime` | `""` | Optional iOS simulator runtime version to download/stage (e.g. `26.5`). |
| `runtime-arch` | `auto` | Architecture filter for MobileAsset/Pallas (`auto`, `universal`, `arm64`, `x86_64`). |
| `runtime-dmg-path` | `""` | Optional pre-staged `.dmg` file copied into the Apple Artifact Store without unpacking (`.xip` is refused). |
| `read-only-dmg` | `"true"` | Must remain `"true"`. Enforces read-only DMG references without unpacking. |
| `no-xcode-touch` | `"true"` | Must remain `"true"`. Enforces zero `Xcode.xip` input and zero interactive Apple login. |
| `xtoolbox-home` | `""` | Override `XTOOLBOX_HOME` (defaults to `<runner.temp>/xtoolbox-home`). |
| `cache-runtimes` | `"false"` | **Deprecated and ignored.** Apple Artifacts are never saved to hosted caches. |
| `dry-run` | `"false"` | Emit a deterministic JSON setup plan without network or container execution. |

## Outputs

| Output | Description |
| --- | --- |
| `xtoolbox-path` | Path to the active `xtoolbox` executable. |
| `simctl-path` | `DATA/bin/simctl` on Linux or `/usr/bin/xcrun` on macOS passthrough. |
| `engine` | Resolved execution engine (`podman`, `docker`, or `macos-passthrough`). |
| `runtime-path` | Linux staging directory (`DATA/runtimes/ios/<ver>`), empty when no runtime is requested or on macOS. |
| `platform` | Target platform key (`linux-x86_64`, `macos-aarch64`, or `macos-x86_64`). |
| `read-only-dmg-mount` | `"true"` only when `findmnt` confirms an active kernel read-only mount; staging a reference alone reports `"false"`. |
| `zero-xcode-input` | Always `"true"`. |

*(Offline driver tests cover all supported plans, Linux `aarch64` rejection, read-only DMG fixtures, and cache exclusion; live hosted GitHub Actions verification is tracked under [Release Gates](/reference/security-and-updates#release-gates-verification-transparency).)*
