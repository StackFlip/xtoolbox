# `stackflip/setup-xsim`

Official composite GitHub Action for provisioning `xtoolbox`, Linux OCI `xsim`
runtimes (`Podman` or `Docker`), or macOS `xcrun simctl` passthrough in CI.

## Design Guarantees

- **Supported Targets:** Supports `linux-x86_64` (`ubuntu-latest`),
  `macos-aarch64`, and `macos-x86_64` passthrough. `linux-aarch64`
  (`ubuntu-24.04-arm`) is currently rejected because the release template has
  no matching Linux ARM64 `xsim` asset.
- **Read-Only DMG Reference (`read-only-dmg: true`):** Simulator runtime DMGs
  are stored content-addressed under `DATA/apple/blobs/sha256/<sha256>` and
  referenced with `xtoolbox apple stage-runtime`. The DMG itself is never changed,
  and Apple Artifacts are never saved to hosted GitHub Actions caches.
- **Booting needs a prepared runtime (`prepare-runtime: true`):** By default the
  action only stores the DMG. Booting a simulator also needs a prepared copy of the
  system inside it, which takes at least 25 GiB of free disk space (33 GiB with the
  shared library cache that makes starts fast). Choose a runner with that much space.
- **Zero `Xcode.xip` & Zero Interactive Auth (`no-xcode-touch: true`):** Runs
  with `CI=true` and `XTOOLBOX_NO_UPDATE_CHECK=1`, using either unauthenticated
  MobileAsset/Pallas simulator runtime downloads (`xtoolbox apple download`) or
  a pre-staged DMG (`runtime-dmg-path`).

## Usage Examples

### Linux `x86_64` (`ubuntu-latest`)

```yaml
- uses: stackflip/setup-xsim@v1
  with:
    engine: podman
    ios-runtime: "26.5"
    runtime-arch: universal
    read-only-dmg: "true"
    no-xcode-touch: "true"
```

To boot simulators in later steps, add `prepare-runtime: "true"`.

### macOS Passthrough (`macos-latest`)

```yaml
- uses: stackflip/setup-xsim@v1
  with:
    engine: auto
    no-xcode-touch: "true"
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `latest` | `xtoolbox` release version to install. |
| `channel` | `nightly` | Manifest channel (`stable` or `nightly`). Only `nightly` has releases so far. |
| `engine` | `auto` | Linux OCI engine (`auto`, `podman`, `docker`). Uses `macos-passthrough` on macOS. |
| `ios-runtime` | `""` | Optional iOS simulator runtime version (e.g. `26.5`). |
| `runtime-arch` | `auto` | Architecture filter (`auto`, `universal`, `arm64`, `x86_64`). |
| `runtime-dmg-path` | `""` | Optional pre-staged `.dmg` path imported read-only (`--copy`). |
| `prepare-runtime` | `false` | Copy the system out of the DMG so that simulators can boot (Linux only). |
| `read-only-dmg` | `true` | Must remain `true` (refuses 45 GB DMG unpacking). |
| `no-xcode-touch` | `true` | Must remain `true` (refuses `Xcode.xip` or interactive Apple ID login). |
| `xtoolbox-home` | `""` | Override `XTOOLBOX_HOME` root. |
| `cache-runtimes` | `false` | Deprecated and ignored. Apple Artifacts are never saved to hosted caches. |
| `dry-run` | `false` | Emit JSON plan without network calls or container launches. |

## Outputs

| Output | Description |
| --- | --- |
| `xtoolbox-path` | Resolved `xtoolbox` binary path. |
| `simctl-path` | `DATA/bin/simctl` on Linux or `/usr/bin/xcrun` on macOS. |
| `engine` | `podman`, `docker`, or `macos-passthrough`. |
| `runtime-path` | Linux staging directory (`DATA/runtimes/ios/<version>`), empty when no runtime is requested or on macOS. |
| `platform` | `linux-x86_64`, `macos-aarch64`, or `macos-x86_64`. |
| `read-only-dmg-mount` | `"true"` only for a verified read-only kernel DMG mount; staging a reference alone returns `"false"`. |
| `zero-xcode-input` | Always `"true"`. |
