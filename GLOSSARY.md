# xtoolbox

A single-binary iOS development toolbox manager for Linux (with macOS passthrough),
built in Rust by StackFlip (`xtoolbox.dev`). This glossary fixes the words used in
code, docs, and discussion.

## Language

**Toolbox**:
The `xtoolbox` CLI executable and core library as a whole.
_Avoid_: launcher, wrapper, installer (when the ongoing manager is meant)

**Component**:
A versioned unit managed by the Toolbox: `xtoolbox` itself, `xtool`, `swift`,
`xsim`, and `xdev`.
_Avoid_: plugin, module, package (when a managed toolchain unit is meant)

**iOS Build Tools**:
The developer-facing setup and readiness capability for building iOS apps:
managed `xtool` and `swift` Components together with required host
dependencies (`usbmuxd` and OS Keyring on Linux). Reserve **Component** for
the individually versioned Toolbox units themselves.
_Avoid_: Core Components, core toolchains (when host dependencies are included)

**Manifest**:
The minisign-signed JSON document (`manifest.json`) published per Channel that pins
a tested set of Component versions, asset URLs, byte sizes, SHA-256 hashes, and
compatibility rules.
_Avoid_: lockfile, index (for component releases), release catalog

**Channel**:
A release stream for Manifests: `stable` or `nightly`.
_Avoid_: track, branch, tier

**Pin**:
A user-configured override in `config.toml` that holds one Component at a specific
version instead of following the Channel's Manifest.
_Avoid_: lock, freeze, override

**Shim**:
A symlink inside `DATA/bin` pointing to the active `xtoolbox` binary that
dispatches behavior by inspecting `argv[0]` (`xdev`, `xsim`, `xtool`, `swift`,
`simctl`). Default `DATA/bin` setup exposes `xtoolbox`, `xdev`, and `xsim`,
while `xtool`, `swift`, and `simctl` remain prefixed (`xtoolbox xtool`,
`xtoolbox swift`, `xtoolbox simctl`) unless opted in via `xtoolbox env on`.
_Avoid_: proxy, alias, stub (when the active dispatcher is meant)

**Activation**:
Making a verified, staged Component version active via a single atomic filesystem
rename (`active.json.tmp` over `active.json`, or `current.new` over `current`).
_Avoid_: switch, apply, promote (for local installs)

**Rollback**:
An offline Activation that restores the version recorded in `previous.json` without
downloading anything.
_Avoid_: downgrade, revert, undo

**Apple Artifact**:
An official Apple archive -- specifically `Xcode.xip` or an iOS simulator
runtime DMG -- acquired either via direct download from Apple's official CDN
(`xcodes` / `MobileAsset` models) or manual `apple import`. Never
hosted/redistributed by `xtoolbox`, never modified.
_Avoid_: SDK bundle, hosted Apple mirror, image (when ambiguous with OCI images)

**Apple Artifact Store**:
The content-addressed directory tree (`DATA/apple/blobs/sha256/<hash>` plus
`DATA/apple/index.json`) holding imported Apple Artifacts and tracking references.
_Avoid_: Apple cache, blob cache (blobs are user data, never silently evicted)

**Simctl Interface**:
Apple's `xcrun simctl` command-line specification (subcommands, flags, exit codes,
and JSON/text outputs). `xtoolbox simctl` and the `simctl` Shim implement this
specification rather than inventing a custom CLI.
_Avoid_: xsim CLI (for simulator commands), custom simulator commands

**Build Upload**:
The native Rust `.ipa` submission workflow (`xtoolbox upload`) targeting App Store
Connect's Build Uploads API v1 or `iris` web endpoints.
_Avoid_: Transporter wrapper, altool shim

**ASC Key**:
An App Store Connect API key (`AuthKey_<KEYID>.p8`: Key ID, Issuer ID, and PKCS#8
EC P-256 private key PEM) used to sign short-lived ES256 JWTs, compatible with
`xtool`'s `ASCKey`.
_Avoid_: Apple token, API secret

**Hard Boundary**:
The architectural rule prohibiting any coupling between `xtoolbox` and `xsim`
container internals, Darling prefixes, Vulkan/GPU stacks, or host `/mnt/DATA`
SMR disk paths outside the documented manifest, CLI dispatch (`simctl`/`xsim`),
and `XSIM_*` environment contract (ADR-001, ADR-004).
_Avoid_: soft separation, temporary split
