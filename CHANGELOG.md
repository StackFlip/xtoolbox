# Changelog

See [GitHub Releases](https://github.com/StackFlip/xtoolbox/releases) for the generated changelog. This file holds optional [upgrade instructions and highlights](docs/releasing.md#branches-and-release-notes).

## 0.1.0-preview.4

Preview 4 is a major update across `xtoolbox`, `xsim`, and `xdev`. Run `xtoolbox update` to upgrade all of them together, then review the breaking changes below. Full simulator and build details are in the [xsim](https://github.com/StackFlip/xsim/releases/tag/v0.1.0-preview.4) and [xdev](https://github.com/StackFlip/xdev/releases/tag/v0.1.0-preview.4) release notes.

### Breaking changes

- **Simulators are now isolated from host ports.** `xdev` opens the Metro port automatically, but any other local service (such as an API server) must be exposed at boot, for example with `XSIM_ALLOW_HOST_PORTS=3000,8081`.
- **Apps in existing simulators start with clean data directories.** Every app now gets its own data container instead of sharing one across the simulator, so data saved in Preview 3 simulators will not carry over.
- **Installed simulator runtimes need a refresh.** Shut down your simulators and run `xsim setup --pull --refresh-runtimes`.
- **`xdev` device selection and release symbols changed.** Running `xdev run:ios -d` without a device name now opens an interactive picker instead of choosing silently, and Linux release builds now write debug symbols to a separate `<name>.dSYMs` folder beside the `.ipa`.

### Added

- `xtoolbox symbolicate` now resolves source files, line numbers, and inlined functions from `.dSYM` bundles, auto-detecting a `.dSYM` beside an app binary and accepting a directory of `.dSYM` bundles with `--binary`.
- `xtoolbox apple list` and the desktop app now flag simulator DMGs that are no longer needed once their prepared runtime exists, and `xtoolbox apple remove` lets you delete them to reclaim about 10 GB.
- The desktop app offers to update your simulator runtimes when a new `xsim` version needs it, on the Overview and Simulators pages. This needs no download from Apple.
- `xtoolbox update xtool --upstream` installs a new upstream `xtool` release before it has been verified in the manifest, with `xtoolbox status` marking those installs clearly.
- `xtool` updates can now ship through the signed manifest without waiting for a new `xtoolbox` release, and the manifest can carry advisories for known-bad versions so `xdev` warns you before a build.
- `xtoolbox env on` now also adds an `xcrun` command on Linux, so tools and scripts that call `xcrun simctl` work without changes.
- The `setup-xsim` GitHub action can prepare the simulator runtime with `prepare-runtime: "true"`, so later steps can boot simulators, and it installs from the `nightly` channel by default because `stable` has no releases yet.

### Changed

- `xtoolbox sign` uses less memory and CPU when signing apps with large executables.
- Updated the bundled `xtool` release to 1.26.0, which fixes Apple sign-in. `xtool` 2.x is not supported yet.

### Fixed

- `--help` now works on every `xtoolbox` command instead of failing as an unknown option on commands such as `setup`, `install`, and `doctor`.
- Interrupted `xtoolbox apple import` runs no longer leave up to 10 GB of partial files behind or risk losing a moved file before the index is saved.
- Failing subprocesses now flush their final lines of output to the terminal before exiting, so the failure reason stays visible.
