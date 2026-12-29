# Architecture decision records

Each record states one set of related decisions, the reasons for them, and their
consequences. Start here for why `xtoolbox` is shaped the way it is.

- [0001](0001-product-scope-hard-boundary-and-simctl-parity.md): product scope,
  Hard Boundary with `xsim`, Linux-first joint v1.0 release, prefixed CLI
  default, and Apple `simctl` interface parity.
- [0002](0002-static-binary-layout-manifests-and-stores.md): single static Rust
  binary, XDG/`XTOOLBOX_HOME` layout, minisign-signed manifests, atomic swaps
  and rollback, `xtool` + isolated `swiftly` Swift management, and the
  content-addressed Apple Artifact Store.
- [0003](0003-native-app-store-connect-uploader.md): native Rust App Store
  Connect uploader (`xtoolbox upload`), Transporter.app UX, three-tier auth
  (`APP_MANAGER` auto-mint `.p8`, `myacinfo` `iris` fallback, CI `.p8`), and
  the Stage 2.2 `ASSET`-only validation spike.
- [0004](0004-xsim-oci-release-contract-and-linux-simctl.md): Stage 3 `xsim`
  OCI release pin contract, `Podman`/`Docker` engine onboarding, Linux
  `simctl`/`xsim` dispatch seam, `doctor` checks, and `apple stage-runtime` DMG
  reference protection.
- [0005](0005-project-pins-run-and-rpc-daemon.md): Stage 5.1 per-project
  `.xtool-version` pins, one-command `xtoolbox run` (with bounded cold-boot
  `FBSOpenApplicationService` retry), and `xtoolbox serve` (`0600`
  `STATE/rpc.sock` JSON RPC daemon).
- [0006](0006-macos-auto-setup-and-offline-compat-matrix.md): automatic macOS
  iOS setup (`setup`), embedded offline `compatibility.json` + validator,
  separate SDK-vs-runtime modeling, Rosetta-safe host probes, fail-closed root
  guard, and rented-Mac empirical spike gate.
- [0007](0007-environment-linking.md) (proposed) covers direct environment
  pairing, automatic LAN and Tailscale route selection, private VPN and SSH
  access, and per-client revocation without a StackFlip-hosted relay.
