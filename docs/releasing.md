# Releasing `xtoolbox`

Operator runbook for building reproducible static `xtoolbox` release tarballs,
managing the minisign signing key, pinning `xtool` and `swiftly` assets, and
promoting `nightly` and `stable` releases.

## Architectural Guardrails (ADR-001 & ADR-002)

Every release MUST uphold these non-negotiable invariants (enforced by
`tools/xtoolbox-release` and `.github/workflows/release.yml`):

1. **Zero Apple redistribution (ADR-002):** Release assets and manifests MUST
   NEVER host, mirror, or link to `Xcode.xip` or iOS simulator runtime `.dmg`
   files. `xtoolbox-release build-manifest` and `verify-release` fail hard if
   any manifest asset URL ends with `.xip` or `.dmg`.
2. **Hard Boundary with `xsim` (ADR-001):** Prior to Stage 3, the `xsim` slot
   in `manifest.json` MUST remain `"status": "preview"` with an empty `assets`
   map. `xtoolbox-release` rejects any spec that marks `xsim` as `"stable"`.
3. **Minisign trust chain (ADR-002):**
   - `install.sh` is a minimal POSIX bootstrap: it verifies the downloaded
     `xtoolbox-<os>-<arch>.tar.gz` against `SHA256SUMS`, atomically swaps
     `DATA/current`, and hands off to `xtoolbox setup --from-installer`.
   - `xtoolbox` itself compiles in `PRODUCTION_MINISIGN_PUBKEY` and refuses any
     `manifest.json` whose detached `manifest.json.minisig` signature fails
     Ed25519 verification.
4. **Secret hygiene:** Never commit `release.key` or print secret key contents
   in CI logs or `--json` output.

---

## 1. Key Generation & GitHub Secret Setup

Generate an unencrypted CI minisign Ed25519 keypair in an offline temporary
directory:

```sh
cargo run --manifest-path tools/xtoolbox-release/Cargo.toml --locked -- \
  keygen --out-dir /tmp/xtoolbox-keys --json
```

This creates three files:

- `/tmp/xtoolbox-keys/release.key` (mode `0600`): **SECRET**. Never commit this file.
- `/tmp/xtoolbox-keys/release.pub`: Standard minisign public key box.
- `/tmp/xtoolbox-keys/release.pubkey.txt`: Exact single-line base64 public key.

### Install into GitHub & Source

1. Store the full contents of `release.key` in GitHub repository secrets as
   `XTOOLBOX_MINISIGN_SECRET_KEY` (Settings -> Secrets and variables -> Actions).
2. Store a backup copy of `release.key` in StackFlip's offline password vault.
3. Update `PRODUCTION_MINISIGN_PUBKEY` in `crates/xtoolbox-core/src/manifest.rs`
   with the exact base64 string from `release.pubkey.txt`, run
   `cargo test --workspace`, and commit the public key update before cutting a
   release.
4. Securely delete `/tmp/xtoolbox-keys/release.key` from the operator machine.

To rotate keys in an emergency, re-run `keygen --out-dir <dir> --force`, update
`PRODUCTION_MINISIGN_PUBKEY`, ship a bootstrap release so users pull the new
public key, and update `XTOOLBOX_MINISIGN_SECRET_KEY`.

---

## 2. Pinning Third-Party Components (`xtool` & `swiftly`)

Because `xtool` upstream does not publish checksum files for its Linux
AppImages, `xtoolbox` pins exact SHA-256 digests and byte lengths in
`release/components.template.json` (ADR-002).

For each component update:

1. Download the upstream artifact from its official HTTPS release URL:
   - `xtool`: `https://github.com/xtool-org/xtool/releases/download/<ver>/xtool-x86_64.AppImage`
     and `xtool-aarch64.AppImage`.
   - `swift` (`swiftly`): `https://download.swift.org/swiftly/linux/swiftly-{x86_64,aarch64}.tar.gz`
     and `https://download.swift.org/swiftly/darwin/swiftly-{x86_64,aarch64}.tar.gz`.
2. Smoke-test each downloaded binary (`<tool> --version`) on a clean host or
   isolated container.
3. Record exact lowercase hex SHA-256 and byte count:
   ```sh
   sha256sum xtool-x86_64.AppImage
   wc -c < xtool-x86_64.AppImage
   ```
4. Update `release/components.template.json`:
   - Set `components.xtool.version` and `components.xtool.assets.<target>.{url,sha256,bytes}`.
   - Set `components.swift.version` and `components.swift.assets.<target>.{url,sha256,bytes}`.
   - Update `compat` rows (`SemVer` `VersionReq` rules) to record tested
     `(xtool, swift)` pairs and any known incompatibilities.
   - Keep `components.xsim.status` set to `"preview"`.
   - Bump `min_version_to_apply` only when a manifest schema or installer
     behavior requires users to re-run `install.sh` first.

---

## 3. Local Reproducible Static musl Build

Ensure the `x86_64-unknown-linux-musl` Rust target and `musl-tools` are
installed locally:

```sh
rustup target add x86_64-unknown-linux-musl
./scripts/build-release.sh --target x86_64-unknown-linux-musl --out-dir dist
```

`scripts/build-release.sh` automatically:

- Verifies the requested Rust target is installed locally (never runs network
  installs).
- Builds `xtoolbox` in `--release --locked` mode with `CARGO_INCREMENTAL=0` and
  `SOURCE_DATE_EPOCH=0`.
- Verifies static linkage on `*-unknown-linux-musl` targets via `file` and
  `ldd`, failing hard if dynamic libraries or an ELF interpreter appear.
- Packages a deterministic `dist/xtoolbox-linux-x86_64.tar.gz` containing only
  `bin/xtoolbox` (mode `0755`, mtime `0`, uid `0`, gid `0`) via
  `tools/xtoolbox-release package-tarball` and verifies safe extraction with
  `xtoolbox_core::archive::extract_tar_gz_safe`.
- Updates `dist/SHA256SUMS` atomically in the exact two-space format consumed
  by `install.sh`.

For a quick host-target build without musl (for example on macOS or local glibc
Linux development), omit `--target`:

```sh
./scripts/build-release.sh --out-dir dist
```

---

## 4. Local End-to-End Dry Run (Loopback HTTP)

You can rehearse an entire release and `install.sh` bootstrap completely
offline using a throwaway keypair:

```sh
DRY=/tmp/xtoolbox-dryrun
rm -rf "${DRY}" && mkdir -p "${DRY}/keys" "${DRY}/dist" "${DRY}/out" "${DRY}/home"

# 1. Generate a throwaway signing keypair
cargo run --manifest-path tools/xtoolbox-release/Cargo.toml --locked -- \
  keygen --out-dir "${DRY}/keys" --json

PUBKEY=$(cat "${DRY}/keys/release.pubkey.txt")

# 2. Build and package the host binary
./scripts/build-release.sh --out-dir "${DRY}/dist"

# 3. Create a loopback spec targeting only the locally built platform
cat > "${DRY}/spec.json" <<'EOF'
{
  "version": "0.1.0-dryrun.1",
  "min_version_to_apply": "0.1.0-dev",
  "release_base_url": "http://127.0.0.1:8787",
  "components": {},
  "compat": []
}
EOF

# 4. Build, sign, and self-verify the manifest and release directory
cargo run --manifest-path tools/xtoolbox-release/Cargo.toml --locked -- \
  build-manifest \
    --spec "${DRY}/spec.json" \
    --channel nightly \
    --out-dir "${DRY}/out" \
    --artifacts-dir "${DRY}/dist" \
    --secret-key "${DRY}/keys/release.key" \
    --allow-loopback-http \
    --json

cargo run --manifest-path tools/xtoolbox-release/Cargo.toml --locked -- \
  verify-release \
    --dir "${DRY}/out" \
    --channel nightly \
    --pubkey "${PUBKEY}" \
    --allow-loopback-http \
    --json

# 5. Arrange HTTP layout (<channel>/latest and <version>/{SHA256SUMS,*.tar.gz})
mkdir -p "${DRY}/www/nightly" "${DRY}/www/0.1.0-dryrun.1"
cp "${DRY}/out/nightly/latest" "${DRY}/www/nightly/latest"
cp "${DRY}/out/SHA256SUMS" "${DRY}/out/xtoolbox-"*.tar.gz "${DRY}/www/0.1.0-dryrun.1/"

# 6. Serve locally and test install.sh into an isolated XTOOLBOX_HOME
python3 -m http.server 8787 --bind 127.0.0.1 --directory "${DRY}/www" &
SRV_PID=$!
trap 'kill "${SRV_PID}" 2>/dev/null || true' EXIT

XTOOLBOX_HOME="${DRY}/home" \
XTOOLBOX_CHANNEL="nightly" \
XTOOLBOX_RELEASE_BASE_URL="http://127.0.0.1:8787" \
XTOOLBOX_SKIP_SETUP=1 \
  sh install.sh

"${DRY}/home/data/bin/xtoolbox" --version
```

---

## 5. Cutting `nightly` vs Promoting `stable`

### `nightly` Channel

1. Trigger **Actions -> Release -> Run workflow** (`workflow_dispatch`) with
   `channel: nightly`, or push a prerelease tag such as `v0.1.0-nightly.1`.
2. The workflow builds all four targets (`x86_64-unknown-linux-musl`,
   `aarch64-unknown-linux-musl`, `x86_64-apple-darwin`,
   `aarch64-apple-darwin`), signs `manifest.json` with
   `XTOOLBOX_MINISIGN_SECRET_KEY`, runs `verify-release`, and uploads the
   verified `release-bundle` artifact (and prerelease on tag push).
3. Publish `manifest.json` + `manifest.json.minisig` to
   `https://xtoolbox.dev/manifests/nightly/` and `nightly/latest` +
   `<version>/{SHA256SUMS,xtoolbox-*.tar.gz}` to `https://xtoolbox.dev/releases/`.
4. Smoke-test on clean Linux (`x86_64` and `aarch64`) and macOS machines with
   `XTOOLBOX_CHANNEL=nightly sh install.sh` and `xtoolbox doctor --json`.

### Promoting to `stable`

Promote only commits and component pins that have soaked on `nightly`:

1. Ensure `release/components.template.json` has verified production hashes for
   every `xtool` and `swift` asset (no placeholder `0000...` digests).
2. Confirm CI (`.github/workflows/ci.yml`) is green on `main`, including the
   `musl-static` job.
3. Bump `[workspace.package].version` in `Cargo.toml` if cutting a new version
   and verify `PRODUCTION_MINISIGN_PUBKEY` matches `XTOOLBOX_MINISIGN_SECRET_KEY`.
4. Tag the release commit `vX.Y.Z` (annotated tag) and push only when ready to
   publish:
   ```sh
   git tag -a v0.1.0 -m "Release xtoolbox 0.1.0"
   ```
5. After `.github/workflows/release.yml` finishes, verify the published release
   directory locally using `xtoolbox-release verify-release --channel stable`
   against `PRODUCTION_MINISIGN_PUBKEY` before updating
   `https://xtoolbox.dev/manifests/stable/` and `https://xtoolbox.dev/releases/stable/latest`.
