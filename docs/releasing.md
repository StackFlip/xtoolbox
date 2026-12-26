# Releasing `xtoolbox`

Operator runbook for building reproducible static `xtoolbox` release tarballs,
managing the minisign signing key, pinning `xtool` and `swiftly` assets, and
promoting `nightly` and `stable` releases.

## Branches and release notes

Start branches from `develop` and send normal pull requests there. When ready
to ship, merge `develop` into `main` with the commit history intact. Wait for
CI on `main`, then tag the tested commit there. Select `main` for manual release
runs. The release workflow rejects tags outside the history of `main`.
Merge any release-only fixes back into `develop`.

Preview the notes offline with `just release-notes <version>`. The
[GitHub releases](https://github.com/StackFlip/xtoolbox/releases) show the
version, change and contributor counts, up to seven highlights and a folded
changelog. Write commit subjects and PR descriptions that explain what users
can do and how to migrate. The comparison starts at the previous release tag,
preferring a previous stable tag for stable releases.

The release job adds GitHub's generated notes. If the Actions secret
`OPENAI_API_KEY` is set, it sends commit subjects and short PR excerpts to
OpenAI for highlights. Without a key or if a service fails, Git history
still supplies the notes. Use `feat:` for highlights, `fix:` and `perf:` for
counts, and `feat!:` or `fix!:` for breaking changes. A matching section in
[CHANGELOG.md](../CHANGELOG.md) is optional. Its introduction and breaking
changes stay visible above the full list.

## Architectural Guardrails (ADR-001 & ADR-002)

Every release MUST uphold these non-negotiable invariants (enforced by
`tools/xtoolbox-release` and `.github/workflows/release.yml`):

1. **Zero Apple redistribution (ADR-002):** Release assets and manifests MUST
   NEVER host, mirror, or link to `Xcode.xip` or iOS simulator runtime `.dmg`
   files. `xtoolbox-release build-manifest` and `verify-release` strip both
   `?` query strings and `#` fragments and inspect `url`, `zsync`, and `sig`
   across all components, failing hard if any URL ends with `.xip` or `.dmg`.
2. **Hard Boundary & `xsim` policy (ADR-001 & ADR-004):** Prior to Stage 3,
   the `xsim` slot in `manifest.json` remained `"status": "preview"` with an
   empty `assets` map. Starting in Stage 3 (ADR-004), `"xsim"` is `"stable"`
   with host binaries and an `oci` pin (`repository`, `tag`, `digest`,
   `image_id`, `platform`, plus `gpl_source_*`), and `xtoolbox-release` enforces
   `validate_xsim_policy` (valid host digests/sizes and non-placeholder OCI +
   GPL source fields whenever `xsim` is `"stable"`).
3. **No placeholder component pins:** `release/components.template.json` pins
   verified Linux `xtool` (`1.24.0`) and immutable `swiftly` (`1.2.0` / Swift
   `6.4.3`) assets. Both `xtoolbox-release build-manifest` and `verify-release`
   reject any asset with `bytes <= 1` or a SHA-256 starting with 48 or more
   leading zeros so placeholder digests can never ship accidentally.
4. **Minisign trust chain & CI secret isolation (ADR-002):**
   - When `minisign` is on `PATH`, `install.sh` verifies `SHA256SUMS` against
     `SHA256SUMS.minisig` before downloading the tarball. It uses the embedded
     public key unless you override it with `XTOOLBOX_MINISIGN_PUBKEY`. A missing
     or invalid signature stops the install. Without `minisign`, the installer
     warns and falls back to TLS and SHA-256. Set `XTOOLBOX_REQUIRE_SIGNATURE=1`
     to stop before downloading anything if `minisign` is unavailable.
   - `install.sh` always checks `xtoolbox-<os>-<arch>.tar.gz` against
     `SHA256SUMS`, atomically swaps `DATA/current`, and hands off to
     `xtoolbox setup --from-installer` on Linux (skipping automatic setup on
     macOS until live macOS provisioning under ADR-0006 is enabled).
   - `xtoolbox` compiles in `PRODUCTION_MINISIGN_PUBKEY` and refuses any
     `manifest.json` whose detached `manifest.json.minisig` signature fails
     Ed25519 verification.
   - In `.github/workflows/release.yml`, `sign-and-verify` compiles
     `tools/xtoolbox-release` in a dedicated step **without**
     `XTOOLBOX_MINISIGN_SECRET_KEY` in its environment, then invokes the
     pre-built binary directly with `--require-production-pubkey` on
     `build-manifest` and `--use-production-pubkey --verify-binary-format --require-static-linux`
     on `verify-release` so CI always verifies against the compiled-in
     `PRODUCTION_MINISIGN_PUBKEY` rather than a key derived from the secret.
   - `verify-release` enforces the exact release-directory file set, verifies
     compressed tarball sizes and SHA-256 digests against `SHA256SUMS` and
     `manifest.json` before decompressing or extracting (using temporary
     directories under `std::env::temp_dir()`), and checks ELF `e_machine` /
     absence of `PT_INTERP` on static Linux targets plus Mach-O CPU types on
     macOS targets.
5. **Secret hygiene:** Never commit `release.key` or print secret key contents
   in CI logs or `--json` output.

---

## 1. Key Generation & GitHub Secret Setup

Generate an unencrypted CI minisign Ed25519 keypair in an offline temporary
directory:

```sh
cargo run --manifest-path tools/xtoolbox-release/Cargo.toml --locked -- \
  keygen --out-dir /tmp/xtoolbox-keys --json
```

This writes `release.pub` and `release.pubkey.txt` before atomically committing
`release.key` (cleaning up newly written files if any step fails):

- `/tmp/xtoolbox-keys/release.key` (mode `0600`): **SECRET**. Never commit this file.
- `/tmp/xtoolbox-keys/release.pub`: Standard minisign public key box.
- `/tmp/xtoolbox-keys/release.pubkey.txt`: Exact single-line base64 public key.

### Install into GitHub & Source

1. Store the full contents of `release.key` in GitHub repository secrets as
   `XTOOLBOX_MINISIGN_SECRET_KEY` (Settings -> Secrets and variables -> Actions).
2. Store a backup copy of `release.key` in StackFlip's offline password vault.
3. Copy the exact base64 string from `release.pubkey.txt` into both
   `PRODUCTION_MINISIGN_PUBKEY` in `crates/xtoolbox-core/src/manifest.rs` and
   the default for `XTOOLBOX_MINISIGN_PUBKEY` in `install.sh`. Run
   `cargo test --workspace` and `./scripts/build-release.sh --dry-run-matrix`,
   then commit both changes together before cutting a release.
4. Securely delete `/tmp/xtoolbox-keys/release.key` from the operator machine.

For key rotation, re-run `keygen --out-dir <dir> --force` and repeat steps 1
through 4 with the new keypair. Update both `PRODUCTION_MINISIGN_PUBKEY` in
`manifest.rs` and the `XTOOLBOX_MINISIGN_PUBKEY` default in `install.sh`.
Publish the updated installer with the bootstrap release so existing users
can re-run it to obtain a Toolbox that trusts the new key.

---

## 2. Pinning Third-Party Components (`xtool` & `swiftly`)

Because `xtool` upstream does not publish checksum files for its Linux
AppImages, `xtoolbox` pins exact SHA-256 digests and byte lengths in
`release/components.template.json` (ADR-002). Both `build-manifest` and
`verify-release` reject placeholder `bytes <= 1` or leading-zero (`0000...`)
digests before signing.

For each component update (Linux `x86_64` and `aarch64` first; macOS managed
component pins follow the Linux-first Joint v1.0 release):

1. Download each upstream Linux artifact from its official HTTPS release URL:
   - `xtool`: `https://github.com/xtool-org/xtool/releases/download/<ver>/xtool-x86_64.AppImage`
     and `xtool-aarch64.AppImage`.
   - `swift` (`swiftly`): immutable versioned archives
     `https://download.swift.org/swiftly/linux/swiftly-<ver>-x86_64.tar.gz` and
     `https://download.swift.org/swiftly/linux/swiftly-<ver>-aarch64.tar.gz`
     (avoid floating `swiftly-{arch}.tar.gz` URLs so pinned SHA-256 hashes do
     not drift when `swiftly` publishes a new release).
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
   - Update `advisories` rows when a pinned or older Component version is known
     to be broken: `known_bad` is a `SemVer` `VersionReq`, `min_known_good` the
     first fixed version, and `reason` one line shown to users by `xdev`.
   - Set `components.xsim` (`version`, `status: "stable"`, `assets.<target>`, and
     matching `oci` digest/image ID/GPL source pin from `xsim` Stage 4.4) when
     cutting Joint v1.0 releases.
   - Bump `min_version_to_apply` only when a manifest schema or bootstrap
     behavior requires users to re-run `install.sh` first.

---

## 3. Local Reproducible Static musl Build

Ensure the `x86_64-unknown-linux-musl` Rust target and `musl-tools` are
installed locally:

```sh
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc \
  ./scripts/build-release.sh --target x86_64-unknown-linux-musl --out-dir dist
```

`scripts/build-release.sh` automatically:

- Accepts only the four canonical release triples by default
  (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
  `x86_64-apple-darwin`, `aarch64-apple-darwin`), refusing glibc Linux targets
  unless `--allow-glibc-dev` is explicitly passed for local development.
- Verifies the requested Rust target is installed locally (never runs network
  installs) and honors `CARGO_TARGET_DIR` when set.
- Builds `xtoolbox` in `--release --locked` mode with `CARGO_INCREMENTAL=0` and
  `SOURCE_DATE_EPOCH=0`.
- Verifies static linkage on `*-unknown-linux-musl` targets via `file` and
  `ldd`, failing hard if dynamic libraries or an ELF interpreter appear.
- When `--expected-version <ver>` is passed (always passed by CI release
  builds), executes the built binary with `--version` and asserts it prints
  `xtoolbox <ver>`.
- Packages a deterministic `dist/xtoolbox-linux-x86_64.tar.gz` containing only
  `bin/xtoolbox` (mode `0755`, mtime `0`, uid `0`, gid `0`) via
  `tools/xtoolbox-release package-tarball` and verifies safe extraction with
  `xtoolbox_core::archive::extract_tar_gz_safe`.
- Refuses symlinked `SHA256SUMS`, serializes writes (`flock` when available,
  bounded directory lock fallback otherwise), and updates `dist/SHA256SUMS`
  atomically in the exact two-space format consumed by `install.sh`.

For a quick local glibc Linux dry run without musl, pass `--allow-glibc-dev`
explicitly (emits a stderr warning and is never for production releases):

```sh
./scripts/build-release.sh --allow-glibc-dev --out-dir dist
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

# 2. Build and package the host binary (--allow-glibc-dev for local glibc Linux hosts)
./scripts/build-release.sh --allow-glibc-dev --out-dir "${DRY}/dist"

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

# 5. Serve the signed checksums alongside the versioned tarballs.
mkdir -p "${DRY}/www/nightly" "${DRY}/www/0.1.0-dryrun.1"
cp "${DRY}/out/nightly/latest" "${DRY}/www/nightly/latest"
cp "${DRY}/out/SHA256SUMS" "${DRY}/out/SHA256SUMS.minisig" \
  "${DRY}/out/xtoolbox-"*.tar.gz "${DRY}/www/0.1.0-dryrun.1/"

# 6. Serve locally and test install.sh into an isolated XTOOLBOX_HOME
python3 -m http.server 8787 --bind 127.0.0.1 --directory "${DRY}/www" &
SRV_PID=$!
trap 'kill "${SRV_PID}" 2>/dev/null || true' EXIT

# Wait for the server to accept connections before starting the installer.
curl -fs --retry 5 --retry-connrefused --retry-delay 1 --max-time 2 \
  -o /dev/null http://127.0.0.1:8787/nightly/latest &&
XTOOLBOX_HOME="${DRY}/home" \
XTOOLBOX_CHANNEL="nightly" \
XTOOLBOX_RELEASE_BASE_URL="http://127.0.0.1:8787" \
XTOOLBOX_MINISIGN_PUBKEY="${PUBKEY}" \
XTOOLBOX_SKIP_SETUP=1 \
  sh install.sh

"${DRY}/home/data/bin/xtoolbox" --version
```

---

## 5. Cutting `nightly` vs Promoting `stable`

### `nightly` Channel

1. Note that `workflow_dispatch` runs build and verify unpublished CI artifacts
   only (leaving `version` empty builds the current `Cargo.toml` version as a
   dry-run, while passing an explicit non-prerelease `version` creates verified
   artifacts usable as `release_run_id` for `.github/workflows/promote.yml`).
   Within `release.yml`, only `push` events on `v*` tags publish GitHub Releases
   and CDN updates; exact `vX.Y.Z-dev` tags are rejected because exact `-dev`
   builds default to the `stable` channel. Before pushing a tagged nightly (such as
   `v0.1.0-nightly.1`) or passing an explicit `version` to
   `workflow_dispatch`, bump `[workspace.package].version` in `Cargo.toml` plus
   `[package].version` in `apps/xtoolbox-app/Cargo.toml` and
   `apps/xtoolbox-apple-auth/Cargo.toml`, refresh all four affected Cargo
   lockfiles (`Cargo.lock`, `apps/xtoolbox-app/Cargo.lock`,
   `apps/xtoolbox-apple-auth/Cargo.lock`, and `tools/xtoolbox-release/Cargo.lock`
   which locks the `xtoolbox-core` path dependency), and verify cleanly with
   `just check` and `--locked`.
2. `.github/workflows/release.yml` runs six jobs:
   - `prepare` (`contents: read`): resolves and validates strict SemVer 2.0.0
     `version` (defaulting an empty `workflow_dispatch` version to
     `Cargo.toml`'s `[workspace.package].version`), `channel`, and `spec_path`
     (rejecting prerelease versions on `stable`), and always asserts
     `Cargo.toml` (`[workspace.package].version`), `apps/xtoolbox-app/Cargo.toml`,
     and `apps/xtoolbox-apple-auth/Cargo.toml` all match `version`.
   - `build` (`contents: read`): builds all four static/Darwin CLI targets
     (`x86_64-unknown-linux-musl` on `ubuntu-latest`, native
     `aarch64-unknown-linux-musl` on `ubuntu-24.04-arm`, and
     `x86_64-apple-darwin` / `aarch64-apple-darwin` on `macos-latest`), passing
     `--expected-version` on every build.
   - `build-desktop` (`contents: read`): builds all four `xtoolbox-app` +
     `xtoolbox-apple-auth` desktop archives (`linux-x86_64` on `ubuntu-22.04`,
     `linux-aarch64` on `ubuntu-22.04-arm`, `macos-x86_64` on `macos-15-intel`,
     `macos-aarch64` on `macos-latest`) via `scripts/build-desktop-release.sh`
     with `--expected-version` and uploads each per-target archive + `SHA256SUMS`.
   - `sign-and-verify` (`contents: read`): pre-builds `tools/xtoolbox-release`
     without the signing secret, verifies per-target desktop checksums and
     stages all four desktop tarballs, then invokes the built binary with
     `XTOOLBOX_MINISIGN_SECRET_KEY`, `--require-production-pubkey`,
     `verify-release --use-production-pubkey --verify-binary-format --require-static-linux`,
     `sign-desktop --version <ver> --require-production-pubkey --require-all-targets`
     (which requires an absent or empty `--out-dir` and stages/self-verifies
     before committing),
     and `verify-desktop --expected-version <ver> --use-production-pubkey --require-all-targets`
     against compiled-in `PRODUCTION_MINISIGN_PUBKEY`, and uploads both verified
     `release-bundle` and `desktop-bundle` artifacts. `release/components.template.json`
     keeps `min_version_to_apply: "0.1.0-0"` so `0.1.0-nightly.*` releases can
     install and self-update cleanly.
   - `publish` (`contents: write`, `pull-requests: read`, `push` on `refs/tags/v*` only)
     generates [release notes](#branches-and-release-notes), downloads both
     verified bundles and creates the GitHub Release (attaching CLI tarballs,
     `.zsync` sidecars, `SHA256SUMS{.minisig}`, `manifest.json{.minisig}`,
     all four desktop `xtoolbox-app-<os>-<arch>.tar.gz` archives,
     `xtoolbox-app-SHA256SUMS{.minisig}`, and `<channel>/latest`, marked
     `--prerelease` for `nightly`).
   - `publish-cdn` (`push` on `refs/tags/v*` only): invokes
     `.github/workflows/publish-cdn.yml` with both `artifact_name` and
     `desktop_artifact_name`.
3. Publish `manifest.json` and `manifest.json.minisig` to
   `https://xtoolbox.dev/manifests/nightly/`. Under `https://xtoolbox.dev/releases/`,
   publish `SHA256SUMS`, `SHA256SUMS.minisig`, CLI tarballs, `.zsync` sidecars,
   desktop `xtoolbox-app-*.tar.gz` archives, and `xtoolbox-app-SHA256SUMS{.minisig}`
   in `<version>/` before updating `nightly/latest`.
4. Smoke-test on clean Linux (`x86_64` and `aarch64`) and macOS machines with
   `XTOOLBOX_CHANNEL=nightly sh install.sh` and `xtoolbox doctor --json`.

### Promoting to `stable`

A `stable` release can be cut either by **direct `vX.Y.Z` tag push** (below)
or by promoting a **soaked, non-prerelease (`X.Y.Z`) `nightly` release-candidate**
via `.github/workflows/promote.yml`. Strict SemVer prereleases (`X.Y.Z-...`) are
always rejected on `stable`.

### Automated Promotion (`xtoolbox-release promote` & `.github/workflows/promote.yml`)

1. Run `.github/workflows/release.yml` via `workflow_dispatch` with
   `channel: nightly` and a non-prerelease `version` (e.g. `0.1.0`, matching
   `Cargo.toml`, `apps/xtoolbox-app/Cargo.toml`, and
   `apps/xtoolbox-apple-auth/Cargo.toml`) so the resulting verified
   `release-bundle-nightly-<version>` and `desktop-bundle-nightly-<version>`
   artifacts can soak before promotion.
2. Trigger `.github/workflows/promote.yml` via `workflow_dispatch` with
   `release_run_id` (the verified `release.yml` run ID) and the same
   non-prerelease `version` (`X.Y.Z`). The workflow validates strict SemVer
   2.0.0 and rejects prerelease versions, downloads both artifacts with
   `gh run download`, promotes `nightly-in` to `stable-out`, runs
   `verify-desktop --expected-version <ver> --use-production-pubkey --require-all-targets`
   on `desktop-in` (where `verify-desktop --use-production-pubkey` performs the
   cryptographic Ed25519 signature check against the compiled-in production
   key, and `publish-r2.mjs` performs an independent structural and
   `xtoolbox-app:<version>` trusted-comment check before uploading), enforces the
   ADR-002 zero-`.xip`/`.dmg` check, and (when `publish_to_cdn` is enabled) invokes
   `.github/workflows/publish-cdn.yml` with both `artifact_name` and
   `desktop_artifact_name`.
3. To run the CLI promotion step locally, stage `manifest.json`,
   `manifest.json.minisig`, `SHA256SUMS`, `SHA256SUMS.minisig`, the tarballs,
   their `.zsync` sidecars and `nightly/latest` in `nightly-in/`. With the
   signing secret available in the environment, run
   ```sh
   xtoolbox-release promote \
     --from-dir nightly-in \
     --out-dir stable-out \
     --use-production-pubkey \
     --secret-key-env XTOOLBOX_MINISIGN_SECRET_KEY \
     --require-production-pubkey \
     --verify-binary-format \
     --require-static-linux \
     --json
   ```

`xtoolbox-release promote` verifies both nightly signatures, tarball digests
and `.zsync` sidecars. The flags above also check ELF and Mach-O formats.
Promotion rejects any prerelease `xtoolbox.version`, copies verified tarballs
and sidecars unchanged, preserves `SHA256SUMS` unchanged and reuses verified
`SHA256SUMS.minisig` when signing with the same key (re-signing only on key
rotation), preserves `xtoolbox`, `components` (including `xsim.oci`) and
`compat`, sets `channel` to `stable`, refreshes `published_at`, writes
`stable/latest`, re-signs `manifest.json`, stages and self-verifies the
promoted bundle in a temporary directory before committing `stable-out/`
(with transactional rollback when committing into a pre-existing directory;
preflight rejects any stale managed release archive, `.zsync` sidecar, or
opposite-channel directory absent from the promoted bundle; and if rollback
restoration itself fails, unrecovered originals are preserved on disk and their
backup directory path is reported in the error). Use a fresh or empty
`stable-out/` if running standalone `verify-release` afterward, since
`verify-release` rejects unrelated entries too.

### Direct Stable Tagging (`release.yml`)

Alternatively, to cut a `stable` release directly from a git tag:

1. Ensure `release/components.template.json` has verified production hashes,
   immutable URLs, and exact byte lengths for every `xtool`, `swift`, `xsim`,
   and `xdev` asset (no placeholder `0000...` digests or `bytes: 1` entries, which
   `build-manifest` rejects).
2. Confirm CI (`.github/workflows/ci.yml`) is green on `main`, including the
   `musl-static` job.
3. Bump `[workspace.package].version` in `Cargo.toml` plus `[package].version`
   in `apps/xtoolbox-app/Cargo.toml` and `apps/xtoolbox-apple-auth/Cargo.toml`
   to match the tag version, refresh all four affected lockfiles (`Cargo.lock`,
   `apps/xtoolbox-app/Cargo.lock`, `apps/xtoolbox-apple-auth/Cargo.lock`, and
   `tools/xtoolbox-release/Cargo.lock`), verify cleanly with `just check` and
   `--locked`, and confirm `PRODUCTION_MINISIGN_PUBKEY` matches
   `XTOOLBOX_MINISIGN_SECRET_KEY`.
4. Tag the release commit `vX.Y.Z` (annotated tag) and push only when ready to
   publish:
   ```sh
   git tag -a v0.1.0 -m "Release xtoolbox 0.1.0"
   ```
5. After `.github/workflows/release.yml` finishes, verify the published CLI and
   desktop release directories locally using
   `xtoolbox-release verify-release --dir <dir> --channel stable --use-production-pubkey --verify-binary-format --require-static-linux`
   and `xtoolbox-release verify-desktop --dir <desktop-dir> --expected-version <ver> --use-production-pubkey --require-all-targets`.

---

## 6. Deploying to `xtoolbox.dev` (Cloudflare Pages + R2 + Edge Worker)

`xtoolbox.dev` pairs **Cloudflare Pages** (VitePress docs in `site/`) with a
route-scoped **Cloudflare Worker** (`infra/cloudflare-worker/`) backed by an R2
bucket (`xtoolbox-releases`) for `/install.sh`, `/releases/*`, `/manifests/*`,
and the cookieless EU PostHog reverse proxy (`/e/*`).

### One-Time Cloudflare Provisioning

1. Add `xtoolbox.dev` to Cloudflare DNS (proxied) and verify HTTPS is active
   (`.dev` requires HSTS/TLS everywhere).
2. Create the R2 bucket, Pages project, and deploy the Worker:
   ```sh
   npx wrangler login
   npx wrangler r2 bucket create xtoolbox-releases
   npx wrangler pages project create xtoolbox-dev --production-branch=main
   npx wrangler deploy --config infra/cloudflare-worker/wrangler.toml
   ```
3. Attach the custom domain `xtoolbox.dev` to the `xtoolbox-dev` Pages project
   in the Cloudflare dashboard (**Workers & Pages -> xtoolbox-dev -> Custom
   domains**). Because `wrangler.toml` scopes top-level Worker `routes` strictly
   to `/install.sh`, `/releases/*`, `/manifests/*`, and `/e/*`, all other paths
   go directly to Cloudflare Pages.
4. Create a scoped Cloudflare API token with permissions:
   - **Account -> Workers R2 Storage: Edit**
   - **Account -> Workers Scripts: Edit**
   - **Account -> Cloudflare Pages: Edit**
   - **Zone -> Cache Purge: Purge** (scoped to `xtoolbox.dev`)
   Also create an R2 S3 API token (**R2 -> Manage R2 API Tokens -> Object Read & Write**,
   scoped to `xtoolbox-releases`) so immutable versioned objects (`releases/<version>/*`)
   are written atomically via conditional `PUT` (`If-None-Match: *`) against Cloudflare R2's
   S3-compatible API (`https://<account_id>.r2.cloudflarestorage.com`).
5. Configure GitHub repository settings (**Settings -> Secrets and variables ->
   Actions**):
   - **Secrets:** `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`,
     `CLOUDFLARE_ZONE_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`
   - **Variables:** `VITE_POSTHOG_KEY` (public `phc_...` token from the EU
     `xtoolbox-web` PostHog project; optional—analytics stay disabled when unset)

### Automated Publishing & Ordering

- **Docs & Edge Worker (`.github/workflows/deploy-site.yml`):** Automatically
  verifies and deploys `site/.vitepress/dist` and `infra/cloudflare-worker` on
  pushes to `main` once Cloudflare secrets are configured. Use
  `workflow_dispatch` with `sync_install_sh: true` to push a standalone
  `install.sh` update.
- **Release & Promotion CDN Publish (`.github/workflows/publish-cdn.yml` &
  `infra/cloudflare-worker/scripts/publish-r2.mjs`):** Called automatically by
  `.github/workflows/release.yml` on `v*` tag pushes (both CLI `artifact_name`
  and desktop `desktop_artifact_name`) and by `.github/workflows/promote.yml`
  (when `publish_to_cdn` is enabled), and invocable standalone via
  `workflow_dispatch` (`release_tag`) for any verified GitHub Release tag
  (automatically partitioning CLI assets and desktop archives/`xtoolbox-app-SHA256SUMS{.minisig}`
  and passing `--desktop-dir` whenever present; standalone `release_tag` runs
  validate strict SemVer, reject exact `-dev` and prereleases on `stable`, and
  verify exact equality between `${RELEASE_TAG#v}`, the authenticated CLI
  version, and the desktop bundle version before any R2 upload). Uploads strictly in order
  (`releases/<version>/*` + `manifests/<channel>/generations/<sha256>/manifest.json{.minisig}`
  -> `install.sh` -> atomic `manifests/<channel>/current.json` generation pointer
  -> `releases/<channel>/latest`) and purges only the mutable URLs from
  Cloudflare edge cache; the Worker serves `X-Manifest-Generation` and supports
  immutable `?generation=<sha256>` retrieval so clients pin `manifest.json.minisig`
  to the exact fetched manifest generation.

### Live Verification After First Publish

```sh
# 1. Installer reachable at both canonical and setup-xsim paths
curl -fsSI https://xtoolbox.dev/install.sh
curl -fsSI https://xtoolbox.dev/releases/install.sh

# 2. HTTP Range (206), Content-Range, strong ETag, no Content-Encoding
curl -fsS -D - -o /dev/null -H 'Range: bytes=0-4095' \
  https://xtoolbox.dev/releases/<ver>/xtoolbox-linux-x86_64.tar.gz

# 3. Signed manifest pair + ADR-002 guardrail (must return 403)
curl -fsSI https://xtoolbox.dev/manifests/stable/manifest.json
curl -fsSI https://xtoolbox.dev/manifests/stable/manifest.json.minisig
curl -sS -o /dev/null -w '%{http_code}\n' \
  https://xtoolbox.dev/releases/<ver>/Xcode.xip
```
