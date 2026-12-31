---
title: Signing & App Store Connect
description: Sign iOS .app/.ipa bundles in pure Rust with xtoolbox sign and upload builds natively to App Store Connect with xtoolbox upload.
---

# Signing & App Store Connect

`xtoolbox` includes experimental clean-room pure-Rust App Store distribution signing (`xtoolbox sign`, needs real-world testing) and native App Store Connect `.ipa` uploads (`xtoolbox upload`), requiring zero JVM, zero Ruby, and zero macOS `Transporter.app`.

## Distribution Codesigning (`xtoolbox sign`)

::: warning Needs real-world testing
`xtoolbox sign` is currently verified only against synthetic ECDSA P-256 and RSA-2048 test fixtures and needs real-world testing before production App Store submissions. Real Apple RSA-2048 distribution certificates and `.mobileprovision` profiles, certificate chains, Apple CDHash signed attributes, RFC 3161 timestamps, universal Mach-O binaries, and nested frameworks or extensions are not yet tested or verified. Profile verification checks integrity against the profile's embedded P-256 or RSA signer before evaluating policy and does not establish Apple root CA trust.
:::

`xtoolbox sign` signs and verifies `.app` bundles on Linux or macOS without Apple's proprietary `codesign` binary:

```sh
xtoolbox sign \
  --app ./build/MyApp.app \
  --profile ./AppStore.mobileprovision \
  --cert ./distribution-cert.pem \
  --key ./distribution-key.pem \
  --output-ipa ./build/MyApp.ipa \
  --json
```

### What `xtoolbox sign` Performs

1. **Provisioning profile verification & policy checks:** Parses the `.mobileprovision` CMS `SignedData` + XML plist, verifies the profile contents against its embedded P-256 or RSA signer, and enforces App Store distribution policy (rejecting development, ad-hoc, enterprise, or expired profiles).
2. **Deterministic `_CodeSignature/CodeResources`:** Generates v2 SHA-1 + SHA-256 resource seals while refusing symlinks and path traversal.
3. **64-bit Mach-O `LC_CODE_SIGNATURE` SuperBlob:** Writes `CodeDirectory` (version `0x20400`, 4 KiB SHA-256 page hashes and special slots), XML + DER entitlements, `Requirements`, and RFC 5652 ECDSA P-256 or RSA CMS `SignedData`.
4. **Private staging & atomic swap:** Stages and verifies the signed bundle in a private directory before replacing the target atomically, keeping private key material in zeroized memory (`SecretPem`).
5. **Optional `.ipa` packaging:** When `--output-ipa <out.ipa>` is set, builds a deterministic `Payload/<App>.app` `.ipa` archive.

The distribution key can be an unencrypted P-256 PEM (SEC1 or PKCS#8) or an RSA PEM (PKCS#1 or PKCS#8, 2048 to 4096 bits). RSA signatures use PKCS#1 v1.5 with SHA-256. The separate App Store Connect upload key is still an ES256 API key.

### Verify or Dry-Run

```sh
# Verify an already-signed .app bundle (cannot be combined with --dry-run)
xtoolbox sign --app ./build/MyApp.app --verify-only --json

# Validate profile, cert, and entitlements without mutating files (no --key required)
xtoolbox sign \
  --app ./build/MyApp.app \
  --profile ./AppStore.mobileprovision \
  --cert ./distribution-cert.pem \
  --dry-run --json
```

Pass `--entitlements <file.plist>` to override the profile's entitlements. See [CLI & Schema Reference](/reference/cli-commands#signing-app-store-connect) for the full `xtoolbox sign` option list.

---

## App Store Connect Build Upload (`xtoolbox upload`)

`xtoolbox upload` inspects a signed `.ipa`, resolves the App Store Connect app by `CFBundleIdentifier`, reserves a Build Upload (`ASSET`), streams chunks in parallel with bounded retries, commits checksums, and optionally polls processing status.

```sh
# Dry run: verify IPA metadata, checksums, and local credentials with zero HTTP calls
xtoolbox upload ./build/MyApp.ipa --dry-run --json

# Upload and poll until App Store Connect finishes processing
xtoolbox upload ./build/MyApp.ipa --wait
```

Both positional (`xtoolbox upload MyApp.ipa`) and flag (`xtoolbox upload --ipa MyApp.ipa`) forms are supported.

### Authentication Modes

`xtoolbox upload` supports three credential paths without Anisette hardware spoofing:

#### 1. Team API Key (Public API v1, Recommended for CI)

Set `ASC_KEY_ID`, `ASC_PRIVATE_KEY_PATH`, and `ASC_ISSUER_ID` (or pass `--key-id`, `--private-key`, and `--issuer-id`):

```sh
export ASC_KEY_ID="AB12CD34EF"
export ASC_ISSUER_ID="00000000-0000-0000-0000-000000000000"
export ASC_PRIVATE_KEY_PATH="$HOME/.secrets/AuthKey_AB12CD34EF.p8"

xtoolbox upload ./build/MyApp.ipa --wait
```

#### 2. Individual API Key (Public API v1)

Individual App Store Connect API Keys sign JWTs with `sub: "user"` and **no** `iss` claim. Omit `ASC_ISSUER_ID`, or pass `--individual` (alias for `--key-type individual`) to ignore an inherited `ASC_ISSUER_ID`:

```sh
xtoolbox upload ./build/MyApp.ipa \
  --individual \
  --key-id "AB12CD34EF" \
  --private-key ./AuthKey_AB12CD34EF.p8 \
  --wait
```

#### 3. `iris` Web Session Cookies

Supply a `myacinfo` cookie file via `--myacinfo-file <path>`, or set `ASC_MYACINFO` (and optionally `ASC_ITCTX`). When both `--key-id`/`ASC_KEY_ID` and `--private-key`/`ASC_PRIVATE_KEY_PATH` are absent, `xtoolbox upload` selects `iris` automatically:

```sh
xtoolbox upload ./build/MyApp.ipa --mode iris --myacinfo-file ./myacinfo.txt --wait
```

::: warning Protect credentials
`xtoolbox` never logs or prints private keys, JWTs, `myacinfo` / `itctx` cookies, or presigned upload URLs/headers in stdout, stderr, or `--json` reports. Never commit `.p8` keys or cookie files to source control.
:::

### Common Upload Options

- `--wait` (`--poll-max 60`, `--poll-interval-secs 5`): poll App Store Connect until processing finishes or fails.
- `--concurrency <1..=8>` (default `4`): parallel presigned chunk `PUT` workers.
- `--checksum-algo <sha256|md5>` (default `sha256`): checksum algorithm committed in `sourceFileChecksums`.
- `--dry-run` / `--allow-unsigned`: validate IPA metadata and local credentials without network requests.

See [CLI & Schema Reference](/reference/cli-commands#signing-app-store-connect) and [ASC Environment Variables](/reference/configuration-and-env#asc-env) for the complete flag and env-var reference. *(Automatic API key minting and `AppStoreInfo.plist` generation are outside the current CLI; live Apple endpoint verification is tracked under [Release Gates](/reference/security-and-updates#release-gates-verification-transparency).)*
