---
status: proposed
date: 2026-12-02
owner-approved: false
---

# Native Rust App Store Connect uploader (`xtoolbox upload`)

`xtoolbox upload` delivers a native, pure-Rust `.ipa` uploader for App Store
Connect and TestFlight with `Transporter.app`-grade UX—zero JVM, zero Ruby or
`fastlane`, zero `iTMSTransporter`, and zero Anisette device spoofing.

## Context

On macOS, developers drag an `.ipa` into `Transporter.app` (sign in with Apple
Account → select app → deliver) or invoke `xcrun altool` / `notarytool`. On
Linux, there is no first-class uploader:

- Apple's legacy `iTMSTransporter` relies on a bundled JVM and platform-specific
  tooling that breaks or requires macOS-oriented packaging.
- `fastlane pilot` / `deliver` pulls in Ruby and ultimately delegates binary
  uploads to `iTMSTransporter` or macOS tools.
- Developers building iOS apps on Linux—whether using externally signed `.ipa`
  files (for example EAS or CI-signed builds) today or future `xtool` App Store
  distribution signing post-v1—still hit a macOS wall at the last mile of
  getting a build into TestFlight.

Meanwhile, Apple's official **App Store Connect Build Uploads API v1**
(`/v1/buildUploads` and `/v1/buildUploadFiles`) provides a modern JSON + presigned
chunked-PUT upload protocol that maps cleanly onto standard Rust HTTP and ECDSA
P-256 crates, and `xtool` already defines a clean `ASCKey` model (`id`,
`issuerID`, PKCS#8 P-256 `pem` signing ES256 JWTs with 15-minute TTL and
`aud: "appstoreconnect-v1"`).

## Decisions

### 1. Transporter.app user experience

`xtoolbox upload <path.ipa>` provides a guided, deterministic workflow (with full
`--json` support for scripts and the post-v1 GUI):

1. **Sign in with Apple Account** (or reuse stored credentials / explicit CI
   `.p8` key).
2. **Local `.ipa` pre-flight** before any network upload:
   - Bounded ZIP archive inspection (reject path traversal, zip bombs, and
     oversized metadata).
   - Parse `Payload/*.app/Info.plist` for `CFBundleIdentifier`,
     `CFBundleShortVersionString`, `CFBundleVersion`, and platform
     (`DTPlatformName` / `CFBundleSupportedPlatforms`).
   - Verify basic distribution readiness (`Payload/*.app/_CodeSignature`,
     `embedded.mobileprovision` presence) so broken archives fail locally in
     milliseconds.
3. **Select Team and Project (App):** auto-match the App Store Connect app from
   `CFBundleIdentifier` (prompting only if multiple teams match or no cached
   team is selected).
4. **Chunked upload:** create the upload reservation, stream chunks directly from
   disk using fixed-size buffers with bounded concurrency and per-chunk retries,
   computing required checksums on the fly, then commit the upload file.
5. **Processing status:** poll `GET /v1/buildUploads/{id}` with a bounded
   timeout and backoff until Apple reports `PROCESSING` / `COMPLETE` / `FAILED`,
   printing Apple's structured diagnostics (`infos`, `warnings`, `errors`).
   Support `--no-wait` to exit as soon as upload commit succeeds.

### 2. Three-tier authentication strategy (zero Anisette spoofing)

`xtoolbox upload` supports three authentication paths, selecting the strongest
official API path automatically:

| Tier | User / Environment | Auth mechanism | Upload endpoint | 2FA frequency |
| --- | --- | --- | --- | --- |
| **1. Interactive Admin (primary)** | Interactive developer with Admin / Account Holder role | Apple Account web IDMSA login + 2FA → auto-mint scoped `.p8` ASC Key in OS keyring | Public `https://api.appstoreconnect.apple.com/v1/buildUploads` (ES256 JWT) | Once (at key mint) |
| **2. Interactive Non-Admin (fallback)** | Interactive developer with Developer / App Manager role (cannot mint keys) | Apple Account web IDMSA login + 2FA → `myacinfo` session cookie in OS keyring | Web `https://appstoreconnect.apple.com/iris/v1/...` (`myacinfo` cookie) | Only when session expires |
| **3. Headless / CI** | CI runners or users with an existing `.p8` key | Explicit `.p8` key via flags or env (`ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_PRIVATE_KEY_PATH`) | Public `https://api.appstoreconnect.apple.com/v1/buildUploads` (ES256 JWT) | Never |

Key design properties:

- **Zero Anisette spoofing:** web IDMSA login uses Apple's standard browser
  sign-in and 2FA flow to obtain `myacinfo`—no fake macOS hardware headers or
  remote Anisette servers.
- **Full `xtool` `ASCKey` compatibility:** auto-minted and user-supplied `.p8`
  keys follow Apple's standard `AuthKey_<KEYID>.p8` PKCS#8 EC P-256 PEM format
  with 10-character Key ID (`kid`) and UUID Issuer ID (`iss`), generating ES256
  JWTs (`alg: "ES256"`, `typ: "JWT"`, `aud: "appstoreconnect-v1"`, 15-minute TTL
  with 2-minute renewal margin), matching `xtool`'s `ASCKey.swift`.
- **Credential security:** passwords and 2FA codes are never stored on disk;
  minted `.p8` keys and `myacinfo` session cookies live in the OS keyring
  (Linux D-Bus Secret Service / macOS Keychain). Credentials, cookies, JWTs, and
  presigned upload URLs/headers are redacted from all logs and `--json` output.

### 3. Upload protocol and HTTP transport discipline

The upload sequence targets App Store Connect Build Uploads v1:

1. `POST /v1/buildUploads` with app relationship, `cfBundleShortVersionString`,
   `cfBundleVersion`, and `platform` (for example `IOS`).
2. `POST /v1/buildUploadFiles` with `buildUpload` relationship, `assetType: "ASSET"`,
   `uti: "com.apple.ipa"`, `fileName`, and `fileSize`.
3. Execute Apple's returned `uploadOperations` (each specifies `method: "PUT"`,
   `url`, `offset`, `length`, and `requestHeaders`) by reading slices from the
   local `.ipa` file with fixed buffers, bounded parallelism, and idempotent
   retry on transient 5xx / timeout errors.
4. `PATCH /v1/buildUploadFiles/{id}` with `uploaded: true` and
   `sourceFileChecksums` (streaming MD5 and/or SHA-256 computed during upload).
5. `GET /v1/buildUploads/{id}` to surface processing status and any Apple errors.

**HTTP compression / `Accept-Encoding` guard:** Presigned object-store chunk
`PUT`s must send exact raw bytes with only Apple's required `requestHeaders` and
must not inject unexpected `Content-Encoding` or alter signed headers; API JSON
requests must explicitly handle gzip/`Accept-Encoding` cleanly so responses are
neither double-decoded nor rejected by Apple's edge proxies.

### 4. Stage 2.2 early validation spike (throwaway build on work repo)

Before investing in the full Stage 2.3 interactive UX, IDMSA state machine, and
keyring storage, we run a tiny, isolated Rust spike (Stage 2.2) that the owner
will test against a throwaway build number on their work repository once built.

The spike must empirically verify four unknowns:

1. **`ASSET`-only sufficiency:** Does `POST /v1/buildUploads` →
   `POST /v1/buildUploadFiles` (`assetType: "ASSET"`, `uti: "com.apple.ipa"`) →
   chunked `PUT` → `PATCH` succeed and reach TestFlight `PROCESSING` **without**
   uploading an accompanying `ASSET_DESCRIPTION` (`AppStoreInfo.plist`) file?
2. **Endpoint parity:** Does the exact `ASSET`-only flow work on both the public
   v1 endpoint (`api.appstoreconnect.apple.com/v1` with `.p8` JWT) and the web
   `iris` endpoint (`appstoreconnect.apple.com/iris/v1` with `myacinfo` cookie)?
3. **Checksum & header specifics:** Confirm exact required fields in
   `sourceFileChecksums` (`md5` vs `sha256`), exact gzip / `Accept-Encoding`
   behavior, and any undocumented headers required on `iris`.
4. **Upload performance & reliability:** Confirm chunk sizes, safe concurrency
   cap, and clean retry behavior on an actual multi-tens-of-MB `.ipa`.

If Apple's backend rejects `ASSET`-only uploads and requires `ASSET_DESCRIPTION`
(`AppStoreInfo.plist`), the spike catches that immediately so Stage 2.3 includes
minimal `AppStoreInfo.plist` generation from the `.ipa`'s `Info.plist` before
any user-facing code ships.

## Consequences

- Linux iOS developers gain a fast, zero-JVM, zero-Ruby TestFlight uploader built
  into `xtoolbox` that works both interactively (Transporter.app feel) and in CI
  (`.p8` env/flags).
- The core upload engine exposes a clean progress/event interface that the
  post-v1 Tauri GUI can reuse verbatim for drag-and-drop uploads.
- Auto-minting a `.p8` key for Admin accounts avoids repeated 2FA interruptions
  and shifts routine uploads onto Apple's documented public v1 API rather than
  private web endpoints.
- Non-Admin accounts remain supported via the `myacinfo` `iris` fallback, though
  `iris` is an undocumented Apple web API and must carry clear error diagnostics
  if Apple alters web auth or endpoints.

## Open architect questions

1. **Auto-minted `.p8` key role & name:** When an Admin signs in interactively,
   what minimum App Store Connect role should the auto-minted key request
   (`APP_MANAGER` is sufficient for build uploads and avoids full `ADMIN`
   privilege), and should its display name follow a recognizable pattern such as
   `xtoolbox (<hostname>)` so it is easy to audit or revoke in App Store Connect?
2. **Sharing the `.p8` key with `xtool`:** Since the minted `.p8` key matches
   `xtool`'s `ASCKey` format, should `xtoolbox` keep its upload key isolated in
   its own keyring entry by default and only offer an explicit opt-in command to
   export/link it for `xtool`, or share automatically?
3. **Headless Linux without a Secret Service daemon:** On SSH/container hosts
   with no D-Bus keyring running, should `xtoolbox upload` refuse to persist
   `myacinfo` / minted `.p8` keys (requiring explicit CI `.p8` env/flags or
   re-login per invocation), or offer an opt-in chmod-`0600` encrypted file
   store?
4. **Throwaway-build spike location:** Should the Stage 2.2 spike live under
   `spikes/asc-upload-spike/` (excluded from workspace default members, matching
   Voyager7's `spikes/` convention) and be deleted or archived once Stage 2.3
   absorbs the verified findings?
