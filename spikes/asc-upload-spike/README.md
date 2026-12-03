# Stage 2.2: App Store Connect `ASSET`-Only Upload Spike

Isolated standalone Rust binary (`spikes/asc-upload-spike`) to empirically validate
native `.ipa` uploads against Apple's Build Uploads API (`v1` and `iris`) before
building the full Stage 2.3 `xtoolbox upload` UX and IDMSA keyring flow (ADR-003 §4).

## Build

```bash
cd spikes/asc-upload-spike
cargo build --release
```

Binary path: `target/release/asc-upload-spike`

## Throwaway-Build Validation Commands

### 1. Offline Dry Run (Preflight + Auth Validation + Hashes, Zero Network)

```bash
./target/release/asc-upload-spike \
  --ipa /path/to/Throwaway.ipa \
  --mode v1 \
  --key-id "$ASC_KEY_ID" \
  --issuer-id "$ASC_ISSUER_ID" \
  --private-key "$ASC_PRIVATE_KEY_PATH" \
  --dry-run \
  --json
```

### 2. Public v1 Upload (`.p8` ES256 JWT -> `api.appstoreconnect.apple.com/v1`)

```bash
export ASC_KEY_ID="2X9R4HXF34"
export ASC_ISSUER_ID="00000000-0000-0000-0000-000000000000"
export ASC_PRIVATE_KEY_PATH="/path/to/AuthKey_2X9R4HXF34.p8"

./target/release/asc-upload-spike \
  --ipa /path/to/Throwaway.ipa \
  --mode v1 \
  --checksum-algo sha256 \
  --concurrency 4 \
  --wait \
  --poll-max 60 \
  --poll-interval-secs 5
```

Pass `--checksum-algo md5` to test MD5 commit parity if `SHA_256` is rejected or
needs comparison, and `--app-id <ID>` to bypass `GET /v1/apps?filter[bundleId]=...`.

### 3. Web `iris` Upload (`myacinfo` Cookie -> `appstoreconnect.apple.com/iris/v1`)

```bash
# Put raw myacinfo cookie value into a chmod-0600 file (or export ASC_MYACINFO)
./target/release/asc-upload-spike \
  --ipa /path/to/Throwaway.ipa \
  --mode iris \
  --myacinfo-file /path/to/myacinfo.txt \
  --checksum-algo sha256 \
  --concurrency 4 \
  --wait
```

If Apple requires `itctx` alongside `myacinfo`, also export `ASC_ITCTX`.

## Empirical Verification Checklist (ADR-003 §4)

Record outcomes for all four unknowns on the throwaway build before starting Stage 2.3:

- [ ] **1. `ASSET`-only sufficiency:** Confirm `POST /buildUploads` ->
  `POST /buildUploadFiles` (`assetType: "ASSET"`, `uti: "com.apple.ipa"`) ->
  presigned chunk `PUT`s -> `PATCH /buildUploadFiles/{id}` reaches TestFlight
  `PROCESSING` / `COMPLETE` without uploading an `ASSET_DESCRIPTION` (`AppStoreInfo.plist`) file.
- [ ] **2. Endpoint parity (`v1` vs `iris`):** Confirm identical `ASSET`-only
  workflow behavior on both `https://api.appstoreconnect.apple.com/v1` (`.p8` JWT)
  and `https://appstoreconnect.apple.com/iris/v1` (`myacinfo` cookie).
- [ ] **3. Checksum & HTTP transport specifics:** Record whether Apple accepts
  `SHA_256`, requires `MD5`, or requires both in `sourceFileChecksums`; verify
  gzip `Accept-Encoding` on JSON calls, zero extra headers on presigned `PUT`s,
  and whether `iris` requires any additional headers (e.g. `X-Requested-With` or `itctx`).
- [ ] **4. Upload performance & reliability:** Record returned `uploadOperations`
  chunk sizes, safe concurrency (`--concurrency 4` vs `8`), and retry behavior
  on a multi-tens-of-MB `.ipa`.
