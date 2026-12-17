# `xtoolbox.dev` Cloudflare Worker & R2 Distribution

Serves `xtoolbox` release endpoints from Cloudflare R2 and reverse-proxies
cookieless EU PostHog analytics on `xtoolbox.dev`, while Cloudflare Pages serves
the VitePress documentation site (`site/.vitepress/dist`).

## Route Contract

| Route | Handling | Cache-Control |
| --- | --- | --- |
| `xtoolbox.dev/install.sh` | R2 key `install.sh` | `public, max-age=300, must-revalidate, no-transform` |
| `xtoolbox.dev/releases/install.sh` | R2 key `install.sh` (used by `actions/setup-xsim`) | `public, max-age=300, must-revalidate, no-transform` |
| `xtoolbox.dev/manifests/<channel>/manifest.json` | R2 (`stable` \| `nightly`, resolves `current.json` and emits `X-Manifest-Generation`; optional `?generation=<sha256>`) | `public, max-age=60, must-revalidate, no-transform` (or 1y `immutable` when `?generation=` pinned) |
| `xtoolbox.dev/manifests/<channel>/manifest.json.minisig` | R2 (`stable` \| `nightly`, resolves `current.json` or pinned `?generation=<sha256>`) | `public, max-age=60, must-revalidate, no-transform` (or 1y `immutable` when `?generation=` pinned) |
| `xtoolbox.dev/releases/<channel>/latest` | R2 (`stable` \| `nightly`) | `public, max-age=60, must-revalidate, no-transform` |
| `xtoolbox.dev/releases/latest/<file>` / `/releases/<channel>/latest/<file>` | R2 (resolves `desktop-latest` / `latest` pointer to versioned desktop/CLI assets) | `public, max-age=60, must-revalidate, no-transform` |
| `xtoolbox.dev/releases/<version>/*` (optional `v` prefix) | R2 (strict allowlist; `.tar.gz`, `.zsync`, `SHA256SUMS*`, `.AppImage`, canonical `xtoolbox-app-macos-*.dmg`) | `public, max-age=31536000, immutable, no-transform` |
| `xtoolbox.dev/e/*` | EU PostHog proxy (`eu.i.posthog.com` & `eu-assets.i.posthog.com`, cookies stripped) | `no-store` (ingest) / upstream (static) |
| All other `xtoolbox.dev/*` routes | Pass straight through to Cloudflare Pages | Pages `_headers` |

## Invariants

- **ADR-002:** Any `.xip` or non-canonical `.dmg` path returns `403 Forbidden` before touching R2 (only exact `xtoolbox-app-macos-{x86_64,aarch64}.dmg` under `/releases/` are allowed), and `scripts/publish-r2.mjs` refuses to upload Apple artifacts or unexpected files.
- **Range & `.zsync` integrity:** Supports `HEAD`, `GET`, single-span `Range` (`206 Partial Content` + exact `Content-Range`), strong quoted `ETag`, `If-Match` (`412`), `If-None-Match` (`304`), `416 Range Not Satisfiable`, and `no-transform` (no on-the-fly recompression).
- **Safe publish order (`scripts/publish-r2.mjs`):** Immutable `releases/<version>/*` and `manifests/<channel>/generations/<sha256>/manifest.json{.minisig}` (atomic `If-None-Match: *` conditional S3 `PUT`, verifying digest on `412`) → optional `install.sh` → atomic `manifests/<channel>/current.json` generation switch → `releases/<channel>/latest` → Cloudflare zone cache purge of mutable URLs. The Worker emits `X-Manifest-Generation` and supports immutable `?generation=<sha256>` manifest/signature pinning so clients never verify mixed generations.

## Local Tests

```sh
node --test infra/cloudflare-worker/test/*.test.mjs
```

## One-Time Cloudflare Provisioning

```sh
npx wrangler login
npx wrangler r2 bucket create xtoolbox-releases
npx wrangler pages project create xtoolbox-dev --production-branch=main
npx wrangler deploy --config infra/cloudflare-worker/wrangler.toml
```

Then configure GitHub repository secrets & variables:
- **Secrets:** `CLOUDFLARE_API_TOKEN` (R2 Object Write, Workers Scripts Edit, Cloudflare Pages Edit, Zone Cache Purge), `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_ZONE_ID`, `R2_ACCESS_KEY_ID` (bucket-scoped R2 S3 API token with Object Read & Write on `xtoolbox-releases`), `R2_SECRET_ACCESS_KEY`
- **Variables:** `VITE_POSTHOG_KEY` (public `phc_...` token for the EU `xtoolbox-web` project)
