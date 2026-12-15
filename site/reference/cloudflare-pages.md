---
title: Cloudflare Pages Deployment
description: Build and deploy xtoolbox.dev on Cloudflare Pages alongside the Worker + R2 routes for /install.sh, /releases/*, and /manifests/*.
---

# Cloudflare Pages Deployment

The `xtoolbox.dev` documentation site lives in `site/` at the repository root and builds into a pure static bundle with zero Rust toolchain requirements at deploy time.

## Cloudflare Pages Project Settings

Configure the Cloudflare Pages project for `xtoolbox.dev` with either option below:

### Option A: Root Directory set to `site` (Recommended)

| Setting | Value |
| --- | --- |
| **Root directory** | `site` |
| **Build command** | `pnpm install --frozen-lockfile && pnpm run build` |
| **Build output directory** | `.vitepress/dist` |
| **Node.js version** | `22` (or newer via `NODE_VERSION` env var) |

### Option B: Repository Root Build

| Setting | Value |
| --- | --- |
| **Root directory** | `/` *(empty)* |
| **Build command** | `pnpm --dir site install --frozen-lockfile && pnpm --dir site run build` |
| **Build output directory** | `site/.vitepress/dist` |
| **Node.js version** | `22` (or newer via `NODE_VERSION` env var) |

## Clean URLs, `_headers` & Static Routing

- **`cleanUrls: true`:** VitePress emits extensionless canonical links (`/getting-started/installation`) matching Cloudflare Pages' native clean-URL resolution (`getting-started/installation.html`).
- **No catch-all SPA `_redirects`:** VitePress pre-renders every route to static HTML plus `404.html`. Avoiding a `/* /index.html 200` wildcard redirect ensures unknown paths return real HTTP `404` responses and never mask release or manifest endpoints.
- **Security & cache headers (`site/public/_headers`):** Copied verbatim into `site/.vitepress/dist/_headers`:

```text
/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()

/assets/*
  Cache-Control: public, max-age=31536000, immutable

/icons/*
  Cache-Control: public, max-age=604800
```

## Coexistence with Cloudflare Worker + R2 Routes

On `xtoolbox.dev`, a Cloudflare Worker backed by R2 serves distribution endpoints on the same domain while Cloudflare Pages serves the documentation site:

| Route Pattern | Origin | Purpose |
| --- | --- | --- |
| `xtoolbox.dev/install.sh` | Cloudflare Worker + R2 | POSIX bootstrap installer script. |
| `xtoolbox.dev/releases/*` | Cloudflare Worker + R2 | `<channel>/latest`, `<ver>/SHA256SUMS`, `SHA256SUMS.minisig`, `xtoolbox-<os>-<arch>.tar.gz`, and `.zsync` sidecars. |
| `xtoolbox.dev/manifests/*` | Cloudflare Worker + R2 | `<channel>/manifest.json` and `manifest.json.minisig`. |
| `xtoolbox.dev/*` (all other routes) | Cloudflare Pages (`site/.vitepress/dist`) | Static documentation, local search index, brand icons, and Open Graph assets. |

Because `site/public/` intentionally contains **no** `install.sh`, `releases/`, or `manifests/` files, Worker routes take precedence cleanly in production and never collide with static Pages assets.

## Local Development & Schema Sync

Run the local VitePress dev server or production build from the repository root:

```sh
# Start local dev server with HMR
pnpm --dir site run dev

# Build static output into site/.vitepress/dist
pnpm --dir site run build

# Preview the production build locally
pnpm --dir site run preview
```

### Keeping the 48-Command Schema Table in Sync

The unified 48-command table in `site/reference/_command-schema-table.md` is generated directly from `xtoolbox schema --format all --json` and committed so Cloudflare Pages builds without Cargo. After editing `crates/xtoolbox-core/src/command_schema.rs`, refresh or verify it locally:

```sh
# Regenerate site/reference/_command-schema-table.md
pnpm --dir site run sync:schema

# Fail if the committed table drifts from COMMAND_TABLE
pnpm --dir site run check:schema
```
