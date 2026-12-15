# Screenshot Capture Guide (`xtoolbox.dev`)

This folder holds the landing page screenshots. `site/screenshots/**` is excluded from VitePress Markdown route generation (`srcExclude: ['**/_*.md', 'screenshots/**']`), so this `README.md` will never be published as a web page.

## Automatic Drop-In Behavior

`ScreenshotPlaceholder.vue` auto-discovers images placed directly in:

```text
site/screenshots/
```

Drop matching `.avif`, `.webp`, or `.png` files using the exact base filenames below. As soon as a file is present and you run `pnpm --dir site run dev` or `pnpm --dir site run build`:

1. The placeholder illustration, dashed drop pill, dimension label, and owner capture instructions disappear automatically.
2. The real image is bundled and content-hashed by Vite and renders at its exact aspect ratio with visitor-facing captions.
3. Optional theme-specific variants (`<slug>-dark.png` and `<slug>-light.png`) automatically switch with the site's dark/light toggle.
4. In production builds (`vitepress build`), any slot without an image automatically hides the owner drop pill, dimension badge, and capture guide so public visitors only see the clean mockup and visitor-facing caption.

## Recommended Capture List

Use the **same sample SwiftUI app** across the Hero and PearCode captures for visual continuity, set the simulator clock to `9:41`, and scrub all usernames, hostnames, home paths, Apple Account emails, team IDs, and tokens.

| Slot | Filename (`site/screenshots/`) | Logical Viewport @2x → Export | Theme | Scene & Framing |
| --- | --- | --- | --- | --- |
| **1. Hero Stage** *(required)* | `hero-linux-sim.png` | `1200 × 675` @2x → `2400 × 1350` (16:9) | Dark (`#101114` canvas) | **Left (~60%):** Clean terminal (`PS1='$ '`, JetBrains Mono / SF Mono) showing `uname -sm` → `Linux x86_64`, then `xtoolbox run --app ./build/MyApp.app` (<= 12 clean lines). **Right (~38%):** Live `xsim` window rendering a visually rich SwiftUI app (avoid blank apps or Apple Home Screen icons). Content area only: no desktop wallpaper, dock, or OS titlebar. |
| **2. PearCode Device Panel** *(required)* | `pearcode-device-panel.png` *(optional `-light.png`)* | `1200 × 675` @2x → `2400 × 1350` (16:9) | Dark *(+ optional Light)* | Straight-on viewport crop of PearCode on Linux showing a concise coding-agent turn on the left and the same SwiftUI app streaming live inside the Device Panel on the right. |
| **3. Loopback Browser Hub** *(required)* | `browser-hub.png` | `800 × 500` @2x → `1600 × 1000` (16:10) | Dark *(Hub is dark-only)* | Viewport-only crop of `http://127.0.0.1:7878` (no browser tabs/bookmarks) on the **Simulators & Pool** tab showing prepared iOS runtimes and one booted device. Avoid tabs showing personal accounts or local paths. |
| **4. Host Readiness (`doctor`)** *(recommended)* | `doctor-check.png` | `800 × 500` @2x → `1600 × 1000` (16:10) | Dark (`#0b0c0f` terminal) | Clean all-green `xtoolbox doctor` output showing passing host, container engine, managed component, and runtime checks. |

## Export Hygiene

- Capture straight-on at true `@2x` DPR (no perspective tilt, no extra drop shadows, and no OS titlebars, since the site chrome supplies the window bezel).
- Keep lossless `.png` masters locally or ship compressed `.webp` / `.avif` (`<= 250–350 KB` each) alongside `.png` fallback if desired.
- Once `hero-linux-sim.png` is finalized, optionally re-cut `site/public/og-image.png` (`1200 × 630`) to feature it.
