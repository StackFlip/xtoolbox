# Fonts

`xtoolbox-app` ships deterministic open-source typography on Linux under
`assets/fonts/bundled/` (SIL Open Font License 1.1):

- **Inter** (`Inter-{Regular,Medium,SemiBold,Bold}.ttf`)
- **Geist Mono** (`GeistMono-{Regular,Medium}.ttf`)

On macOS, `xtoolbox-app` uses native system typography (`.SystemUIFont` / `SF Pro`
and `SF Mono` / `Menlo`) with zero bundled UI font bytes.

## Optional local overrides

Commercial font files (such as **Suisse Screen**) are gitignored and **never**
committed or required to build, test, or package the app. You can load local
fonts via:

1. Explicit `XTOOLBOX_FONT_DIR` environment directory override (and optional
   `XTOOLBOX_UI_FONT` family name).
2. Your Toolbox data fonts folder: `DATA/fonts` (for example
   `~/.local/share/xtoolbox/fonts` on Linux or
   `~/Library/Application Support/xtoolbox/fonts` on macOS).
3. A sibling `fonts/` directory next to the `xtoolbox-app` executable.
4. In debug builds only: files dropped directly under this `assets/fonts/` directory.
