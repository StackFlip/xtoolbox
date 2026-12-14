# Icons

`xtoolbox-app` bundles regular and filled MIT-licensed Phosphor SVGs under
`assets/icons/phosphor/` (`app_icon.phosphor_asset_path(active)`).

## Local SF Symbols dev/test overrides

For local macOS parity testing with `--sf`, you can supply Apple SF Symbols
SVGs named `<sf-symbol-name>.svg` (for example `gearshape.svg` and
`gearshape.fill.svg`) via any of these local paths:

1. Explicit `--sf-symbols <dir>` (or `--icon-svg-dir <dir>` / `XTOOLBOX_ICON_SVG_DIR`).
2. `<DATA>/sf-symbols` (when `--sf` or `XTOOLBOX_DEV_SF=1` is active).
3. In debug builds only: `assets/icons/sf-symbols/` (gitignored when `--sf` is active).

Apple SF Symbols files are proprietary and must **never** be committed or
packaged in this repository. If no matching `.svg` files are present locally,
`--sf` still selects local `SF Pro` + `SF Mono` typography and cleanly falls
back to bundled Phosphor Icons.
