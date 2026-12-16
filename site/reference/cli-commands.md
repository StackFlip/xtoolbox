---
title: CLI & Schema Reference
description: Complete command reference for xtoolbox wrapped tools, all 25 management commands, and the unified 48-command RPC/MCP/Hub schema.
---

# CLI & Schema Reference

`xtoolbox` keeps stdout clean across every command:

- In **wrapped tool** invocations (`xtoolbox <tool>` or bare `argv[0]` Shims), stdout belongs exclusively to the wrapped tool; `xtoolbox` diagnostics go to stderr.
- In **`--json`** invocations, stdout emits strictly valid JSON; progress and errors go to stderr.

## Global Flags

| Flag | Description |
| --- | --- |
| `-h`, `--help`, `help` | Print top-level CLI usage and exit `0`. |
| `-V`, `--version` | Print `xtoolbox <version>` and exit `0`. |

## Wrapped Tools

Prefixed by default (`xtoolbox <tool> [ARGS...]`). `xtoolbox`, `xdev`, and `xsim` are also symlinked in `DATA/bin` by default; `xtool`, `swift`, and `simctl` bare Shims can be enabled with `xtoolbox env on`.

| Command | Behavior |
| --- | --- |
| `xtoolbox xtool [ARGS...]` | Runs active managed `xtool` AppImage with isolated managed Swift on `PATH` and automatic `APPIMAGE_EXTRACT_AND_RUN=1` when `/dev/fuse` is absent. |
| `xtoolbox swift [ARGS...]` | Runs the isolated managed Swift toolchain (`SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR` under `DATA/tools/swift/`). |
| `xtoolbox simctl [ARGS...]` | Apple `xcrun simctl` passthrough on macOS; managed `xsim simctl` on Linux with `XSIM_*` exported. |
| `xtoolbox xsim [ARGS...]` | Runs managed `xsim` directly (for example `viewer`, `compat audit --strict`, `pool status|lease|release`). |
| `xtoolbox xdev [ARGS...]` | Runs managed sibling `xdev` with `XTOOLBOX_DATA_DIR`, `XTOOLBOX_CACHE_DIR`, `XTOOLBOX_XTOOL`, `XTOOLBOX_SWIFT`, `XTOOLBOX_SIMCTL`, and `XTOOLBOX_DARWIN_SDK` exported. |

## Management Commands

### Lifecycle & Inspection

| Command | Syntax & Options |
| --- | --- |
| `status` | `xtoolbox status [--json]` |
| `which` | `xtoolbox which <xtoolbox\|xtool\|swift\|simctl\|xsim\|xdev> [--json]` |
| `install` | `xtoolbox install <component> [version] [--channel stable\|nightly] [--offline] [--preview] [--no-smoke] [--manifest-url <url>] [--manifest-pubkey <key>] [--allow-loopback-http] [-y\|--yes] [--json]` |
| `update` | `xtoolbox update [component...] [--check] [--background] [--channel stable\|nightly] [--offline] [--preview] [--no-smoke] [--manifest-url <url>] [--manifest-pubkey <key>] [--allow-loopback-http] [-y\|--yes] [--json]` |
| `rollback` | `xtoolbox rollback <component> [--json]` |
| `pin` | `xtoolbox pin <component> <version\|--unset> [--json]` |
| `unpin` | `xtoolbox unpin <component> [--json]` |

### Shell, Diagnostics & Onboarding

| Command | Syntax & Options |
| --- | --- |
| `env` | `xtoolbox env setup [--profile <path>] [--shell posix\|fish] [--refresh] [--json]`<br>`xtoolbox env <on\|off> [--json]` |
| `completions` | `xtoolbox completions <bash\|zsh\|fish\|nushell>`<br>`xtoolbox completions install [--shell bash\|zsh\|fish\|nushell] [--config-only] [--json]` |
| `implode` | `xtoolbox implode [-y\|--yes] [--profile <path>...] [--json]` |
| `doctor` | `xtoolbox doctor [--json]` |
| `setup` | `xtoolbox setup [--engine podman\|docker] [--ios-runtime <ver>] [--xcode <ver>] [--dry-run] [--allow-unverified] [--redo <step>] [--from-installer] [--json]` |
| `distro` | `xtoolbox distro [--os-release <path>] [--json]` |

### Apple Artifact Store (`xtoolbox apple`)

| Subcommand | Syntax & Options |
| --- | --- |
| `apple login` | `xtoolbox apple login [--account <email>] [--password-stdin] [--code-stdin] [--ephemeral] [--json]` |
| `apple logout` | `xtoolbox apple logout --account <email> [--json]` |
| `apple status` | `xtoolbox apple status [--account <email>] [--json]` |
| `apple catalog` | `xtoolbox apple catalog [--kind simulator\|xip\|all] [--arch universal\|arm64\|x86_64\|all] [--platform ios\|ipados\|tvos\|watchos\|visionos\|all] [--account <email>] [--json]` |
| `apple download` | `xtoolbox apple download <version-or-id\|latest> [--kind simulator\|xip] [--arch universal\|arm64\|x86_64\|all] [--platform ios\|ipados\|tvos\|watchos\|visionos] [--account <email>] [--connections <N>] [--json]` |
| `apple import` | `xtoolbox apple import <path> [--copy] [--yes\|-y] [--json]` |
| `apple list` | `xtoolbox apple list [--json]` |
| `apple remove` | `xtoolbox apple remove <hash-or-prefix> [--json]` |
| `apple install-sdk` | `xtoolbox apple install-sdk [<hash-prefix>] [--json]` |
| `apple stage-runtime` | `xtoolbox apple stage-runtime <hash-or-prefix> <version> [--json]` |
| `apple sdk-mode` | `xtoolbox apple sdk-mode [<full\|no-xcode>] [--sysroot <dir>] [--json]` |

### Simulator Run, Debugging & Physical Devices

| Command | Syntax & Options |
| --- | --- |
| `run` | `xtoolbox run --app <path.app> [--device <udid\|name\|booted>] [--bundle-id <id>] [--terminate-existing] [--screenshot <path>] [--open-url <url>] [--dry-run] [--json] [-- <launch-args...>]` |
| `lldb-setup` | `xtoolbox lldb-setup [--toolchain <dir>] [--sdk <dir>] [--python-home <dir>] [--copy] [--json]` |
| `symbolicate` | `xtoolbox symbolicate <report.ips> [--binary <path>]... [--demangler <path>] [--json]` |
| `device usb` | `xtoolbox device usb [--udid <id>] [--ios-version <ver>] [--package <path>] [--bundle-id <id>] [--json]` |
| `device tailnet` | `xtoolbox device tailnet <tailnet-ip> [--port <49152..=49167>] [--udid <id>] [--ios-version <ver>] [--package <path>] [--bundle-id <id>] [--rsd-host <host>] [--rsd-port <port>] [--console [SECS]] [--symbolicate [DIR]] [--json]` |

### Signing & App Store Connect

| Command | Syntax & Options |
| --- | --- |
| `sign` | `xtoolbox sign --app <path.app> --profile <file.mobileprovision> --cert <cert.pem> --key <key.pem> [--entitlements <file.plist>] [--output-ipa <out.ipa>] [--verify-only] [--dry-run] [--json]` |
| `upload` | `xtoolbox upload <PATH> [--mode v1\|iris] [--key-type auto\|team\|individual] [--individual] [--key-id <ID>] [--issuer-id <UUID>] [--private-key <PATH>] [--myacinfo-file <PATH>] [--app-id <ID>] [--base-url <URL>] [--checksum-algo sha256\|md5] [--concurrency <1..=8>] [--wait] [--poll-max <N>] [--poll-interval-secs <SECS>] [--dry-run] [--allow-unsigned] [--json]` |

### Automation & Local Services

| Command | Syntax & Options |
| --- | --- |
| `schema` | `xtoolbox schema [--format cli\|rpc\|mcp\|all] [--category toolbox\|onboarding\|components\|apple\|simulator\|pool] [--json]` |
| `serve` | `xtoolbox serve [--socket <path>] [--max-requests <N>] [--json]` |
| `rpc` | `xtoolbox rpc <method> [--params <json>] [--socket <path>] [--json]` |
| `mcp` | `xtoolbox mcp [--print-config \| --max-requests <N>]` |
| `hub` | `xtoolbox hub [--bind 127.0.0.1:<port>] [--token-env <VAR>] [--allow-non-loopback] [--max-requests <N>] [--json]` |

---

## Unified 48-Command Schema (RPC, MCP & Hub) {#unified-48-command-schema-rpc-mcp-hub}

This table is generated directly from `xtoolbox schema --format all --json` (verify sync with `pnpm --dir site run check:schema`).

<!--@include: ./_command-schema-table.md-->
