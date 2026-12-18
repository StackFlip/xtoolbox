---
title: Automation & Interfaces
description: Automate xtoolbox via its unified 49-command schema, local 0600 RPC daemon, stdio MCP server, loopback Browser Hub, GPUI Desktop client, and PearCode.
---

# Automation & Interfaces

`xtoolbox` exposes one declarative 49-command schema across five surfaces (CLI, local Unix socket RPC, stdio MCP, loopback Browser Hub, and the GPUI Desktop client) with zero duplicated business logic.

## Schema Discovery (`xtoolbox schema`)

Export the complete typed command catalog (names, CLI equivalents, RPC methods, MCP tool names, JSON Schema inputs/outputs, and safety annotations):

```sh
# Human-readable summary of all 49 commands
xtoolbox schema

# Project for specific surfaces as JSON
xtoolbox schema --format cli --json
xtoolbox schema --format rpc --json
xtoolbox schema --format mcp --json
xtoolbox schema --format all --json

# Filter by category (toolbox, onboarding, components, apple, simulator, pool)
xtoolbox schema --category simulator --format mcp --json
```

See the full auto-synced 49-command table in the [CLI & Schema Reference](/reference/cli-commands#unified-49-command-schema-rpc-mcp-hub).

## Local RPC Daemon (`xtoolbox serve` & `xtoolbox rpc`)

`xtoolbox serve` exposes a line-delimited JSON (NDJSON, protocol v1, max `64 KiB` per request line) RPC daemon on a private `0600` UNIX domain socket at `STATE/rpc.sock` (inside a `0700` directory with symlink refusal and stale-socket checks):

```sh
# Start the local RPC daemon
xtoolbox serve

# Or override the socket path / exit after N requests
xtoolbox serve --socket /tmp/xtoolbox.sock --max-requests 10 --json
```

Call any of the 49 RPC methods from the CLI with `xtoolbox rpc`:

```sh
xtoolbox rpc ping
xtoolbox rpc status --json
xtoolbox rpc sim.devices --params '{"available_only":true}'
xtoolbox rpc sim.boot --params '{"device":"iPhone 16 Pro"}'
xtoolbox rpc shutdown
```

To choose a simulator model, use the identifiers returned by these calls.

```sh
xtoolbox rpc sim.list_devicetypes --json
xtoolbox rpc sim.runtimes --json
xtoolbox rpc sim.create --params '{"name":"QA Phone","device_type":"com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro","runtime":"com.apple.CoreSimulator.SimRuntime.iOS-26-5"}'
```

Only `name` is required. Omitting `device_type` selects iPhone 17e. Omitting `runtime` lets `simctl` choose a compatible runtime. The same parameters work with the `xtoolbox_sim_create` MCP tool.

## Model Context Protocol (`xtoolbox mcp`)

Run `xtoolbox mcp` to expose all 49 typed tools over stdio JSON-RPC 2.0 using **MCP `2025-03-26`** annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`):

```sh
# Print ready-to-paste MCP client configuration
xtoolbox mcp --print-config
```

Example output:

```json
{
  "mcpServers": {
    "xtoolbox": {
      "command": "xtoolbox",
      "args": ["mcp"]
    }
  }
}
```

Every `tools/call` routes directly through the same `dispatch_rpc_request` engine used by `xtoolbox serve`. Pass `--max-requests <N>` for bounded test sessions.

## Loopback Browser Hub (`xtoolbox hub`)

`xtoolbox hub` starts a pure-Rust, zero-external-asset HTTP/1.1 dashboard and Streamable HTTP MCP endpoint on loopback (`127.0.0.1:7878` by default):

```sh
xtoolbox hub
# Listening address prints to stderr:
# xtoolbox: hub listening on http://127.0.0.1:7878
```

### Five Built-In Tabs

1. **Tools:** Active component versions, cached update checks, pins, and offline rollback controls.
2. **Onboarding & USB:** Linux container engine selection, PolicyKit plan preview, and USB/`usbmuxd` readiness.
3. **Apple Store & Upload Preflight:** Keyring availability, Apple Artifact Store inventory, and local IPA preflight checks.
4. **Simulators & Pool:** Prepared iOS runtimes, device lifecycle controls, warm standby, and Stage G pool leases.
5. **RPC & MCP Explorer:** Search all 49 commands and invoke them live through `POST /api/rpc` or Streamable HTTP `POST /mcp` (`tools/call`).

### HTTP Routes & Security Controls

| Route | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Self-contained HTML/CSS/JS dashboard (loads zero external assets). |
| `/api/health` | `GET` | Liveness, Toolbox version, and whether Bearer auth is active. |
| `/api/schema` | `GET` | Full or filtered (`?format=mcp&category=...`) command schema JSON. |
| `/api/rpc` | `POST` | JSON RPC endpoint matching `STATE/rpc.sock`. |
| `/mcp` | `POST` | Streamable HTTP MCP (`2025-03-26`) endpoint (`initialize`, `tools/list`, `tools/call`). |

- **Strict origin & media-type validation:** Enforces browser `Origin` checks and `application/json` content types on `POST` endpoints, caps headers at `16 KiB` and bodies at `64 KiB`.
- **Inline destructive confirmations:** Destructive actions require explicit inline confirmation in the UI.
- **Bearer authentication:** Pass `--token-env <ENV_VAR>` to require a Bearer token (read from the environment variable without logging; kept strictly in browser memory). Binding outside loopback (`--bind 0.0.0.0:7878`) requires **both** `--allow-non-loopback` and `--token-env <ENV_VAR>`:

```sh
export HUB_TOKEN="replace-with-strong-random-token"
xtoolbox hub --bind 127.0.0.1:7878 --token-env HUB_TOKEN
```

## GPUI Desktop Client (`xtoolbox-app`)

`xtoolbox-app` (`apps/xtoolbox-app`) is a standalone GPUI application paired with `apps/xtoolbox-apple-auth` (WebKitGTK on Linux, Safari `WKWebView` on macOS) that talks to `xtoolbox serve` over `0600 STATE/rpc.sock` (packaged separately via `scripts/build-desktop-release.sh` as `.AppImage`, `.dmg`, and `.tar.gz` bundles so GUI dependencies stay completely out of the static CLI binary — see [Desktop App Installation](/getting-started/installation#desktop-app)).

- Interactive launch can start `xtoolbox serve` automatically and guides setup across **Overview**, **Simulators**, **Xcode & Runtimes**, **Upload & Sign**, **Tools & MCP**, **Appearance**, and **About**, with inline confirmation for destructive actions.
- Headless probing without opening a window:

```sh
xtoolbox-app --dry-run --json
xtoolbox-app --socket /path/to/rpc.sock --dry-run --json
```

*(Headless unit, CLI, and socket RPC tests pass on Linux; interactive GPUI window verification and native macOS / Linux ARM64 desktop builds remain tracked under [Release Gates](/reference/security-and-updates#release-gates-verification-transparency).)*

## PearCode {#pearcode}

**PearCode** is StackFlip's unofficial fork of T3 Code that lets coding agents control the iOS Simulator on Linux directly inside the **Device Panel**.

Because `xtoolbox` exposes standard Apple `simctl` parity on Linux via `xsim` (and `xcrun simctl` passthrough on macOS), agent workflows in PearCode can boot simulators, inspect screenshots, send touch/text input, and test iOS builds on Linux the same way they do on macOS.
