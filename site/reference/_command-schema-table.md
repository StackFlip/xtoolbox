<!-- Auto-generated from `xtoolbox schema --format all --json`. Do not edit by hand. -->
<!-- Regenerate with: `pnpm --dir site run sync:schema` -->

The unified `COMMAND_TABLE` (schema version `1`) currently defines **49 typed commands** shared identically across `xtoolbox schema`, `STATE/rpc.sock`, `xtoolbox mcp`, `xtoolbox hub`, and `xtoolbox-app`. Required parameters are marked with `*`.

### Toolbox (8)

| ID / RPC Method | MCP Tool | CLI Equivalent | Mode | Parameters | Summary |
| --- | --- | --- | --- | --- | --- |
| `ping` | `xtoolbox_ping` | `xtoolbox rpc ping --json` | Read-only | - | Verify RPC daemon liveness and protocol version. |
| `schema.list` | `xtoolbox_schema_list` | `xtoolbox schema --json` | Read-only | `category` (toolbox\|onboarding\|components\|apple\|simulator\|pool), `format` (cli\|rpc\|mcp\|all) | Return the unified typed command schema across CLI, RPC, MCP, and Hub. |
| `status` | `xtoolbox_status` | `xtoolbox status --json` | Read-only | - | Inspect active component versions, release channel, engine preference, and directories. |
| `doctor` | `xtoolbox_doctor` | `xtoolbox doctor --json` | Read-only | - | Run fast host, disk-space, FUSE, container engine, and runtime diagnostics. |
| `symbolicate` | `xtoolbox_symbolicate` | `xtoolbox symbolicate <report_path> [--binary <path>]... --json` | Read-only | `binaries` (string[]), `report_path*` (string) | Symbolicate an iOS crash report with optional local binaries. |
| `sign.verify` | `xtoolbox_sign_verify` | `xtoolbox sign --app <path> --verify-only --json` | Read-only | `path*` (string) | Verify an app distribution signature or inspect IPA signature files. |
| `upload.preflight` | `xtoolbox_upload_preflight` | `xtoolbox upload <ipa_path> --dry-run --json` | Read-only | `allow_unsigned` (boolean), `ipa_path*` (string) | Inspect an IPA and report credential presence without uploading. |
| `shutdown` | `xtoolbox_shutdown` | `xtoolbox rpc shutdown --json` | Destructive | - | Request clean shutdown of the local xtoolbox RPC daemon or hub. |

### Onboarding (5)

| ID / RPC Method | MCP Tool | CLI Equivalent | Mode | Parameters | Summary |
| --- | --- | --- | --- | --- | --- |
| `setup.plan` | `xtoolbox_setup_plan` | `xtoolbox setup --dry-run --json` | Read-only | `allow_unverified` (boolean), `engine` (podman\|docker), `ios_runtime` (string), `xcode_version` (string) | Plan setup offline without installing components or changing configuration. |
| `engine.plan` | `xtoolbox_engine_plan` | `xtoolbox rpc engine.plan --json` | Read-only | - | Compute the Linux distro-aware sudo/PolicyKit container engine install plan. |
| `engine.set` | `xtoolbox_engine_set` | `xtoolbox setup --engine <engine> --json` | Mutating | `engine*` (podman\|docker) | Persist the preferred OCI container engine ('podman' or 'docker') in config.toml. |
| `policykit.plan` | `xtoolbox_policykit_plan` | `xtoolbox rpc policykit.plan --json` | Read-only | `polkit_action` (string) | Build and validate the 1-click PolicyKit pkexec plan for dev.stackflip.xsim.install-engine. |
| `device.usb` | `xtoolbox_device_usb` | `xtoolbox device usb --json` | Read-only | - | Inspect local USB device readiness. |

### Components (7)

| ID / RPC Method | MCP Tool | CLI Equivalent | Mode | Parameters | Summary |
| --- | --- | --- | --- | --- | --- |
| `components.list` | `xtoolbox_components_list` | `xtoolbox rpc components.list --json` | Read-only | - | List managed components with active, previous, installed, and pin metadata. |
| `components.rollback_plan` | `xtoolbox_components_rollback_plan` | `xtoolbox rollback <component> --json` | Read-only | `component*` (xtoolbox\|xtool\|swift\|xsim\|xdev) | Inspect whether an offline rollback target in previous.json is staged and ready. |
| `components.rollback` | `xtoolbox_components_rollback` | `xtoolbox rollback <component> --json` | Mutating | `component*` (xtoolbox\|xtool\|swift\|xsim\|xdev) | Restore the previous installed version offline. |
| `components.pin` | `xtoolbox_components_pin` | `xtoolbox pin <component> <version\|--unset> --json` | Mutating | `component*` (xtoolbox\|xtool\|swift\|xsim\|xdev), `unset` (boolean), `version` (string) | Pin a version or clear the pin with unset. |
| `components.update_check` | `xtoolbox_components_update_check` | `xtoolbox update --check --json` | Read-only | - | Inspect installed versions and cached updates without network access. |
| `components.install` | `xtoolbox_components_install` | `xtoolbox install <component> [version] --json` | Mutating | `component*` (xtoolbox\|xtool\|swift\|xsim\|xdev), `version` (string) | Download, verify and activate a component. |
| `components.update` | `xtoolbox_components_update` | `xtoolbox update [component] [--check] --json` | Mutating | `check` (boolean), `component` (xtoolbox\|xtool\|swift\|xsim\|xdev) | Check or apply signed manifest updates. |

### Apple Artifact Store (4)

| ID / RPC Method | MCP Tool | CLI Equivalent | Mode | Parameters | Summary |
| --- | --- | --- | --- | --- | --- |
| `apple.list` | `xtoolbox_apple_list` | `xtoolbox apple list --json` | Read-only | - | List verified artifacts and references in the content-addressed Apple Artifact Store. |
| `apple.status` | `xtoolbox_apple_status` | `xtoolbox apple status --json` | Read-only | `account` (string) | Probe keyring availability without loading Apple sessions. |
| `apple.import` | `xtoolbox_apple_import` | `xtoolbox apple import <path> --json` | Mutating | `kind` (xcode_xip\|simulator_runtime_dmg), `move_source` (boolean), `path*` (string), `version` (string) | Import a local Apple Artifact by copy or explicit move. |
| `apple.remove` | `xtoolbox_apple_remove` | `xtoolbox apple remove <sha256> --json` | Destructive | `sha256*` (string) | Remove an unreferenced Apple Artifact by full SHA-256. |

### Simulator (22)

| ID / RPC Method | MCP Tool | CLI Equivalent | Mode | Parameters | Summary |
| --- | --- | --- | --- | --- | --- |
| `runtimes.list` | `xtoolbox_runtimes_list` | `xtoolbox rpc runtimes.list --json` | Read-only | - | Discover prepared iOS simulator runtimes under DATA/runtimes. |
| `sim.devices` | `xtoolbox_sim_devices` | `xtoolbox simctl list devices --json` | Read-only | `available_only` (boolean) | List simulator devices via managed simctl in Apple list --json format. |
| `sim.runtimes` | `xtoolbox_sim_runtimes` | `xtoolbox simctl list runtimes --json` | Read-only | - | List simulator runtimes via managed simctl in Apple list --json format. |
| `sim.list_devicetypes` | `xtoolbox_sim_list_devicetypes` | `xtoolbox simctl list devicetypes --json` | Read-only | - | List simulator device types and identifiers for sim.create. |
| `sim.boot` | `xtoolbox_sim_boot` | `xtoolbox simctl boot <device>` | Mutating | `device*` (string), `fresh` (boolean) | Boot a simulator device via managed simctl. |
| `sim.standby` | `xtoolbox_sim_standby` | `xtoolbox simctl standby <device>` | Mutating | `device*` (string) | Freeze a booted simulator into warm standby. |
| `sim.prewarm` | `xtoolbox_sim_prewarm` | `xtoolbox simctl prewarm <device>` | Mutating | `device*` (string) | Boot and freeze a simulator directly into warm standby. |
| `sim.shutdown` | `xtoolbox_sim_shutdown` | `xtoolbox simctl shutdown <device>` | Mutating | `device*` (string), `standby` (boolean) | Shut down a booted simulator device (optionally saving standby state). |
| `sim.terminate` | `xtoolbox_sim_terminate` | `xtoolbox simctl terminate <device> <bundle_id>` | Destructive | `bundle_id*` (string), `device*` (string) | Terminate a running app by bundle identifier inside a simulator device. |
| `sim.openurl` | `xtoolbox_sim_openurl` | `xtoolbox simctl openurl <device> <url>` | Mutating | `device*` (string), `url*` (string) | Open an HTTP, HTTPS, or custom scheme URL inside a booted simulator. |
| `sim.clone` | `xtoolbox_sim_clone` | `xtoolbox simctl clone <device> <new_name>` | Mutating | `device*` (string), `new_name*` (string) | Clone an existing simulator device under a new display name. |
| `sim.pair` | `xtoolbox_sim_pair` | `xtoolbox simctl pair <watch_device> <phone_device>` | Mutating | `phone_device*` (string), `watch_device*` (string) | Pair a watchOS simulator device with a companion iOS simulator device. |
| `sim.unpair` | `xtoolbox_sim_unpair` | `xtoolbox simctl unpair <pair_udid>` | Destructive | `pair_udid*` (string) | Remove a watch/phone simulator pairing by pair UDID. |
| `sim.listapps` | `xtoolbox_sim_listapps` | `xtoolbox simctl listapps <device>` | Read-only | `device*` (string) | List installed applications on a simulator device. |
| `sim.getenv` | `xtoolbox_sim_getenv` | `xtoolbox simctl getenv <device> <variable>` | Read-only | `device*` (string), `variable*` (string) | Read an environment variable from a simulator device. |
| `sim.keychain` | `xtoolbox_sim_keychain` | `xtoolbox simctl keychain <device> <action> [<cert_path>]` | Destructive | `action*` (add-root-cert\|add-cert\|reset), `cert_path` (string), `device*` (string) | Add a public certificate or reset the simulator device keychain. |
| `sim.create` | `xtoolbox_sim_create` | `xtoolbox simctl create <name> <device_type> [runtime]` | Mutating | `device_type` (string), `name*` (string), `runtime` (string) | Create a simulator device. |
| `sim.delete` | `xtoolbox_sim_delete` | `xtoolbox simctl delete <device>` | Destructive | `device*` (string) | Delete a simulator device and its data. |
| `sim.erase` | `xtoolbox_sim_erase` | `xtoolbox simctl erase <device>` | Destructive | `device*` (string) | Erase all contents and settings on a simulator device. |
| `sim.run` | `xtoolbox_sim_run` | `xtoolbox run --app <app_path> [--device <sel>] --json` | Mutating | `app_path*` (string), `device` (string), `dry_run` (boolean), `open_url` (string), `screenshot_path` (string), `terminate_existing` (boolean) | Install and launch an app on a simulator or preview the steps. |
| `sim.screenshot` | `xtoolbox_sim_screenshot` | `xtoolbox simctl io <device> screenshot <output_path>` | Mutating | `device*` (string), `output_path*` (string) | Save a simulator screenshot to a local file. |
| `sim.viewer` | `xtoolbox_sim_viewer` | `xtoolbox xsim viewer <device>` | Mutating | `device*` (string) | Launch the simulator viewer in the background. |

### Simulator Pool (3)

| ID / RPC Method | MCP Tool | CLI Equivalent | Mode | Parameters | Summary |
| --- | --- | --- | --- | --- | --- |
| `sim.pool.status` | `xtoolbox_sim_pool_status` | `xtoolbox xsim pool status --json` | Read-only | `pool` (string) | Inspect Stage G simulator standby pool capacity and active leases. |
| `sim.pool.lease` | `xtoolbox_sim_pool_lease` | `xtoolbox xsim pool lease --owner <owner> --json` | Mutating | `device_type` (string), `owner*` (string), `pool` (string), `runtime` (string), `ttl_secs` (integer) | Acquire an atomic simulator device lease from a Stage G pool. |
| `sim.pool.release` | `xtoolbox_sim_pool_release` | `xtoolbox xsim pool release <lease_id> --json` | Mutating | `lease_id*` (string) | Release a simulator lease back to the Stage G standby pool. |
