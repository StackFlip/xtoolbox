---
status: proposed
date: 2026-12-29
owner-approved: false
---

# Link development environments over LAN, private networks and SSH

Pair a client once with a Linux or macOS development host. At home the client
uses the LAN. Away from home it can reach the same host over Tailscale, another
private network or SSH. When the LAN works again, the client switches back
without asking the developer to pair again.

## Context

[ADR-0005](0005-project-pins-run-and-rpc-daemon.md) gives the CLI and desktop
app access to the local Toolbox through a private Unix socket. A developer with
a Linux workstation and a Mac needs to know which machine owns each simulator
and which one will receive a command. A hostname can change, and two different
networks can assign the same address to different machines.

We borrow the separation of host identity and connection routes from
[T3 Code's remote architecture](https://github.com/pingdotgg/t3code/blob/90e8b2e9a45af61ab54261950c0e436c4e5f8dbd/docs/internals/05_remote.md).
All links work directly over networks the developer controls. StackFlip will
operate no account service, host directory, pairing broker or traffic relay
for environment linking. There is no equivalent of T3 Connect.

## Decisions

### 1. Give each environment a stable identity

An environment is one user's Toolbox state on a Linux or macOS host.
Persist its ID and host key across restarts, upgrades and address
changes. Store the display name, approved routes and last working route under
that ID. A changed host key requires explicit verification before reconnecting.

The CLI and desktop share selection and routing logic in `xtoolbox-core`.
Local remains the default. **Settings → Environments** lists each host once
with its platform, connection state, active route and available alternatives.
Group simulators and physical devices under their owning host. An operation
stays on the selected host even if the connection drops. Never redirect work
to another environment or to the client's own machine.

### 2. Pair directly and revoke each client independently

Keep `xtoolbox serve` on the existing `0600` `STATE/rpc.sock`. Linking is off by
default. Enabling it starts a separate, authenticated endpoint on interfaces
the owner selects. Keep the Browser Hub and MCP exposure settings unchanged.
An SSH connection can forward to a local linking endpoint without opening a
LAN listener. Use the user's SSH configuration and verify the SSH host key.

1. The host creates a short-lived, single-use invitation. A QR code or pairing
   link carries initial addresses, a host key fingerprint and the invitation
   secret. For a manual address or SSH target, compare the fingerprint with
   the one displayed on the host and approve the pairing there.
2. The client verifies the host over an encrypted connection before presenting
   any invitation secret. The host consumes each invitation atomically and
   grants a distinct credential to that client. Store credentials in the OS keyring. Keep
   secrets out of command arguments, logs, diagnostics and `--json` output.
3. The owner can list and revoke clients locally. Revocation closes that
   client's sessions and rejects reconnects across every route. Disabling
   sharing closes all linking endpoints and active sessions and invalidates
   outstanding invitations.

Start with an explicit allowlist of read-only host status and device inventory
requests. Never forward arbitrary local RPC or shell commands. Apple credentials,
signing keys, device pairing records and Apple Artifacts stay on their host.

### 3. Learn routes from the paired host

The host reports eligible addresses on enabled interfaces over the authenticated
connection. Refresh them when interfaces change. The client merges duplicates,
retires stale learned addresses and preserves routes the developer added.
Discovery needs no subnet scan or public registry.

| Default preference | How the client finds the route |
| --- | --- |
| LAN | Learn private addresses on selected LAN interfaces. Exclude loopback, wildcard binds and isolated virtual bridges. |
| Tailscale or another private VPN | Detect the local Tailscale interface, including clients using Headscale. Accept manually added private addresses for WireGuard, NetBird and ZeroTier. |
| SSH | Use an explicitly configured SSH destination. |

Tailscale is optional. A shared address range such as `100.64.0.0/10` alone
cannot identify a VPN or authenticate a host. Verify the paired host key on
every route before sending credentials. Reject plaintext fallback. A user can
add a route manually if every previously learned address has changed.

### 4. Switch routes without repeating work

Reconnect using the last successful route first. On network changes, wake or
a periodic retry, check higher-priority routes in the background. Bound the
route count, parallel attempts, timeouts and retry backoff. Keep the current
connection until the preferred route authenticates and is ready. A failed
upgrade leaves the working connection intact.

If every route fails, show **Offline** and retain the pairing. Offer retry and
route editing. If a connection fails after sending a command, report an unknown
outcome until the host confirms it. Never automatically replay a mutation.

## Consequences

- LAN use needs no internet connection. Away from the LAN, the developer
  supplies a reachable private network or SSH route. Their VPN may use its
  own relays. A private Headscale server and optional DERP relay can serve
  as test infrastructure without becoming a product dependency.
- Linking a host grants no Apple device pairing rights. The existing
  `xtoolbox device tailnet` workflow remains plan-only. Wireless deployment
  needs separate physical hardware verification. Simulator operations stay
  behind the [Simctl Interface](0001-product-scope-hard-boundary-and-simctl-parity.md).
- The first release can show inventory without granting control of a remote
  machine. Each future operation needs an explicit permission and a defined
  response to interrupted execution.

## Verification

Use isolated temporary `XTOOLBOX_HOME` directories, a fake clock, synthetic
interfaces and loopback peers for deterministic tests. Cover expired and
reused invitations, a different host at the same IP, revocation during a route
change, missing Tailscale, stale routes, failed upgrades and total loss of
connectivity. Assert that linking off opens no listener and denied requests
never reach the local daemon.

For the [post-v1 release checks](../roadmap.md#post-v1-backlog), use a Linux
machine and a Mac. Pair over a LAN with internet access disabled. Then
verify LAN → Tailscale → LAN with one host entry, Headscale with the same
clients, a manually configured VPN route and SSH-only access. Remove all
routes and confirm the environment shows **Offline**. Revoke the client on
the host, restore connectivity and confirm every route denies access.
