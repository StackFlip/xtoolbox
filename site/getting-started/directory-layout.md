---
title: Directory Layout
description: Understand XDG Base Directory resolution, XTOOLBOX_HOME isolation, and every directory owned by xtoolbox.
---

# Directory Layout

`xtoolbox` separates its files into four XDG roles (`DATA`, `CACHE`, `CONFIG`, and `STATE`) so you can place large Apple Artifacts and simulator runtimes (10–60 GiB) on a secondary volume using `XTOOLBOX_DATA_DIR`, or collapse everything under one directory with `XTOOLBOX_HOME` for self-contained installs and CI runners.

## Path Resolution Precedence

For each directory role (`DATA`, `CACHE`, `CONFIG`, `STATE`), `xtoolbox` resolves the first absolute path in this order:

1. **Per-role override:** `XTOOLBOX_DATA_DIR`, `XTOOLBOX_CACHE_DIR`, `XTOOLBOX_CONFIG_DIR`, `XTOOLBOX_STATE_DIR` (must be non-empty and absolute).
2. **Unified root override:** `$XTOOLBOX_HOME/{data,cache,config,state}` (must be non-empty and absolute).
3. **Standard XDG variable:** `$XDG_DATA_HOME/xtoolbox`, `$XDG_CACHE_HOME/xtoolbox`, `$XDG_CONFIG_HOME/xtoolbox`, `$XDG_STATE_HOME/xtoolbox` (relative XDG values are ignored per the XDG Base Directory Specification).
4. **`$HOME` defaults:**
   - `DATA`: `~/.local/share/xtoolbox`
   - `CACHE`: `~/.cache/xtoolbox`
   - `CONFIG`: `~/.config/xtoolbox`
   - `STATE`: `~/.local/state/xtoolbox`

Inspect your resolved paths at any time with `xtoolbox status --json`.

## Annotated Tree

```text
DATA    ($XTOOLBOX_DATA_DIR | ~/.local/share/xtoolbox/)
├── current -> versions/<ver>/          Active xtoolbox symlink (atomic swap)
├── versions/
│   ├── active.json                     {"version": "<ver>"}
│   ├── previous.json                   Offline rollback target
│   └── <ver>/
│       ├── bin/xtoolbox                Versioned xtoolbox static binary (keep 2 by default)
│       └── .install-complete.json      Verified install receipt (sha256, bytes, source_url)
├── bin/                                Added to PATH by CONFIG/env
│   ├── xtoolbox -> ../current/bin/xtoolbox   Always active
│   ├── xdev     -> ../current/bin/xtoolbox   Always active
│   ├── xsim     -> ../current/bin/xtoolbox   Always active
│   ├── xtool    -> ../current/bin/xtoolbox   Opt-in bare Shim (xtoolbox env on)
│   ├── swift    -> ../current/bin/xtoolbox   Opt-in bare Shim (xtoolbox env on)
│   └── simctl   -> ../current/bin/xtoolbox   Opt-in bare Shim (xtoolbox env on)
├── tools/
│   ├── xtool/
│   │   ├── active.json / previous.json
│   │   └── <ver>/xtool.AppImage
│   ├── swift/                          Isolated swiftly root (SWIFTLY_HOME_DIR / SWIFTLY_BIN_DIR)
│   │   ├── home/
│   │   ├── bin/
│   │   └── active.json / previous.json
│   ├── xsim/
│   │   ├── active.json / previous.json
│   │   └── <ver>/bin/xsim
│   └── xdev/
│       ├── active.json / previous.json
│       └── <ver>/bin/xdev
├── apple/                              Content-addressed Apple Artifact Store (never silently evicted)
│   ├── blobs/sha256/<sha256>           Unmodified Xcode.xip and simulator runtime DMGs
│   └── index.json                      Artifact metadata and reference tracking
└── runtimes/
    └── ios/<ver>/                      Staged iOS Simulator runtime directories (XSIM_RUNTIMES_DIR)

CACHE   ($XTOOLBOX_CACHE_DIR | ~/.cache/xtoolbox/)
├── downloads/                          Resumable .part staging & verified manifest pair targets
├── manifest.json                       Last verified Manifest
├── manifest.json.minisig               Detached Ed25519 minisign signature
├── update-check.json                   24-hour background update check metadata
└── lldb-ios/<hash>/usr/                Isolated Swift/LLDB shadow tree (xtoolbox lldb-setup)

CONFIG  ($XTOOLBOX_CONFIG_DIR | ~/.config/xtoolbox/)
├── config.toml                         Channel, pins, keep_versions, bare_shims, container_engine
├── env                                 POSIX shell PATH snippet (sh/bash/zsh)
├── env.fish                            Fish shell PATH snippet
├── completions/                        Local copies of installed completion scripts
└── xsim/                               Persisted xsim configuration (XSIM_CONFIG_DIR)

STATE   ($XTOOLBOX_STATE_DIR | ~/.local/state/xtoolbox/)
├── rpc.sock                            Local JSON RPC UNIX domain socket (0600, dir 0700)
├── setup.json                          Resumable 7-step setup wizard state
├── locks/<component>.lock              Per-component advisory file locks
├── logs/                               Per-operation log files
└── xsim/
    └── prefixes/                       Per-runtime xsim simulator state (XSIM_STATE_DIR)
```

## Upstream Tool Directories (Read-Only Boundary)

`xtoolbox` never relocates, overwrites, or deletes directories owned by upstream tools:

- `~/.config/xtool` — owned by `xtool`. `xtoolbox doctor` inspects it read-only; `xtoolbox implode` explicitly refuses to touch it.
- `~/.swiftpm` — owned by Swift Package Manager (including `~/.swiftpm/swift-sdks/darwin.artifactbundle`). `xtoolbox doctor` inspects it read-only and `xtoolbox xdev` / `lldb-setup` discover it automatically unless `XTOOLBOX_DARWIN_SDK` is set.

## Putting Large Artifacts on a Secondary Drive

If your home partition has limited space, point `XTOOLBOX_DATA_DIR` at a larger fast volume while keeping config and state under your default XDG directories:

```sh
export XTOOLBOX_DATA_DIR="/mnt/nvme/xtoolbox-data"
```

Because `DATA/apple` and `DATA/runtimes` both live under `XTOOLBOX_DATA_DIR`, all Apple Artifacts, extracted SDKs, and simulator runtime staging automatically move together.
