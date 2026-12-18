---
title: Introduction
description: Meet the StackFlip iOS toolchain (xtoolbox, xdev, xsim, and PearCode), built for Linux iOS development with native macOS passthrough.
---

# Introduction

StackFlip's toolchain brings a complete, repeatable iOS development loop to Linux while staying seamless on macOS. Four focused tools cover environment setup, building and debugging, running the iOS Simulator, and coding-agent integration:

<ProductLineup />

## How the Pieces Fit Together

- **Isolated, verifiable installs:** `xtoolbox` ships as a single static musl binary on Linux and a native binary on macOS. Every managed Component is verified against a minisign-signed Manifest, swapped atomically, and reversible offline with `xtoolbox rollback`. See [Toolchains & Components](/guides/toolchains-and-components) and [Security, Verification & Updates](/reference/security-and-updates).
- **Zero Apple file redistribution:** `xtoolbox` never hosts, mirrors, or modifies `Xcode.xip` or simulator runtime `.dmg` archives. You fetch them directly from Apple or import local copies into the content-addressed [Apple Artifact Store](/guides/apple-artifact-store).
- **Standard `simctl` parity:** Instead of a proprietary simulator CLI, `xtoolbox simctl` matches Apple's `xcrun simctl` interface, running `xsim` on Linux and passing straight through to `xcrun simctl` on macOS. See [iOS Simulator & `simctl`](/guides/simulator-and-simctl).
- **CLI first, unified interfaces second:** One declarative 49-command schema backs the CLI, local RPC daemon, MCP server, Browser Hub, and GPUI desktop client. See [Automation & Interfaces](/guides/automation-and-interfaces).

## Where to Go Next

- Ready to install? Start with [Installation](/getting-started/installation).
- Already installed? Walk through `setup`, `doctor`, and `status` in [Quickstart](/getting-started/quickstart).
- Want the exact command surface? Browse the [CLI & Schema Reference](/reference/cli-commands).
