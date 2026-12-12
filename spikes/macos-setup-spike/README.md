# macOS Auto-Setup Empirical Spike & Rented-Mac Verification Runbook

Standalone spike guide and read-only probe script gating live native macOS
provisioning work in [ADR-0006](../../docs/adr/0006-macos-auto-setup-and-offline-compat-matrix.md).
Runs on a rented Apple Silicon Mac (for example Scaleway M2, 24 h minimum lease,
>= 100 GiB NVMe / >= 75 GiB free; reserve >= 120 GiB free for a cold `.xip` +
runtime rehearsal).

## 9 Empirical Questions to Answer Before PR 3-5

1. **Live Apple IDMSA auth:** Does `apple_auth.rs`'s JSON `/signin` work against a
   real Apple Developer account, or are SRP-6a (`signin/init` + `signin/complete`)
   and hashcash headers required?
2. **Xcode `.xip` catalog entries:** Does Apple `listDownloads.action` list
   separate `Apple_silicon.xip` and `Universal.xip` files for target Xcode versions
   (e.g. `26.5` / `26.6`), and what exact `filename` / `architectures` fields appear?
3. **`.xip` filename extension behavior:** Does `/usr/bin/xip --expand <path>` accept
   a content-addressed store blob (`DATA/apple/blobs/sha256/<hash>`) without a
   `.xip` extension, or must `xtoolbox` stage a temporary `.xip` link?
4. **Minimum root (`sudo`) boundary:** Which of `xcodebuild -license accept`,
   `xcodebuild -runFirstLaunch`, `xcode-select --switch`, and
   `xcrun simctl runtime add` actually require `sudo`, and in what order must they
   run on a clean host?
5. **Simulator runtime acquisition format:**
   - What exact payload format (`dmg` vs `aea`/ota archive) does Pallas return for
     `iOS 26.5` (`23F77`), and does `xcrun simctl runtime add` accept it directly?
   - Does `xcodebuild -downloadPlatform iOS -buildVersion 23F77` work reliably over
     headless SSH with no GUI session and zero Apple Account sign-in?
6. **SSH Keychain lock behavior:** What exact exit code, stderr, and elapsed time
   does `security show-keychain-info ~/Library/Keychains/login.keychain-db` produce
   over headless SSH before any VNC/GUI login, and do `security -i` ACLs permit
   readback without GUI modal prompts?
7. **Sequoia compatibility edge check:** On macOS Sequoia `15.6+` with `Xcode 26.3`,
   does `iOS 26.5` (`23F77`) register as `Ready` via `simctl runtime list -j`, or is
   Tahoe `26.2+` strictly required?
8. **Scaleway image baseline caveat:** Verify whether the leased Scaleway image
   ships with a preinstalled Xcode (`probe.sh` records `/Applications/Xcode*.app`).
   Run both an existing-Xcode reuse test and a clean cold-install test.
9. **Observed resource peaks:** Record actual download times, `.xip` expansion time,
   `df` peak disk usage on `/System/Volumes/Data`, and `sudo` prompts.

## Read-Only Host Probe Script

Run `./probe.sh` over SSH before mutating anything on the rented Mac:

```sh
./spikes/macos-setup-spike/probe.sh --out /tmp/mac-probe.txt
```

`probe.sh` never invokes `/usr/bin/xcrun` or `/usr/bin/xcodebuild` when no full
`Xcode.app` is present (so it never triggers macOS's GUI Command Line Tools
dialog), never passes passwords, and never reads or logs cookies or keys.

## Live Greenfield Acceptance Steps (Tahoe >= 26.2 + Sequoia Comparison)

1. Capture clean baseline with `./spikes/macos-setup-spike/probe.sh`.
2. **Sequoia negative pass:** Verify Sequoia `15.x` rejects `--ios-runtime 26.5`
   offline (`< 2 s`, zero Apple login, zero downloads) and succeeds on
   `--ios-runtime 26.2`.
3. **SSH locked-keychain pass:** Confirm `apple status --json` detects locked
   Keychain cleanly without hanging, and verify `--ephemeral` setup works over SSH.
4. **Tahoe cold provisioning pass:** Run `setup --ios-runtime 26.5 --accept-xcode-license`
   with interruption/resume checks at download, expand, and runtime stages.
5. **Simulator smoke test:** Create a disposable iPhone device, boot it, capture
   a non-empty PNG screenshot, shut it down, and delete the test device.
6. **Idempotent rerun & cleanup:** Re-run `setup` twice (`< 3 s`, zero prompts, zero
   redownloads), run `apple logout`, and verify zero credentials remain in `STATE/`.
