# TODO

[xtoolbox](#xtoolbox) · [xsim](#xsim) · [xdev](#xdev)

Finished work is marked **to be reviewed**. Only the owner checks an item off.

## xtoolbox

### First run and toolchain setup

- [ ] Ask for the user's goal first during setup (simulator only, build only, or build and simulate) and require only what that goal needs, instead of requiring Xcode for everyone: support adding the other half later without starting over, add a flag for scripts, and make `doctor` report only what the chosen goal needs. Write a short proposal of the flow (with our own screens, layout, wording, and artwork) for the owner to review before replacing the current setup, then record it in an ADR if agreed
- [ ] Finish `xtoolbox install swift` when the computer lacks packages Swift needs, and print the command that installs them. Until now the installation failed after the 1 GB download (seen on a new Ubuntu 26.04 on 29 Dec: `binutils-gold gnupg2 libcurl4-openssl-dev libpython3-dev libz3-dev`) — **to be reviewed**. Tried in an empty Ubuntu 26.04 container: when Swift can't start without a package, the error names the command, and the next run takes a few seconds and downloads nothing again
  - Check for these packages before the download, and in `xtoolbox doctor` and the desktop app, so that nobody finds out at the end
- [ ] Keep Swift in our own folder. `swiftly` puts toolchains in `~/.local/share/swiftly/toolchains` because we never set `SWIFTLY_TOOLCHAINS_DIR`, although our code looks for them in `tools/swift/home/toolchains`. Move or keep using toolchains that are already installed
- [ ] Test first-run setup on Windows with WSL2 and WSLg
- [ ] Manage `swbuild` and expose it to `xdev`
- [ ] Review and polish interactive CLI/TUI UX across all StackFlip CLIs (`xtoolbox setup`, `xdev run:ios -d` device picker, and all other interactive prompts) before release: replace plain numbered text prompts (`Select a device: 1) ... Number [1]:`) with a real keyboard-navigable TUI (keeping non-TTY / `--json` / script flags clean)

### Downloads and Xcode imports

- [ ] Verify Xcode imports still work after disconnecting the source drive — **to be reviewed** (`85e3f3d`)
- [ ] Test recovery from interrupted downloads and imports — **to be reviewed** (`4e4d17d`, `85e3f3d`)

### Signing and App Store uploads

- [ ] Automate signing certificates and provisioning profiles
- [ ] Verify distribution signing with a real App Store build
- [ ] Support App Store uploads without a `.p8` key

### Branches and releases

- [ ] Use `develop` for feature work in xtoolbox, xsim and xdev — **to be reviewed** (xtoolbox `35142ef`, xsim `0fdb848`, xdev `d608e42`). All three switched on 26 Dec, before Preview 4. The release guides and commit rules now describe the workflow.
  - Merge `develop` into `main` without squashing, wait for CI on `main`, then tag the tested commit. Merge release-only fixes back into `develop`.
  - Preview the generated notes with `just release-notes <version>` and check the migration instructions before publication.

### Crash reports and privacy

- [ ] Resolve crash reports to source lines with `.dSYM` and DWARF — **to be reviewed** (`8478bda`, `28f0264`)
- [ ] Add privacy controls and PostHog error reporting to the desktop app

## xsim

### Installation and Preview 4 releases

- [ ] Integrate Linux onboarding with the latest boot changes — **to be reviewed**
- [ ] Rebuild the runtime image so Docker can prepare runtimes from the DMG — **to be reviewed**
- [ ] Retest fresh installs on Docker and Podman after integration — **to be reviewed**
- [ ] Merge upstream Darling into our fork once cells 2 and 4 are merged (cells 2 and 4 are now merged in darling `f5535e981` and xsim branch `a7d0054`..`2884491`), and before the Preview 4 image; compare the boot, system call and framework checks and the boot time before and after — **to be reviewed** (darling `422758a0d`). System calls: 0 of 77 fail. Frameworks: 1 of 59 fails (Vision, as before). A boot takes about 2 s longer; the cause is still open. The first merged build ended apps when they scrolled; that is fixed, and the fix is in every image built since
- [ ] Rebuild all four Preview 4 images with the final source pins and LLVM 21. Repeat fresh installs, boot and app launch tests before publishing the images and updating their pins
  - The image for x86_64 iOS on x86_64 Linux is built with LLVM 21 (darling `bc248b4bb`, xsim `8b2015c`) and tested on 27 Dec: 0 of 77 system call checks fail, and the strict audit finds nothing after a cold and two warm starts. The other three are still to be built
- [ ] Preview 4: decide how the images of all four cells are published. `pins/oci.toml` holds one pin, for x86_64 iOS on x86_64 Linux
- [ ] Build the images of all four cells with one command — **to be reviewed** (xsim `3d524bd`)
- [ ] Preview 4: decide whether to trim the compilers in the runtime image (about 480 MB unpacked) or move them to a second image
- [ ] Verify upgrades and rollback to preview.3 with existing runtimes. Tested on 24 Dec with Podman and Docker: the runtime, devices, an installed app and its files survive the update, `xsim setup --refresh-runtimes`, going back to preview.3 and updating again. Before the fix, no existing Podman device started after an update — **to be reviewed** (xsim `84f0ac4`)
  - Repeat with the final Preview 4 packages
  - Tell people in the release notes to run `xsim setup --pull --refresh-runtimes`. The refresh took 4 minutes here. Explain that a runtime prepared with preview.3 needs to be added again from the DMG to get the new shared cache

### Runtime preparation, updates and disk space

- [ ] Prepare runtimes with the image from `XSIM_OCI_IMAGE`, as simulators already do — **to be reviewed** (xsim branch `637283a`)
- [ ] Build the shared library cache while preparing a runtime (4.4 GiB, about 10 minutes on a hard disk) — **to be reviewed** (xsim branch `e6f2c47`)
- [ ] Preview 4: offer to delete the DMG once a runtime is prepared, with deletion as the recommended choice (saves about 10 GB) — **to be reviewed** (`dd5e810`)
- [ ] Refresh a prepared runtime from its own files after an `xsim` update, so the deleted DMG is not needed again — **to be reviewed** (xsim branch `e6f2c47`)
- [ ] Offer the runtime refresh in the desktop app after an `xsim` update, on the Overview and Simulators pages. Tested offline; not yet clicked in the running app — **to be reviewed** (`47e2c3a`, xsim `0b4334e`)
- [ ] Measure disk use and boot time for a compressed read-only runtime (EROFS, SquashFS) and for booting from the DMG, against today's 23 GB copy — **to be reviewed**: only SquashFS is measured. With zstd it needs 9.3 GiB, against 23 GB for the copy. Mounted through FUSE, the Home screen did not appear within 120 s in 2 of 2 boots; with the copy it took 44 s and 98 s on the same busy machine. A kernel mount needs root and was not tried. EROFS, Docker, and booting from the DMG are not measured. Recommendation for now: keep the copy and offer to delete the DMG
- [ ] Run the simulator without Xcode or an Apple ID: first list every file taken from Xcode (host CoreSimulator parts, device profiles, etc.) and what each is used for, then replace each with our own implementation, source it from the runtime DMG, or make it optional with a clear note on what is lost — never copying or hosting Apple files, including device profiles
  - [ ] Show the screen with our own library and display server instead of Xcode's SimFramebuffer. Home screen, Settings, Safari and scrolling work on x86_64; the home screen was ready after 42 s and 43 s, against 38 s and 50 s with Apple's library. The Home screen and Settings also work with arm64 iOS on x86_64 — **to be reviewed** (xsim `6fb3144`; older runtimes need a refresh)
  - [ ] Describe the iPhones ourselves, from published facts. All 11 were booted next to a simulator with Apple's description on x86_64: same home screen, Settings opens, no crashes — **to be reviewed** (xsim `014111d`; older runtimes need a refresh)
  - [ ] Pass on touches, keys and buttons with our own library instead of Xcode's SimulatorHID. Taps, long press, drag, typing and buttons match Apple's library on x86_64. Pinch and turn now work; with Apple's library the second finger was lost. A tap also works with arm64 iOS on x86_64; the other gestures and keys are not tried there — **to be reviewed** (xsim `5e59bf2`; older runtimes need a refresh)
  - [ ] Add what our touch library still lacks: the proximity sensor, game controllers, a pencil and a mouse
  - [ ] Prepare a runtime from the simulator DMG alone, without `Xcode.xip`. Prepared and booted this way on x86_64 with Podman and with Docker: the Home screen appears, Settings opens and taps work. It needs a new runtime image, and `xtoolbox setup` still asks for `Xcode.xip` until setup asks for the goal first. arm64 iOS on x86_64 also starts this way, opens Settings and answers a tap. — **to be reviewed** (xsim `d54310b`, `39178ff`)
  - [ ] Build the runtime image without the iPhoneSimulator SDK. The app helper now compiles with Darling's headers and gives the same machine code. On x86_64 it opened Settings and the clipboard, dark mode and the app list worked. All four images were built this way from `main`. Both for x86_64 computers work; the two for ARM64 computers have not started a simulator yet — **to be reviewed** (xsim `c2d4c67`)

### Boot time and simulator recovery

- [ ] Do not lose the folder `lsd` (iOS's list of apps) waits for at the first start of a new device. Two iOS services share one work folder and one empties it as it starts, so `lsd` sometimes crashed and was started again (1 of about 60 starts). Starting the second service on demand separates the two steps by about half a second — **to be reviewed** (xsim `81f032f`)
- [ ] Reach the Home screen also after a very slow first start. iOS's input service lost shared memory for every program that connected to it, and after about 7 minutes behind the Apple logo SpringBoard crashed at every start. The cause was in Darling: a label that iOS puts on memory was read as an option of our own. Held back for 10 minutes on purpose, a new simulator now reaches the Home screen (x86_64). Needs a new runtime image — **to be reviewed** (xnu `6f777514`)
- [ ] Bring cold boot below 30 seconds. Measure five cold starts with the shared library cache changes (xsim `61b1e23`) and check that Settings stays open. An empty program dropped from 1.14 billion to 377 million instructions. Full boot time still needs measuring.
  - [ ] Share Darling's system libraries through the simulator's cache, so that programs no longer load them one by one — **to be reviewed** (dyld `9be47ab`, xnu `4f37bc99`, darling `bc248b4bb`; needs the new image and a runtime refresh). First start of a new device on 27 Dec, two starts each: 168.6 and 173.2 s of processor time instead of 194.7 and 198.4 s (13% less), but Home is not there sooner: 48 to 62 s with both, on a busy computer. Settings and Contacts stayed open in 5 of 5 tries
  - [ ] Read folders with many entries faster, also from several threads at once — **to be reviewed** (xnu `a44a50d6`; needs the new image). With it, Home came after 45.5 and 45.6 s in two starts, and after 85 s in one start right after the runtime had left the computer's memory
  - Why a first start is slow, measured on 27 Dec: from second 8 to 36 everything waits for one iOS service (`lsd`) that registers all built-in apps one after the other. About three quarters of its processor time is Apple's own code, so faster system calls can shorten this part by half at most
  - [ ] Start new simulators fast right after setup — **to be reviewed** (xsim `4441203`, xtoolbox `6371c4f`). After a runtime is added or refreshed, `xsim` starts one simulator once and keeps its data as a template, also for other iPhone models. A new iPhone 17e is then ready in 14 to 18 s, an iPhone 17 Pro in 22 s and an iPhone SE in 19 s, instead of about 46 s. Adding a runtime takes about a minute longer; `XSIM_DISABLE_AUTO_TEMPLATE=1` turns it off, as our GitHub action does
  - Without a template, three cold starts with the new image on 27 Dec took 51.9, 45.3 and 45.6 s until Home was ready, on a busy computer. Settings stayed open in all three. The 30 s target is still open
  - [ ] Try one start-up library instead of five: apps and many iOS services load up to six small `xsim` libraries (shared memory, surfaces, input, start-up, drawing, files). Measured on 26 Dec, so not worth building: all six together are 9% of the work of a program start (38 of 415 million instructions), and the two that most services get are 2%. One joined library could save only a part of that — **to be reviewed** (measurement only, no commit)
  - [ ] Let the workers of Darling's server sleep at once instead of first waiting 5 µs for the next request. In four boots the wait did not make the start faster, and the server used about 2 s less CPU time without it — **to be reviewed** (darling `d54f66291`, darlingserver `066e41e`). The finished image reaches the Home screen as fast as the one before, uses 1.4 s less server CPU time per boot, and 0 of 77 system call checks fail
  - [ ] Start the services that follow the Home screen at the same time instead of one group after another: a restart is ready after 10.4 to 10.7 s instead of 11.5 to 11.9 s — **to be reviewed** (xsim `f5cec10`). Starting more services before Home was tried too and saved nothing
  - [ ] Never start the macOS `configd` and `securityd` that the Darling merge brought in; iOS does not use them. The keychain works without them with Podman and Docker — **to be reviewed** (xsim `1b7e959`)
- [ ] Keep the simulator running when a guest program makes invalid or unsupported kernel calls, or when memory runs short; before, any program could end the whole simulator — **to be reviewed** (darling `fcd696405`)
- [ ] Show a simulator as shut down when its server dies, and keep the crash report in the session's `dserver.log` — **to be reviewed** (xsim branch `6bb3dd7`)
- [ ] Keep a simulator running when its display server is slow to answer — **to be reviewed** (xsim branch `53a69d2`)
- [ ] Make `XSIM_CONTAINER_NETWORK=host-raw` start as fast as the default on Podman. It reaches the Home screen again (it did not in preview.3), but the first start took 84 s, because `lsd` (iOS's list of apps) walks the app folders more slowly there. The cause is still open
- [ ] Wait in `simctl bootstatus` until contacts, location, the pasteboard and other late services are registered; before, an app launched right after it was told for about 2 s that they do not exist — **to be reviewed** (xsim branch `85de860`)

### App launch and debugging

- [ ] Fix `simctl launch` in runtimes prepared from the DMG (missing `appctl` bridge) — **to be reviewed**
- [ ] Keep `simctl openurl` and `simctl launch` from restarting an app that is slow to start — **to be reviewed**
- [ ] Fix the cause of the false "has since exited" report on an app's first start: SpringBoard records the process before its final exec, and Darling then replaces the task (`simctl openurl` works around it in about 6 s) — **to be reviewed** (darling `16ec5c2b1`)
- [ ] Support the options of `simctl launch` (console, output files, `--terminate-running-process`, `--arch`) — **to be reviewed** (xsim branch `e14fd16`)
- [ ] Support `simctl launch --wait-for-debugger` — **to be reviewed** (xsim `bf36240`): the app waits before its first line of code, and LLDB and `gdb` attach, stop it at a breakpoint and let it go on. Tried in a simulator on 26 Dec. Users need a runtime refresh
- [ ] Let LLDB name Apple's libraries and stop in them — **to be reviewed** (xsim `54ffd57`): a breakpoint in UIKit set before the app starts is hit, and backtraces show the names of all system libraries (491 in the test app, 76 before). Tried in a simulator on 26 Dec. LLDB took about a minute to read the names with an unoptimised build; measure the faster reads and index caching in `347d77d` on a full simulator
  - Measured on a full simulator on 27 Dec with `347d77d`: LLDB is ready after 21.6 s the first time and 19.0 s the second time, instead of 44.9 and 31.6 s
- [ ] Compare on a Mac: an exception that nothing catches on a dispatch queue ends the app without the usual message. Apple's `libdispatch` for x86_64 simulators in iOS 26.5 holds an address there that points nowhere, so an Intel Mac should do the same. On the main thread and on an `NSThread` the message appears

### App containers, permissions and isolation

- [ ] Give every app its own container as home directory; before, apps wrote to the device's home — **to be reviewed** (xsim branch `17e1e40`)
- [ ] Return app group containers from `simctl get_app_container <app> groups` — **to be reviewed** (xsim `1248023`): only the groups in the app's own entitlements. Still to compare with a Mac: the output of `groups` and the error for a group that the app does not have
- [ ] Files written by apps under Podman belong to a sub-user ID on the host, so the user cannot delete them directly — **to be reviewed** (xsim branch `44e06c8`)
- [ ] Isolate apps by default, on Podman and Docker: a hostile test app must fail to read the user's home folder, reach a service on the host's loopback, see another device's processes, and write outside its own data. Keep a simple, documented way to allow a port (Expo needs one), and check Expo, debugging and the viewer afterwards — **to be reviewed** (xsim branch `0880dd1`, `44e06c8`; zero escapes on Podman and Docker, `XSIM_ALLOW_HOST_PORTS` forwards only allowed ports, DNS/debugserver/screenshots verified; Darling `Mode::Root` startup still needs container `SYS_ADMIN`/`SYS_PTRACE` and Docker `apparmor=unconfined` until upstream Darling's rootless/nonroot server is merged, after which guest apps already run as UID 1000 with `CapEff=0`)
- [ ] Reach an allowed port such as Expo's also through the computer's own network address under Podman — **to be reviewed** (xsim branch `a722095`)
- [ ] Boot on Podman for users whose ID is not 1000 — **to be reviewed** (xsim branch `ad111a5`; not yet tried as another user)
- [ ] Boot on Docker for users whose ID is not 1000, as on GitHub's runners (1001) — **to be reviewed** (xsim `f7a2c65`; needs a rebuilt image). Tried as user 1001: Home screen in 41 s, 0 of 77 system call checks fail, and install, shutdown and delete work
- [ ] Draw on computers that can neither use a GPU nor export dma-bufs, such as containers and probably GitHub's runners; the screen stayed blank — **to be reviewed** (xsim `08c364f`)
- [ ] Start simulators on computers without logind: containers, WSL without systemd — **to be reviewed** (xsim `83ef700`; existing runtimes need a refresh). A computer without the libsystemd library is still not supported
- [ ] Notice a prepared runtime whose files were moved or copied: its shared library cache no longer matches, and simulators silently needed far more memory and time. Boot and `xsim doctor` say so, `xsim setup --refresh-runtimes` repairs it — **to be reviewed** (xsim `66e1306`)
- [ ] Say when a runtime prepared by an older version has neither a shared library cache nor the builder for one (every runtime installed with preview.3): refresh and `xsim doctor` explain that it must be deleted and added again from the DMG — **to be reviewed** (xsim `699f118`)
- [ ] Give translated arm64 simulators longer to list the elements on the screen for the first time; the first list missed the 50 s limit in a virtual machine with Docker — **to be reviewed** (xsim `db4d1a8`). The repeat on a fresh Ubuntu 26.04 with Docker passed all its steps; the Home screen took 291 s there
- [ ] Let Metal and WebKit issue file tokens inside apps — **to be reviewed** (darling `9989ab065`)

### Process output and logging

- [ ] Show the output of `simctl spawn` while the program runs, without a time limit; Ctrl-C ends the program — **to be reviewed** (xsim branch `0655941`)
- [ ] Support standard input and the options `-w`, `-s` and `-a` in `simctl spawn`: standard input and `-a` are written — **to be reviewed** (xsim `059d87b`). Standard input works only with the next runtime image, and still has to be tried in a simulator with it. `-w` is written too (xsim `8b1167c`), also for the next image; `-s` runs without a booted device and is still missing
- [ ] Let apps write to the system log, so `simctl spawn booted log stream` shows their messages — **to be reviewed** (xsim branch `191689e`)
- [ ] Format the messages of apps in `log show`; most printed "compose failure" before, now all 23,268 messages of a test are readable. The texts take about 125 MB in each simulator — **to be reviewed** (xsim `95c6aee`)
- [ ] Let apps read their own log with `OSLogStore(scope: .currentProcessIdentifier)`; before, reading the entries never returned — **to be reviewed** (xsim `95c6aee`)

### Darling and system calls

- [ ] Update the darlingserver host tests that no longer match the code — **to be reviewed** (darlingserver `23a1cb4`): 49 of 51 pass, and 2 say that they test upstream code which we do not use. They showed four fixes of upstream that our merges had left out (`1b9185e`, `23a1cb4`): crashed programs wait for the computer's crash handler, `/var/tmp` was emptied at each start, a failed start of `launchd` was not noticed, and an error could leave the server's list of connections half changed
- [ ] Find why `darlingserver` crashed and took the whole simulator down: seen once, on 26 December 2026 at 05:18:57, in a full run of the framework test app (image `ino13`), 40 s after its start, while Safari's sign-in sheet was closed and a web page was opened. The kernel reports a wrong read in `libgcc_s.so.1` at offset `21a10`, the place where the C++ unwinder looks at a return address that it knows no function for. So the server unwound a broken or already freed stack. There is no crash dump; keep `dserver.log` and a dump when a simulator ends like this
- [ ] Make `task_threads` reliable: it failed once in an app with `0x1000440c` (`MACH_RCV_BODY_ERROR` with the flag for no kernel memory), and Apple's Objective-C runtime then ends the app ("objc: task_threads failed", signal 6). Seen in a full run of the framework test app on 26 December 2026 at 06:42:39 (image `ino13`), 78 s after the app's start. The app and `simctl` calls went on normally afterwards
- [ ] Make the ways to map memory twice work that audio apps use for ring buffers (`vm_remap`, memory entries), and `minherit`, `vm_map`, and purgeable memory; they failed before — **to be reviewed** (darling xnu `c20e14ca`)
- [ ] Make common system calls of apps work (process and network queries, file attributes, spawn, signals, memory figures); 12 of 74 checks failed before, 0 of 77 now — **to be reviewed** (darling `77448ec39`)
- [ ] Fill smaller gaps in system calls: `getpeereid` reported root for other processes, and IPv6 addresses were not listed — **to be reviewed** (darling xnu `30d38370`, `44cf67d1`). `fchflags` works by now
- [ ] Let `confstr` give the user's directory and cache directory. In our simulator it fails with `EIO` for both, and only the temporary directory works: Apple's library asks a service that the iOS runtime does not contain. Check on a Mac what a simulator answers there
- [ ] Protect the simulator's own file descriptors from a program that closes every number up to its limit of 10,240: it crashed or lost its dispatch events — **to be reviewed** (darling libkqueue `5339855`, darling xnu `6ae30db4`, `a614879c`, `eab7720c`)
- [ ] Let apps replace a file safely (`replaceItemAtURL`); before, it failed with "Permission denied" — **to be reviewed** (darling `9fd270a09`)
- [ ] Report file and socket events to every part of a program that watches the same file; before, the second watch was refused or silenced the first — **to be reviewed** (darling `d067a4a8a`)
- [ ] Use far fewer of the computer's file watches (`inotify` instances). One simulator used about 460, two reached the limit of 1024 on the test machine and broke file watching in other programs. Now it is about 180 — **to be reviewed** (darling `d067a4a8a`)
- [ ] Bring the file watches of a simulator well below 128, the default limit of Linux: `darlingserver` holds the one for simulated memory warnings for all processes — **to be reviewed** (darlingserver `91dbe60`, darling libkqueue `fe08e47`, `d6cb762`, darling xnu `6ae30db4`): 136 before, 36 right after a start and 20 later
- [ ] Report changes of a file or folder that happen while an app handles the previous one; they were lost. `touch` was not reported as a change of the attributes either — **to be reviewed** (darling libkqueue `d6cb762`, darling xnu `a9145cc7`)
- [ ] Let `xsim doctor` report when the file watches of the account are used up (`fs.inotify.max_user_watches`). On 24 Dec `watchman` held 65,004 of 65,536; Podman, systemd and one of our tests were refused — **to be reviewed** (xsim `f9dd52c`, which also reports a low `fs.inotify.max_user_instances`)
- [ ] Let `darling shell` start for users other than root in images without zsh — **to be reviewed** (darling `747f2a16f`)

- [ ] Count two quick signals as two; before, a dispatch source could report three — **to be reviewed** (darling `e96cea754`): the server marks the signals it sends. 200 of 200 rounds are right, before some 5%
- [ ] Accept a second signal source for the same signal in one dispatch workloop — **to be reviewed** (darling `e96cea754`): timers and user events had the same limit, and `NOTE_TRIGGER` did nothing for a user event registered with `EV_UDATA_SPECIFIC`
- [ ] Pause background apps as a real iPhone does — **to be reviewed** (darling `970e2ad8e`, xsim `165e1d1`): a paused app uses no processor time, and terminate, update, relaunch, uninstall and shutdown end it within 1 to 2 s. Apps that play audio or hold a background task go on, and a finished background download wakes its app
- [ ] Find out why Safari and Messages are not paused in the background — **to be reviewed**: iOS decides that itself. Its log says "Ignoring suspend because this process is simulated and has background audio capabilities", so Apple's simulators leave them running too
- [ ] Test pausing apps with arm64 iOS and on ARM64 Linux (cells 2, 3 and 4)
- [ ] Pause and resume an app with a debugger attached: the debugger stopped at an unknown signal, and the app could hang — **to be reviewed** (xsim `47eeaf4`). Check on a Mac whether iOS pauses an app at all while a debugger is attached
- [ ] Give `statfs` and `stat` the same volume number for a file, as on macOS (`f_fsid` and `st_dev` differ in the simulator) — **to be reviewed** (xsim `e1b2f72`): needs a runtime refresh
- [ ] Try Debian 13 (Linux 6.12) again, where `launchd_sim` failed. The server now has a second way to identify mounted directories, for Linux 6.8 and newer; it may be the missing part

### Networking and background services

- [ ] Start a simulator while the computer has no network — **to be reviewed** (xsim `5e96975`): Podman then uses `slirp4netns`, and apps are online as soon as the computer is. Tried with a stand-in for `podman`, not with a real connection loss. Without `slirp4netns` the simulator stays offline until it is restarted. Docker is not tested
- [ ] Support Bonjour in apps: find services on the network and announce their own; before, both failed — **to be reviewed** (xsim branch `c0ea466`, `4a7d2c2`)
- [ ] Support background `URLSession` downloads, and register the services that calendars, reminders, Now Playing, sharing and StoreKit ask for; adds about 450 MB of memory once most of them run — **to be reviewed** (xsim branch `162b390`, darling `9989ab065`)
- [ ] Show Live Activities: an app can start, update and end one, and it appears on the lock screen. Before, apps got ActivityKit error 1003 — **to be reviewed** (xsim `95c6aee`, `db6cda3`). On a new simulator it takes up to about a minute to appear, because iOS first asks its own widgets
- [ ] Do not lose the widgets, share extensions and notification extensions of apps. After about 1 in 4 starts, iOS placed an installed app on the wrong volume and left its extensions out until the next start; now 20 of 20 starts are right — **to be reviewed** (darling `13e4a8b3a`, darlingserver `675f1a4`)
- [ ] Let apps browse Bonjour services together with their text records (`NWBrowser` with `bonjourWithTXTRecord`); before, the browser failed with -65554 — **to be reviewed** (xsim `3383865`)
- [ ] Compare `NWPathMonitor` with a Mac: the path is "satisfied" but supports neither IPv4 nor IPv6. We found this to be what Apple's own code answers in a simulator. The network results below it now do report IPv6 — **to be reviewed** (xnu `90ca37a5`)
- [ ] Answer the first address lookup (`CLGeocoder`) on a new device: 20 to 25 s right after its first start, while iOS downloads its first map data, 3 s a minute later, and about 1 s after that. Compare with a Mac; before, 31 s to over a minute, or no answer — **to be reviewed** (xnu `455d5cb5`)
- [ ] Make downloads in apps fast: 20 MB from the same computer took 1.8 to 9.9 s, now 0.03 to 0.06 s — **to be reviewed** (xnu `455d5cb5`)
- [ ] Connect WebRTC data channels in Safari again. Two `RTCPeerConnection`s in one page never connect: seen in 5 of 5 tries on 29 December 2026 (images `n25f` and `n27`), while the same check passed in 0.2 s on 26 December. Each side offers two UDP candidates with `<uuid>.local` names, but `iceConnectionState` never leaves `new` and `getStats()` shows no remote candidate, so the names of the other side seem never to become addresses. `mdns_bridge.rs` answers every `.local` name with 127.0.0.1 and refuses to register single records (request 2). Safari listens on the address of `en0`, so check whether 127.0.0.1 can reach it at all. A name that a guest registered should give the registered address

### Audio, speech and video

- [ ] Encode simulator video on Ubuntu 26.04 and with NVIDIA driver 620 — **to be reviewed** (xsim `6cce8c1`, `cac029d`)
  - Ubuntu 26.04 ships OpenH264 2.6 (`libopenh264.so.8`), whose structures differ from version 7. xsim looked only for version 7, so computers without a hardware encoder had no H.264 video. It now supports both
  - Driver 620 refused the parameters that xsim sent (error 8), and xsim fell back to the CPU without a reason. Three values did not match NVIDIA's public header: the place of the tuning mode, the version words of five structures, and the version of the input buffer. Checked with driver 620.85.02 on a GTX 1660 Ti, including iPhone size at 60 and 120 frames per second
  - Refused calls now show the driver's own explanation. The tests fail when the driver opens a session but refuses the parameters; before, they were skipped silently
- [ ] Start simulators as fast on XFS as on `btrfs` and `ext4` — **to be reviewed** (Darling server `33cadc2`, not pushed yet)
  - On XFS, the default file system of RHEL and Rocky Linux, iOS could not save any preference. Every start then waited for a 105 s limit: 109.9 s until the simulator was ready, cold and warm. The Darling server knew only how `btrfs` and `ext4` name a file's folder. With the fix, a freshly prepared runtime took 11.9 s cold and 12.1 s warm, one run each, while other builds ran
  - [ ] Finish the automatic first start of arm64 iOS on XFS — **to be reviewed** (Darling `dbe76633d`, not pushed yet): the first program kept the file of recorded translations locked, every other program waited, and setup gave up after 90 s
  - [ ] Translate the system libraries of an arm64 runtime once for all programs on x86_64 computers — **to be reviewed** (xsim `dcce900`, Darling `c60a2f976`): setup records which parts programs use and translates them. It takes two to three minutes and 0.7 GB
  - [ ] F2FS, ZFS and bcachefs still refuse preferences the same way. Support them, or tell people during setup
- [ ] Play and record sound in apps through the host's audio; before, apps had no audio device — **to be reviewed** (xsim branch `cfb8563`, darling `77448ec39`)
- [ ] Offer speech voices to apps; before, `AVSpeechSynthesizer` listed none, now it has the 68 of the runtime — **to be reviewed** (xsim branch `e714ecf`)
- [ ] Fix the app crash when `AVAssetWriter` writes H.264 video — **to be reviewed** (darling `b1a121a49`)
- [ ] Stop `xsim-serve` from crashing on NVIDIA GPUs when a viewer replaces its H.264 stream. The crash also shuts down the simulator. T3 Code triggers it because it opens the new stream before closing the old one — **to be reviewed** (xsim `d2d6250`; survived 40 stream replacements on a real simulator).
  - Cause: `libnvcuvid` starts a background thread for the first NVENC session in the process and passes it that session's pointer. Later sessions only raise a user count. If the first session closes while another is open, the thread reads freed memory. This is inferred from the disassembly and the tests below; NVIDIA has not confirmed it.
  - Evidence: seen with driver 580.178.04 and xsim preview.3, always as a segfault at `libnvcuvid` offset `0x19e01`. `nvenc.rs` and `encode.rs` have not changed between preview.3 and xsim `915076c`.
  - Reproduce without iOS: start `xsim-serve --codec nvenc` with `MALLOC_ARENA_MAX=2` and `MALLOC_MMAP_THRESHOLD_=131072`, as `serve_allocator_env` does for real simulators, and send generated frames to the display socket. Open `/ws?video=h264&fps=60` twice, close the first connection and keep the second. It died within a second in 2 of 2 runs. It survived 14 seconds in 2 of 2 runs each when the second stream closed instead, when the first closed before the second opened, and with `--codec openh264`.
  - Fix: open one small NVENC session before any stream session and keep it until the process exits, for example owned by `NvencRuntime` in `crates/xsim-serve/src/codec_ffi/nvenc.rs`. The isolated probe runs in another process, so it does not count. If this session cannot open, fall back to the next encoder instead of using NVENC unprotected. Measure its GPU memory, and check behaviour at the driver's limit on concurrent sessions.
  - Done when a regression test (skipped without an NVIDIA GPU) covers the failing order for at least 15 seconds, and a real simulator on the default encoder survives repeated stream replacement from T3 Code. Every stream must be closed before the test starts, because a viewer that connected first and stays open hides the bug.
  - Older versions: boot with `XSIM_H264_CODEC=openh264`. It applies to that boot only. In one rough comparison it delivered about a third of the frames and used about twice the CPU.
  - Investigation, with the test scripts and disassembly: [PearCode as a T3Code frontend](t3-thread://v2/db40c555-d0fd-4a60-8536-52e62934957b/65f8bfa6-2d6a-48f8-8191-6b7b798354ce). Agents can read it with `t3_thread_read`, thread ID `65f8bfa6-2d6a-48f8-8191-6b7b798354ce`.

### Virtual hardware and sensors

- [ ] Simulate virtual camera hardware (currently refused with `ENOTSUP`): define the test app and expected behaviour before building anything
- [ ] Simulate virtual Bluetooth hardware (currently refused with `ENOTSUP`): define the test app and expected behaviour before building anything
- [ ] Simulate virtual NFC hardware (no current support record): define the test app and expected behaviour before building anything
- [ ] Simulate virtual ARKit sensors (currently refused with `ENOTSUP`): define the test app and expected behaviour before building anything

### MCP client setup

- [ ] Add a native Rust `xsim mcp setup` wizard to register `xsim mcp` as a stdio server for Codex, Claude Code, Antigravity, and T3 Code, independently of PearCode — **to be reviewed** (xsim `0ef4adc`). Tried with the real Claude Code, Codex and Antigravity commands in an empty home folder. For T3 Code it prints what to ask an agent there, because only its agents can change its servers.
  - Detect installed clients, allow individual targets and a dry run, and explain the simulator access being granted.
  - Preserve the xsim launcher path, skip matching entries, and report disabled or conflicting entries without overwriting them.
  - Use each client's supported registration interface. For T3 Code, use `t3_mcp_servers_read` and `t3_mcp_server_update` in a connected agent session and explain how to finish when that connection is unavailable.
  - Verify each registration, report any required session restart, and test repeat runs and failures with isolated profiles.

### Simlock compatibility

- [ ] Add an opt-in Simlock-compatible gateway to xsim's Rust server so stock T3 Code can use xsim without the PearCode fork or a separate gateway process — **to be reviewed** (xsim `2737d7f`). It is one `xsim gateway` command for the whole computer, because T3 Code treats a gateway as a pool of devices. T3 Code's own device host code lists, opens, streams and releases a simulator through it. A lease locks out agents that use `xsim mcp` (xsim `c958c12`), but not `simctl` in a shell. Not tested yet: the T3 Code windows on desktop and Mobile, and a lease that expires by time.
  - Support authenticated discovery, exclusive device leases, renewal, expiry and release. Preserve existing simulators and their data when a lease ends.
  - Verify H.264 video, touch input, agent screenshots and taps on the same live simulator from T3 Code desktop and Mobile using T3's pinned `agent-device` client.
  - Let users keep a separate Simlock pool alongside xsim. Give each source its own label, endpoint and credentials. Test identical model names, concurrent sessions and independent disconnects without changing existing Simlock settings.
  - Coordinate ownership with direct xsim and MCP clients so a second controller cannot take over a leased simulator. Use the PearCode Frontend gateway prototype as a protocol reference.
- [ ] Support the remaining `agent-device` commands through the Simlock-compatible gateway — **to be reviewed** (xsim `2737d7f`, `d8423c0`, `ee7f9d1`, `aa06359`). System alerts are visible to agents and can be answered (xsim `a7bd3e0`, `375f478`; existing runtimes need a refresh). `install`, `reinstall`, `gesture`, `devices`, `diff snapshot`, `settings`, `logs` and `--verify` were tried on iOS 26.5 with the client itself; `install-from-source` and a push through the gateway only have automatic tests. Still refused with a clear error: Wi-Fi, airplane mode, time zone, language, resetting the notification permission, limited photo access, more than two fingers, Split View, and downloads that need extra headers.
  - Match the PearCode fork first: `apps`, `open <app>`, `snapshot -i` with `@eN` refs, `press` on a ref, `fill`, `type`, `home`, `lock-screen`, `app-switcher`, `orientation`, `clipboard`, and `shake`.
  - Then cover what the client's own agent guide relies on: selectors, `--settle`, `scroll`, `swipe`, `longpress`, `back`, `find`, `wait`, `alert`, `keyboard`, and `install`.
  - Return a clear unsupported-command error for everything else. Test each command with T3's pinned `agent-device` client against a live simulator, including stale refs and expired leases.

### Simulator streams and session events

- [ ] Let an authorized client find and connect to the `serve-sim` stream for a running simulator by UDID. Keep socket paths and session files private to xsim.
- [ ] Notify connected clients when a simulator starts, stops or loses its stream. Include the UDID so clients can update the correct display.

### Device ownership and input

- [ ] Prevent two agents from controlling the same simulator at the same time. Require release, expiry or an explicit transfer before another agent can send input. Test recovery after an agent disconnects without shutting down the simulator — **to be reviewed** (xsim `c958c12`). `xsim mcp` and `xsim gateway` share one record per simulator. Control ends after 5 minutes without a change, with the agent's program, by a release, or by an explicit takeover (`sim_control`). Agents that run `simctl` in a shell are not covered, because `xsim` cannot tell them from a person. Opening a simulator in T3 Code's Device panel through the gateway counts as an agent too, so it is refused while another agent uses that simulator. Try this and decide whether watching should stay possible there.

T3 Code keeps the mapping between its threads and leased simulators through the Simlock-compatible gateway. The PearCode custom frontend is parked, so xsim should not depend on it.

### Framework and simctl compatibility

- [ ] Test Metal reflection, first with a SceneKit scene (light, shadow, floor) that must not come out empty, then by reading the bindings of `MTLRenderPipelineReflection` and `MTLComputePipelineReflection`. SceneKit binds nothing when a driver returns no reflection. Suspicion only: our pipeline replies seem to carry just the pipeline reference, but Apple's simulator driver may build reflection in the guest — **to be reviewed** (image `n21`, 27 December). The scene shows its box, light, shadow and floor, and both kinds of pipeline return complete bindings, so the suspicion was wrong: Apple's simulator driver builds the reflection in the guest
- [ ] Test function stitching: a Core Image kernel made of `[[stitchable]]` functions, and SwiftUI `colorEffect` and `layerEffect` if practical. Check the state of the "function stitching" group in metal2vulkan's coverage list first. The present Core Image check covers a Gaussian blur only
- [ ] Add our own Metal checks to the framework tests: reflection, mipmaps, multisampling, tile shaders and texture copies
  - A sweep over 121 calls of Metal's encoders on 27 December found four calls that failed the whole command buffer here; they work since xsim `1a96629`. One is left: `setStageInRegionWithIndirectBuffer`, which metal2vulkan does not build yet. Apple's simulator driver itself lacks tile shaders, depth test bounds and indirect command buffers
- [ ] Show textures in the PVRTC and 4:2:2 formats — **to be reviewed** (xsim `3f6c9e5`): an app that used a 4-bit PVRTC texture crashed. BC and HDR ASTC textures are still refused
- [ ] Let apps read what their vertex and fragment functions write into shared buffers and textures — **to be reviewed** (xsim `642ca7a`, `7d88eed`): the app read the old contents. It works for resources that a shader reaches through an argument buffer too
- [ ] Support Metal argument encoders (`MTLArgumentEncoder`), GPU addresses of buffers and resource IDs of samplers — **to be reviewed** (xsim `54d5641`). WebGL 2 needs them for uniform blocks
- [ ] Test HEVC playback: decode a short clip through AVFoundation and VideoToolbox and check the frames — **to be reviewed**: no fix was needed. On x86_64 with iOS 26.5, `AVAssetReader` and `VTDecompressionSession` each decode all 30 frames of a 3 s clip, in the right order and with the same colours as an H.264 copy. 4K, 10-bit and arm64 iOS are not tried
- [ ] Build a clean-room framework test suite using a two-agent split (one agent writes plain behavioral checklists with zero code; a second agent implements our own tests from those checklists and Apple's documentation), starting with the frameworks used by the 72-app checklist. One raw Swift app, the same file for `xsim` and the Mac: it lists every public framework and shows which have no test yet, reports "Apple's simulator cannot do this either" separately, and after a crash or hang starts again with the next check. The checklist is written (1,593 behaviours, 431 of them common in ordinary apps) and waits for the owner's review. A first version of the app runs from start to end on `xsim`: 434 of 452 checks passed on 26 December 2026 (xsim `47eeaf4`). Five batches cover system calls, data, networking, web pages, links, notifications, location, SwiftUI, UIKit, text, animation, film, sound, Metal, photos, contacts, calendar and StoreKit; all were reviewed independently, and the mistakes found are fixed; the last fixes still need a second look. It has not run on a Mac
- [ ] Replace the made-up "Mac reference" files in `xsim-simctl/fixtures` with recordings from a real Mac: the lists of devices, runtimes, pairs and apps contain `xsim`'s own paths and sample apps, so their tests mostly compare `xsim` with itself
- [ ] Show content in the share sheet: `UIActivityViewController` opens as an empty sheet and stays empty for at least 15 s — **to be reviewed** (xsim `94cc333`): iOS's 20 on-demand interface programs were never registered. On a new x86_64 simulator the sheet shows the link's preview, apps and actions. Confirmed with the framework test app on xsim `fc4769a`: preview, "More" and "Copy" appear. The app's own share extension is not in the row; check on a Mac whether it should be
- [ ] Compare the AirPlay button (`AVRoutePickerView`) with a Mac's simulator: a tap opens nothing here, and no program reports an error
- [ ] Register the services that public frameworks ask for — **to be reviewed** (xsim `cb286aa`): two test apps call 78 entry points of Apple's frameworks. 18 more services now start on request, so alarms, Live Text, passkeys, Wallet, CallKit, Game Center, MIDI, file providers, Shortcuts, Screen Time and Translation get an answer. They cost about 115 MiB after a start and 0.7 s until the last service is ready; Home is as fast as before
- [ ] Draw video pictures (`420f`, `420v`) correctly with Core Image and Metal — **to be reviewed** (xsim `fc4769a`): apps got the wrong address for each plane and overwrote our own layout record, and the Metal server refused every plane but the first. Vision now finds text in an app. Needs the next runtime image
- [ ] Show launch screens: the screen was black for some 3 s at each app start, until the app's first picture — **to be reviewed** (xsim `2a23536`): the service that draws launch screens was never registered. Launch screens from `Info.plist` and signed storyboards show. It uses about 14 MiB while it runs
- [ ] Seal an app's resources when `xdev` signs it (`_CodeSignature/CodeResources`, hash slots 1 and 3), as Xcode does. `xsim` now keeps an existing seal when it converts a universal or device build (xsim `1b29501`). Without the seal, iOS refuses the launch storyboard (error -67056), marks the app's launch image as bad until its next update, and shows a black screen. A test app with a seal works
- [ ] Sign with the project's own rights in `xdev`: it always writes the same three, so push registration ("no valid aps-environment") and shared app groups fail in simulator builds. Put them into the section `__TEXT,__entitlements` too, as Xcode does; an app from `xdev` has them only in its signature, and we have not tried that on a Mac
- [ ] Put `app.manifest` into release builds with `expo-updates` in `xdev`; without it Bare Expo crashes at the start
- [ ] Build an app for both chip types with `xdev`: the help lists `--arch universal`, but the command refuses it
- [ ] Look at the start of Safari, Reminders and News on a Mac's simulator: their launch storyboards are missing from Apple's own seal, so iOS refuses them here and the screen stays black. The files are Apple's, unchanged, so a Mac may do the same
- [ ] End the running app when a new version is installed: the old one stayed open, and `simctl launch` showed it again — **to be reviewed** (xsim `160d718`): React Native's tool, for example, runs `install` and `launch` without `terminate`. Needs a runtime refresh. Check on a Mac that `simctl install` ends the app
- [ ] Donate an App Intent (`IntentDonationManager`): `linkd` refuses the test app because it finds no team ID. Apple's own simulators have had App Shortcuts problems since iOS 26.4, so compare with a Mac
- [ ] Add a check of a Metal texture made from each plane of a video picture to ParityApp, so that it stays fixed
- [ ] Run `CADisplayLink` at the rate that the screen reports — **to be reviewed** (xsim `cda1fa8`): iPhones without ProMotion, such as the iPhone 17e and 16, now run at 60 Hz like the real ones. There a link calls back 60 times per second with a `duration` of 1/60 s. ProMotion iPhones stay at 120 Hz, although `UIScreen.maximumFramesPerSecond` says 60 on all of them. Confirmed for the iPhone 17e with the framework test app on xsim `47eeaf4`; check on a Mac what it says for an iPhone 17 Pro
- [ ] Make thumbnails of files — **to be reviewed** (Darling `darlingserver` `e26c41a`, needs a new runtime image): `QLThumbnailGenerator` failed for every file because the request to share the file with the thumbnail service was refused. A picture, a PDF and a text now give the right image. Confirmed with the framework test app on xsim `47eeaf4`
- [ ] Make WebGL work in Safari: a new `webgl` or `webgl2` context is already lost when the page gets it, so nothing is drawn and no error event comes. All 12 WebGL checks of our Safari test fail this way on xsim `47eeaf4` with the newest image, in every run. Likely cause: Metal's `newSharedEvent` and `newEvent` always return nil (200 of 200 calls; the graphics server refuses message 12, operation 28), and WebKit gives up on a context without a shared event. WebKit's graphics library itself draws and reads back the right pixel here. WebGPU gives no adapter either: WebKit wants GPU family Apple 4 or Mac 2 and we report up to Apple 2. Compare that with a Mac first — **to be reviewed** (xsim `403b3cd`; needs a new image, `n21` does not have it). The likely cause was right: our server refused `newSharedEvent`. In a web view, WebGL 1, WebGL 2 and a fence now give the right pixels. Our 12 Safari checks have not run on it yet
  - [ ] Draw WebGL pages that use uniform blocks and transform feedback — **to be reviewed** (xsim `e7ff5d3`, `2fb5a4c`, local branch): the server misread descriptions of Metal argument buffers that point at structs, and refused the drawing. The cases of our one-minute graphics test now give the right values, and the new reader accepts all 253 descriptions recorded from iOS
  - [ ] Measure WebGL again on a quiet computer: a simple page took 125 to 185 ms per frame on a busy one, and 67 ms with nothing drawn. The drawing jobs themselves need 1.7 ms
  - [ ] Show an app the value that the GPU gave a Metal event: `signaledValue` keeps the last value the app set, while waiting and notifications work. Compare with a Mac first
- [ ] Refuse a connection to a closed port of the host at once: from the simulator, `connect()` to `172.17.0.1` on a port where nothing listens stays "in progress" for more than 35 s, while the host itself and a closed port on the simulator's own `127.0.0.1` refuse at once. A page or app then waits instead of showing its error. Seen with Safari and a small C program on xsim `47eeaf4` — **to be reviewed** (xsim `effeb64`, documentation only). The fault is in `pasta`, Podman's network helper, not in xsim: its reset packet has no ACK flag, so the connecting side ignores it. The version in Ubuntu 24.04 has the fault and a plain container shows it too. With `pasta` `2025_01_21` the same connection is refused at once
- [ ] Show video in its real colours, in Safari and in every other app: the picture is on screen since xsim `fc4769a` and the newest image, but H.264 and HEVC clips labelled BT.709 are converted with the BT.601 matrix. Green (40, 180, 60) becomes (51, 204, 63) and red (220, 40, 40) becomes (204, 21, 42), exactly what that mix-up gives. `AVPlayerLayer` and `AVPlayerViewController` in the framework test app show the same: red (255, 0, 0) becomes (233, 0, 2). Reading the same frame through a canvas or `AVAssetReader` gives the right colours, so only the way to the screen is wrong. Test clips with both labels, and the full range too — **to be reviewed** (xsim `8b2015c`; needs the new image). iOS asks for the colour matrix of a picture and our server did not pass it on. With the new x86_64 image, BT.709, BT.601 and full range clips are within 2 steps of the real colours, in an app and on a web page
- [ ] Find why a film is sometimes shown as green and grey blocks: two players show the same small H.264 film at the same time in the framework test app, and in 1 of 4 runs on the newest image the larger one was scrambled while the other was right (page `film-and-metal`, 26 December 2026). It looks like a picture that was not decoded completely
- [ ] Give apps a right picture of their own window: `drawHierarchy(in:afterScreenUpdates:)` shows a running animation 10 to 20 s ahead of the screen, while the screen itself is right. In a new app the picture is right, and the lead grows with the age of the process, so its clock is the first thing to look at (framework test app, xsim `47eeaf4`)
- [ ] Start RealityKit: making an `ARView` with `.nonAR` ends the app with SIGFPE in every try (xsim `47eeaf4`, image `ino13`). The fault is in `re::RenderManager::init`, called by `re::Engine::init`; probably it divides by a number that our graphics device or screen reports as 0. `RealityView.box-without-camera` in the framework test app shows it. Cause found on 27 December: it asks how much memory a texture takes in a Metal heap, our server refuses, and it divides by the alignment 0. — **to be reviewed** (xsim `5251d94`; needs a new image, `n21` and `n22` do not have it). Boxes with plain, unlit and metal materials appear in their colours, with and without a lamp. `RealityView.box-without-camera` passes with image `n23`, on x86_64 and on arm64 iOS. On arm64 iOS in Cell 4 (image `n22`, so without this fix) the app does not crash, but the box is missing and only the background is drawn; run the check there too
  - [ ] Compare RealityKit's metal material with a Mac: two of the three visible sides of a red metal box are black here
- [ ] Let `simctl privacy grant photos` give full access: the entry got `auth_version` 1 in iOS's permission database, and iOS asked again when the app opened the photo library. It is 2 now, and an app sees full access after the grant and none after `revoke` — **to be reviewed** (xsim `b1aae2a`)
- [ ] Keep an app's rights (entitlements) when `simctl install` signs an app for both chip types again: the new signature has none, so keychain calls fail. Seen with Bare Expo on xsim `47eeaf4`: 18 keychain and file tests fail in the joined app and pass in the x86_64 app. Apps from Xcode also carry them in a section of the program (`__TEXT,__entitlements`), and apps with that section work — **to be reviewed** (xsim `e43be78`)
- [ ] Report a change when a watched file is emptied and written again: a small C program got no event for it when the new text was shorter than the old, and one Bare Expo test failed because of it — **to be reviewed** (libkqueue `a3c213e`, darling `af5cb690e`). A new test fails before the change and passes with it. Needs the next runtime image
- [ ] Check on a Mac whether an app in the simulator can read `/etc/master.passwd`; on `xsim` every app can, and one Bare Expo test expects a refusal
- [ ] Start Apple's push service `apsd`: `xsim` never starts it, so an app with the right `aps-environment` gets no push token. 8 Bare Expo tests fail because of it (xsim `47eeaf4`). Check first what a Mac's simulator answers without an Apple account
- [ ] Look at three rare faults of the Bare Expo runs on xsim `47eeaf4`: `SafariViewService` crashed twice in one run and left a web page window white; `simctl launch` once ended with SIGSEGV before the app started; one start of a simulator hung because loading the first services took longer than 90 s
- [ ] Show the home indicator: it is missing on every page of the framework test app — **to be reviewed**: no fix is needed. Since iOS 26, the bar shows for about a second when an app opens and then fades ([report](https://reverttosaved.com/2025/06/13/the-quiet-exit-of-the-home-indicator-in-ios-26-and-ipados-26/)); `xsim` does the same
- [ ] Connect the sign-in services: a passkey request ends with a broken service connection (`NSCocoaErrorDomain` 4099), and `LAContext` ends with the undocumented error -1000 when no passcode is set. Record a Mac's answers first. On xsim `fc4769a` the passkey request ends with Apple's own error 1004 ("failed"), and `LAContext` without a passcode gives no answer within 5 s instead of -1000
- [ ] Check on a Mac whether `URLSession` reuses one HTTP/1.1 connection for requests in a row: on `xsim` it often closes the connection in between. Apple does not promise reuse
- [ ] Accept `--speed=25` and the other options with `=` in `simctl location start`; only the form with a space works, and the other one ends with exit code 64. Public projects that run it on Macs use `=`. Confirmed with the framework test app: the position moves at 25 m/s — **to be reviewed** (xsim `6987690`)
- [ ] Deliver silent pushes — **to be reviewed** (xsim `04c2c3c`, needs a runtime refresh): `simctl push` with `content-available` calls the app delegate's `didReceiveRemoteNotification` method in front, when paused, and when the app is not running, and gives the app up to 30 s. Confirmed for an app in front with the framework test app on xsim `47eeaf4`. Apple's notes for Xcode 12 say that the simulator calls the background fetch method instead: record on a Mac which method is called first
- [ ] Check on a Mac's simulator whether the App Group folder goes away when the last app of the group is deleted; it stays on `xsim`. Apple's staff call that a bug on real iPhones ([forum](https://developer.apple.com/forums/thread/720458)), but here Apple's own install service leaves it, so a Mac's simulator may do the same. Change it only if the Mac differs
- [ ] Keep user defaults that an app sets just before it is updated: they were lost in 4 of 6 updates right after setting them, and in none of 6 after 12 s. Check on a Mac whether it loses them too
- [ ] Check on a Mac: a `URLSession` request that waits for a connection does not go on when its server comes back (it ends with -1001), and registering for remote notifications gives neither a token nor an error within 20 s
- [ ] Let tools approve "Open in …?" for links in advance, as they do on a Mac: iOS stores the answer under the name of the program that sends the link. `simctl openurl` sends it as `dev.stackflip.xsim-appctl` on `xsim`, and as `com.apple.CoreSimulator.CoreSimulatorBridge` with Apple's tools, so the approval that Expo writes has no effect here
  - **To be reviewed** (xsim `37deb73`): our helper now has Apple's name. With the approval written first, `openurl` opens the app without a question. Without it, iOS shows "Open in …?" and `openurl` waits for the answer. Tried on 27 Dec; needs a runtime refresh
- [ ] Compare Liquid Glass with a Mac; it is probably blended wrongly. On the test pages glass is a flat, strong blue without refraction, with an even cyan edge, and a check mark on a blue glass button is cyan (126, 255, 255) where white is expected. Suspicion only: a value is added to bright content and cut off
- [ ] Correct our own iPhone descriptions, take every value from a public source or from iOS itself, and then compare with the framework test app. The run of 25 December showed three faults that were not there with the older setup. With all three corrected in a private copy, Face ID was back and all six pages looked at were the same as before, pixel by pixel. Now corrected from public sources, and iOS 26.5 gives the right answers for all 11 iPhones; the framework test app confirms it on the iPhone 17e: Face ID is back, and gradients and list margins are again the same as with the older setup, pixel by pixel — **to be reviewed** (xsim `e966b3d`; runtimes that are already prepared need a refresh):
  - Apps think that the iPhone has no Face ID: `LAContext` answers "not available" (-6) and names no kind of biometry. iOS asks the device description whether there is a Face ID or Touch ID sensor, and ours says nothing about either, on any of the 11 iPhones. Proven on the iPhone 17e
  - SwiftUI gradients look washed out: red to yellow becomes brown to grey. iOS asks whether the graphics chip supports ASTC textures, and ours does not say so. Proven on the iPhone 17e; the other iPhones lack the same statement
  - Lists on the iPhone 17e get wider margins: ours calls it a large phone, although its screen has the size of an iPhone 14. Proven there
  - Not tested on the screen: ours did not say which iPhones have a Dynamic Island. Six do now, as on Apple's specification pages
- [ ] Let `clonefile` work in an app's folder on every Linux file system: it copies the data where Linux cannot share it (`ext4`), as a Mac's file system never refuses it. A clone also keeps its extended attributes now — **to be reviewed** (darling xnu `3bd8ed4b`)
- [ ] Check the error code for an unknown device on a Mac: `xsim simctl` returns 164, a recording from a Mac suggests 148
- [ ] Fix `mac_ref_parity.py --mac-ssh`: it compares `bootstatus` on the Mac with `clone` on `xsim`, and otherwise checks only the keys of one list — **to be reviewed** (xsim `33adf02`; tested only with a stand-in for the Mac)
- [ ] Write the Mac comparison so that it runs unchanged on macOS and Linux with one command: a recorder, about 200 `simctl` calls including wrong input, the framework test app and Safari checks. Finish it and practise on `xsim` before renting a Mac. The recorder with 306 calls is written, reviewed and rehearsed: two recordings of xsim `1248023` agree in exit code and structure for 299 of 304 judged calls, and the other five could not run or did not end. Safari checks and the single command are open
- [ ] Close the `simctl` gaps that the recorder showed — **to be reviewed** (xsim `9796819`, `a306ff9`): `list devices <text>`, `list -v`, `io recordVideo` ended with Ctrl-C (the movie of a still screen was also far too short), `io screenshot --type`, `status_bar override` with `=` or without a value, `push` without a bundle ID and with Apple's limits, `location start -`, `erase` with several devices, `runtime delete --dry-run`, `runtime list -v`, and `ui content_size` on a new simulator (needs a runtime refresh). "Help" means a public copy of Apple's help text, so confirm all of it on a Mac. The recorder confirms on xsim `47eeaf4` that these calls work now, all but `runtime delete` together with `--notUsedSinceDays`. Remaining gaps and subsequent fixes to verify against a Mac follow.
  - Record the output on a Mac first: `io enumerate`, `status_bar list`, `location list` and `location run <scenario>`, `runtime verify`, `runtime match list`, `list --json-output`
  - `spawn --wait-for-debugger` — **to be reviewed** (xsim `8b1167c`). Tried in a simulator on 26 Dec; needs the next runtime image
  - `io screenshot` and `io recordVideo` with `--mask=alpha` and `--mask=black` — **to be reviewed** (xsim `df12d7c`): they cut the rounded corners, but not the Dynamic Island or a notch. Compare the corner's shape with a Mac
  - `io recordVideo --codec=hevc` records H.264
  - `pbsync` — **to be reviewed** (xsim `31c92e5`): text only, between simulators or with the computer (`host`). Tried in two simulators on 26 Dec with a stand-in for the computer's clipboard
  - The option `--set`, with a folder, `testing` or `previews` — **to be reviewed** (xsim `d002e70`)
  - Missing commands besides those named below: `reboot`; `notify_post` is not in Apple's help
  - Options: `boot --arch=arm64`, `diagnose --timeout=60`, `launch --stdout <path>` with a space, `runtime delete --notUsedSinceDays <days>`, `spawn -s`. Compare each with a Mac before building it
- [ ] Run the comparison on a rented Mac (Daytona, one 24-hour period, automated) and save Apple's framework, Safari and `simctl` results per iOS version as test data. Also run `xtoolbox` and `xdev` there. Buying needs the owner's approval; no Apple login or keys on that Mac
- [ ] Test by hand on a clean Mac at the end (Scaleway): `xtoolbox setup` from nothing, Apple login, interrupted downloads, and how Simulator feels next to `xsim`
- [ ] Drop-in `xcrun simctl` parity proved against a Mac: verify the Linux `xcrun` Shim installed by `xtoolbox env on` and implement the missing `simctl` verbs (`upgrade`, `monitor`, `icloud_sync`, `logverbose`, `install_app_data`, `darwinup`); done when judged calls from the 306-call suite match the rented Mac's exit codes and JSON shape at >= 95% (differences documented) and unmodified Expo, Maestro, and T3 Code flows pass
  - Added on 25 Dec, **to be reviewed**: `diagnose`, which packs the logs of the booted simulators for a bug report without secret settings (xsim `0f59377`), `rename` and `appinfo` (xsim `bc12a1b`), and an `xcrun` command from `xtoolbox env on` (`740ecd0`). `install_app_data` waits for the Mac, because Apple does not document the format of `.xcappdata`. Compare the output of `appinfo` and its error for an unknown app with a Mac

### CPU architectures and iOS versions

- [ ] Boot iOS 27 on native ARM64 Linux
- [ ] Build the runtime image for ARM64 Linux on an x86_64 machine, and prepare and boot arm64 iOS 26.5 with it (Cell 3): on 24 Dec it reached the Home screen on an emulated ARM64 machine for the first time, with an iOS runtime prepared without any file from Xcode and a device that had finished its first start (22 minutes, because the emulation is very slow). On 25 Dec the new image also opened Settings there. Widgets and some icons were empty without a graphics program; real ARM64 hardware remains open. With software graphics it drew nothing in 68 minutes on 25 Dec: single drawing steps take 2 to 3 minutes under emulation — **to be reviewed** (darling `4a5db45b9`, `d54f66291`, xsim `955cecc`, `a51ce41`, `60c45f7`)
- [ ] Boot iOS 27 on x86_64 Linux (single arm64 programs and `launchd_sim` with 4 daemons start; full boot still open)
- [ ] Boot arm64 iOS 26.5 on x86_64 Linux via Dynarmic (Cell 4): reaches Home Screen and renders Settings, Safari, and Maps; experimental (needs ~24 GiB host RAM; first frame 32 s, an app draws after 32-39 s, peak 7.8 GB). Installing an app works: the arm64 half of the framework test app ran for the first time on 26 December 2026 (image `n6`, xsim `47eeaf4`). All 452 checks have run since (27 December, same versions): 390 give the same result as on x86_64, in about 3 times the time, and 11 of the 12 pages compared look the same. Most of the 62 others come from the TCP fault below. Two small ones are open: the App Store's storefront gives no answer within 30 s, and a notification that arrives while the app is away still asks the app's delegate. Different: web pages in the app (`ASWebAuthenticationSession`, `SFSafariViewController`) never ask the server for the page; watching files (`kevent` gives `EBADF`), a `URLSession` check and `clonefile` fail, which may come from the older image — **to be reviewed** (darling `f5535e981`, xsim branch `a7d0054`, `64af5d6`, `348727c`, `839c688`, `ff35893`, `2884491`, `6176c61`)
- [ ] Make TCP connections work for apps on arm64 iOS in Cell 4 — **to be reviewed** (xnu `99dcd8d8`; needs a new image, `n22` does not have it): the event code passed its Linux calls the wrong way on arm64, so iOS never heard that a connection was open. On 27 December the same test failed before the change and passes after it: `NWConnection` connects, `URLSession` gets a page from this computer and one from outside, and watching a file no longer fails with `EBADF`
  - [ ] Repeat the 32 checks of network and media that failed on `n22` with the new image — **to be reviewed**: with image `n23` (xsim `1a96629`) 31 of the 32 give the same result as on x86_64, and nothing that passed before fails. The last one is speech to buffers, below
  - [ ] Make `Download.wakes-the-app` pass on arm64 iOS: iOS starts the app in the background, but the app is never told about its download and the file does not arrive. Seen in two of two runs on 27 December (image `n23`)
- [ ] Show films in the right colours on arm64 iOS in Cell 4 (image `n6`, xsim `47eeaf4`): two players show only green stripes, and a shader and Core Image read wrong values from the planes of a decoded picture. Decoding itself is right (`Film.decode-in-order` passes). Repeated on 27 December with image `n22`: `Film.still-pictures` passes, and the page with the film and the shader and the page with the player controls look exactly as on x86_64 — **to be reviewed** (darling `bc248b4bb`, xsim `74cbacc`)
- [ ] Make speech to buffers work on arm64 iOS in Cell 4: `AVSpeechSynthesizer.write` gives no buffer within 70 s; it passes on x86_64. Other sound checks pass (image `n6`, xsim `47eeaf4`; the same with image `n22`)
- [ ] Fix what still differs from x86_64 on arm64 iOS in Cell 4. With image `n23` (xsim `1a96629`, 27 December) all 467 results of the framework test app exist: 455 are the same as on x86_64, and 26 of 28 pages are the same in every pixel. Apart from the download and speech to buffers, these differ:
  - [ ] Signals, new since image `n6`, in two of two runs: a handler has not run when `pthread_kill` to the own thread returns (`Posix.signals`), and waiting for a child that was ended with SIGTERM never returns (`Posix.wait_status`)
    - [ ] Let a program signal its child right after `fork()` — **to be reviewed** (Darling server `0e02800`, not pushed yet): the server refused `kill()` until the child had asked for its rights itself, so 93 of 100 signals failed on arm64 iOS and 17 of 100 on x86_64. Now 0 of 100 fail on both. A child whose parent exits at once, like a daemon, keeps its rights too. This probably explains `Posix.wait_status`. `Posix.signals` passed 400 of 400 times in a small program with image `n26`; repeat both in the framework test app
  - [ ] Web pages in the app: `ASWebAuthenticationSession` and `SFSafariViewController` never ask the server for the page (three checks, two of two runs, also with the TCP fix)
  - [ ] Changing between apps: after Settings is opened, the app did not go to the background within 30 s (`Notifications.while-away` in two of two runs, `Life.leave-and-return` in one of two; in the other the app was still inactive at the end)
  - [ ] Seen in one run each, to be repeated: a web view does not finish a page from a string within 30 s (`Web.load-and-run-script`, passed on `n6`), and a cookie set by a page is not reported (`Web.cookies-from-the-page`)
  - [ ] `PageController.turning` finds no picture with both pages during the turn, the share sheet is still empty when its picture is taken (two of two runs each), and the keyboard has no microphone key (one run)
  - The white widgets and icons after the Home screen appears are only slowness: on 25 Dec all Home icons were there at once, the widgets filled in 1 to 2 minutes later and the Settings icons came in colour too. iOS stops its widget programs when they start too slowly and tries again; that limit has no setting. Raising the FrontBoard start limits (`FBLaunchWatchdogScale`) did not help Calendar either, so it was not added. What helps is faster translation
- [ ] Unblock x86_64 runtimes on Ubuntu and Fedora ARM64 (Cell 2): native ARM64 `darlingserver` + FEXCore linked into `mldr` passes 9/9 test programs and draws SpringBoard/PosterBoard 1170x2532 frames under QEMU TCG; apps and real ARM64 hardware remain open — **to be reviewed** (darling `f5535e981`, `38adf1d13`, xsim `839c688`, `60c45f7`). After the merge the image builds again and the three test programs of the loader's x86_64 bridge pass on an emulated ARM64 machine. On 25 Dec iOS ran there for 90 minutes without the hang seen before (darling `558933505`): SpringBoard, all wallpaper programs and the widget renderer started, but the time ran out before the Home screen appeared, because two emulators run on top of each other. On 26 Dec it reached the Home screen there for the first time, after 55 minutes; opening Settings ran out of time
- [ ] Verify app launches on real ARM64 hardware

### iPad and other Apple platforms

- [ ] Test iPad apps in portrait, landscape, and Split View
- [ ] Test Apple TV (tvOS) app launch and remote navigation
- [ ] Test Apple Watch (watchOS) pairing and companion apps
- [ ] Test Apple Vision Pro (visionOS) boot and app launch

### Graphics and Home screen tests

- [ ] Test AMD and Intel GPUs on real hardware
- [ ] Compare WSL2 graphics performance with and without GPU acceleration
- [ ] Low priority: evaluate Google's VROOOM, a software Vulkan driver in Rust, as a selectable alternative to Mesa's lavapipe for CI and computers without a GPU
  - Confirm its license, the Vulkan version and extensions our renderer needs, and support for x86_64 and ARM64
  - Compare boot time, frame rate, memory use and image size with lavapipe
- [ ] Check Calendar icon flicker when swiping between Home screens
- [ ] Retest Maps globe tiles and widgets after a device reset

### Continuous integration and load tests

- [ ] Fix the intermittent `xsim-simctl` unit test failures — **to be reviewed**
- [ ] Run real device boots in CI (`actions/setup-xsim`): fix `actions/setup-xsim` defaults (unpublished `stable` channel default and README accuracy) and add a release CI workflow that boots a real headless simulator, launches an app, and records pass rates — **to be reviewed** (`414a9b3`): the action now installs from `nightly` and can prepare a runtime, and the workflow "Simulator boot" starts simulators with Podman and Docker, opens Settings and records the pass rate. Four of four starts passed on this computer with software drawing. On GitHub it can first run after Preview 4 is published
- [ ] Show the normal status bar with the software drawing profiles for CI (`lavapipe-1x`, `lavapipe-2x`). iOS shows a red bar with `rdar:45025538` there, so it is on every CI screenshot. No iPhone has this screen size at scale 1 or 2; check whether scale 3 is fast enough, or use a screen size that iOS knows at that scale — **to be reviewed** (xsim `1e80f68`): the iPhone 11 and the iPhone SE (3rd generation) have scale 2 themselves and show the normal bar with `lavapipe-2x`, on Home and in Settings. The CI workflow uses the iPhone 11 now, and the documentation names both. `lavapipe-1x` still has the red bar on every iPhone
- [ ] Give the software drawing profiles for CI enough memory and report it when Linux stops programs of a simulator: at 4 GiB, Settings and a web page after a cold start reached the limit, three programs were stopped, Safari stayed black, and the strict audit still passed. The limit is 6 GiB now, `xsim` warns, and the audit fails — **to be reviewed** (xsim `1251e5d`). Still open: arm64 iOS on x86_64 Linux gets the same 6 GiB with these profiles, but needs up to 12 GiB; set `XSIM_CONTAINER_MEMORY_MB` there until this is tested
- [ ] Verify sharded XCTest runs and device recovery under load
- [ ] Measure memory and frame rates with 3–6 simulators

## xdev

### Build and device selection

- [ ] Verify the 26 Dec xdev performance changes on a physical iPad. CI passed on `develop` at `73a2a06`. Test a normal launch, a rebuild from a new shell, Expo Dev Client and a release IPA install
- [ ] Let `xdev doctor` look for the Darwin SDK where SwiftPM looks: with `XDG_CONFIG_HOME` set, doctor finds `~/.swiftpm` and says "ready", but the build finds no SDK there and stops at the question for `Xcode.xip`. Seen on Linux with the tools check for the Mac comparison (xdev `aa09bd2`; the lookup in `toolchain.rs` is unchanged)
- [ ] Check the hand-over to Apple's tools on macOS (`passthrough.rs`, `main.rs`), read in the code and not yet tried on a Mac: SwiftPM projects are refused although the README says "Passthrough"; `run:ios --simulator` on an Xcode project builds for a real device, and only builds, without install or start; `-d <udid>` is passed on as `name=<udid>`; `--json` is ignored. The Mac comparison checks all but the last
- [ ] Let `xdev build <relative path>` work; before, only absolute paths did — **to be reviewed** (xdev `dcd1780`)
- [ ] Add a device picker to `run:ios -d` with simulator selected by default — **to be reviewed** (xdev `c03cd31`)
- [ ] Replace the plain numbered text picker in `xdev run:ios -d` (and audit all other interactive `xdev` prompts) with a real keyboard-navigable TUI before public release (acceptable for internal testing now, not for release)
- [ ] Pin the build progress and elapsed-time status line (`[X/Y] Target` + running indicator) reliably at the bottom of the terminal during native builds so compiler warnings scroll cleanly above it rather than interleaving or displacing the status line
- [ ] Allow the Metro port when starting a simulator, since simulators are isolated now — **to be reviewed** (xdev `f270386`)
- [ ] Stop the first `run:ios` from hanging while it downloads React Native; preview.3 has this bug — **to be reviewed** (xdev `743359d`)
- [ ] Run a real Expo app from build to live reload on Podman and Docker — **to be reviewed** (built with `xdev`, loaded from Metro on both; an edit shows after about a second)
- [ ] Find the project root from a subdirectory in `run:ios`, `start`, `detect`, `plan` and `fingerprint`, as `git` and `pnpm run` do; today only the current directory or `[dir]` is checked.
  - An explicit `[dir]` is used exactly as given, without searching.
  - Otherwise walk up to the nearest `package.json` that declares `expo`, `react-native` or `nitro-ui`, skipping those that do not. If there is none, use the nearest native project (`Package.swift`, `.xcodeproj`, etc.).
  - Stop after checking the git root; outside a git repository, stop before `$HOME`. Never search downward, so a monorepo root without an app stays an error.
  - Print the chosen root to stderr when it is not the current directory.
  - Test `app/src/deep`, `app/ios` (today detected as a plain `XcodeProject` instead of the Expo app) and `app/modules/foo/ios` (its own `package.json` is not an app). Known limit: a library that lists `react-native` can be picked when run from inside it; passing `[dir]` avoids that.

### App extensions

- [ ] Build iOS apps with extensions for simulator and device, starting with a widget: package each extension as `PlugIns/<name>.appex` in the app, sign it with its own entitlements, and share data with the app through an app group. Start with an Expo app and `expo-widgets`, then native Swift projects, then notification and share extensions. On 25 Dec, Ota-Log (C09) showed static and configurable widgets on iPad with App Groups and App Intents metadata (xdev `b94be0e`, `1139553`, `a8543b5`). Still verify that the widget appears on the Home screen of `xsim` and updates after the app changes its data

### Expo and Metro

- [ ] Verify Expo connects to Metro on first launch without a reload — **to be reviewed** (xdev `d7630bd`). On 27 Dec, Sal confirmed Alby Go (C06) opened Connect Wallet directly after tapping Allow on the iPad Local Network prompt, without a red screen or manual reload. Earlier Metro startup alone (`bd61535`) still showed the error.
- [ ] Check Expo error overlays and button taps in the simulator
- [ ] Retest the Bare Expo Worklets debug crash
- [ ] Recheck Bare Expo file permissions, uploads, and linking
- [ ] After the framework test app: run Bare Expo's own test suite on `xsim` and on a Mac, and compare. A failure on both is not an `xsim` bug. On `xsim` it ran completely without a person on 26 December 2026 (xsim `47eeaf4`, 66 groups): 2,192 passed, 197 failed, 43 skipped, 1 hung, no crash. With its entitlements in the program section, as Xcode does it, the x86_64 app reached 2,216 passed and 172 failed on 27 December. About 130 of the failures come from three `xsim` faults listed in this file; most of the rest come from our release build, need a person or are in Expo's tests. Groups with sound and the image picker are left out. The Mac is open

### App compatibility by framework

- [ ] Finish the 72-app compatibility checklist. Nine apps passed on iPad through 26 Dec, including C14, C13 and C09. Keep private baselines separate
- [ ] Test Flutter apps (C46–C53)
- [ ] Test Kotlin Multiplatform apps (C54–C61)
- [ ] Test Rust iOS apps (C62–C66)
- [ ] Test .NET and MAUI apps (C67–C69)

### Signing and entitlements

- [ ] Recheck Bare Expo binary `Info.plist` after USB signing
- [ ] Verify Push and Keychain entitlements on iPad

### Release builds and updates

- [ ] Compile Hermes bytecode for release builds — **to be reviewed** (xdev `f4cf9d1`)
- [ ] Define `NDEBUG` in the native code of release builds — **to be reviewed** (xdev `3e65cf6`)
- [ ] Strip release binaries and generate `.dSYM` bundles — **to be reviewed** (xdev `76271c0`)
- [ ] Automate build numbers and Expo Updates channel selection
