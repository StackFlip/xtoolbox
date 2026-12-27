import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  SUPPORTED_TARGETS,
  buildSetupPlan,
  formatGitHubOutput,
  resolveTarget,
  runSetupXsim,
  validateInputs,
} from "./setup-xsim.mjs";

test("resolveTarget maps all 4 official targets and rejects unsupported hosts", () => {
  assert.deepEqual(SUPPORTED_TARGETS, [
    "linux-x86_64",
    "linux-aarch64",
    "macos-x86_64",
    "macos-aarch64",
  ]);
  assert.equal(resolveTarget({ platform: "linux", arch: "x64" }).platform, "linux-x86_64");
  assert.equal(resolveTarget({ platform: "linux", arch: "arm64" }).platform, "linux-aarch64");
  assert.equal(resolveTarget({ platform: "darwin", arch: "x64" }).platform, "macos-x86_64");
  assert.equal(resolveTarget({ platform: "darwin", arch: "arm64" }).platform, "macos-aarch64");
  assert.throws(() => resolveTarget({ platform: "win32", arch: "x64" }), /Unsupported/);
  assert.throws(() => resolveTarget({ platform: "linux", arch: "ia32" }), /Unsupported/);
});

test("dry-run plans supported xsim and passthrough targets cleanly with zero commands executed", () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "setup-xsim-test-"));
  try {
    const cases = [
      { platform: "linux", arch: "x64", expectedPlatform: "linux-x86_64", expectedEngine: "podman", runtimeArch: "universal" },
      { platform: "darwin", arch: "x64", expectedPlatform: "macos-x86_64", expectedEngine: "macos-passthrough", runtimeArch: "universal" },
      { platform: "darwin", arch: "arm64", expectedPlatform: "macos-aarch64", expectedEngine: "macos-passthrough", runtimeArch: "arm64" },
    ];

    for (const c of cases) {
      let execCount = 0;
      const ghOut = path.join(tmpRoot, `${c.expectedPlatform}.out`);
      const { plan, outputs } = runSetupXsim({
        platform: c.platform,
        arch: c.arch,
        rawInputs: {
          version: "0.1.0",
          channel: "stable",
          engine: "auto",
          iosRuntime: "26.5",
          xtoolboxHome: path.join(tmpRoot, c.expectedPlatform),
          dryRun: "true",
        },
        env: { GITHUB_OUTPUT: ghOut },
        execFn: () => {
          execCount += 1;
          return { stdout: "", stderr: "" };
        },
      });

      assert.equal(execCount, 0);
      assert.equal(plan.dry_run, true);
      assert.equal(plan.platform, c.expectedPlatform);
      assert.equal(plan.engine, c.expectedEngine);
      assert.equal(plan.runtime_arch, c.runtimeArch);
      assert.equal(plan.read_only_dmg_mount, false);
      assert.equal(outputs["read-only-dmg-mount"], "false");
      assert.equal(plan.zero_xcode_input, true);
      assert.equal(plan.env.CI, "true");
      assert.equal(plan.env.XTOOLBOX_NO_UPDATE_CHECK, "1");

      if (c.platform === "darwin") {
        assert.equal(outputs["simctl-path"], "/usr/bin/xcrun");
      } else {
        assert.ok(outputs["simctl-path"].endsWith(path.join("data", "bin", "simctl")));
        assert.equal(plan.env.XSIM_ENGINE, "podman");
      }
      assert.ok(fs.readFileSync(ghOut, "utf8").includes(`platform=${c.expectedPlatform}`));
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("enforces read-only DMG and zero-Xcode invariants and rejects negative space", () => {
  assert.throws(
    () => validateInputs({ readOnlyDmg: "false" }, {}, resolveTarget({ platform: "linux", arch: "x64" })),
    /45 GB simulator DMGs/
  );
  assert.throws(
    () => validateInputs({ noXcodeTouch: "false" }, {}, resolveTarget({ platform: "linux", arch: "x64" })),
    /zero Xcode\.xip/
  );
  assert.throws(
    () => validateInputs({ runtimeDmgPath: "/tmp/Xcode_16.xip" }, {}, resolveTarget({ platform: "linux", arch: "x64" })),
    /Refusing Xcode\.xip/
  );
  assert.throws(
    () => validateInputs({ runtimeDmgPath: "/tmp/../escape.dmg" }, {}, resolveTarget({ platform: "linux", arch: "x64" })),
    /Path traversal/
  );
  assert.throws(
    () => validateInputs({ engine: "podman" }, {}, resolveTarget({ platform: "darwin", arch: "arm64" })),
    /unsupported on macos-aarch64 passthrough/
  );
  assert.throws(
    () => validateInputs({ version: "1.0.0;rm -rf /" }, {}, resolveTarget({ platform: "linux", arch: "x64" })),
    /Unsafe or invalid/
  );
  assert.throws(
    () => validateInputs({ channel: "beta" }, {}, resolveTarget({ platform: "linux", arch: "x64" })),
    /Invalid channel/
  );
  assert.throws(
    () => validateInputs({}, { XTOOLBOX_RELEASE_BASE_URL: "http://evil.example/rel" }, resolveTarget({ platform: "linux", arch: "x64" })),
    /Disallowed XTOOLBOX_RELEASE_BASE_URL/
  );
  assert.throws(() => formatGitHubOutput({ bad: "a\nb" }), /newline/);
});

test("Linux arm64 has a Toolbox release but no xsim asset, including in prep and dry runs", () => {
  const template = new URL("../../../release/components.template.json", import.meta.url);
  const release = JSON.parse(fs.readFileSync(template, "utf8"));
  assert.deepEqual(release.xtoolbox_targets, SUPPORTED_TARGETS);
  assert.deepEqual(Object.keys(release.components.xsim.assets), ["linux-x86_64"]);
  assert.equal(release.components.xsim.oci.platform, "linux/amd64");
  for (const options of [
    { prepOnly: true },
    { rawInputs: { dryRun: true } },
    { rawInputs: { engine: "docker", runtimeArch: "universal" } },
    { arch: "x64", rawInputs: { targetOverride: "linux-aarch64" } },
  ]) {
    assert.throws(
      () => runSetupXsim({
        platform: "linux",
        arch: "arm64",
        env: {},
        execFn: () => assert.fail("unsupported runner executed a command"),
        ...options,
      }),
      /xsim.*linux-aarch64/
    );
  }
});

test("hosted caches never receive Apple Artifact Store or runtime directories", () => {
  const action = fs.readFileSync(new URL("../action.yml", import.meta.url), "utf8");
  assert.match(action, /cache-runtimes:\n(?:    .*\n)*?    default: "false"/);
  assert.doesNotMatch(action, /actions\/cache|blobs-dir|runtimes-dir/);
  for (const cacheRuntimes of [undefined, "true", "false"]) {
    const { plan, outputs } = runSetupXsim({
      platform: "linux",
      arch: "x64",
      rawInputs: { cacheRuntimes },
      env: {},
      prepOnly: true,
    });
    assert.equal(plan.cache_runtimes, false);
    assert.equal("blobs_dir" in plan, false);
    assert.equal("runtimes_dir" in plan, false);
    assert.equal(outputs["read-only-dmg-mount"], "false");
    assert.doesNotMatch(formatGitHubOutput(outputs), /blobs-dir|runtimes-dir|apple\/blobs|data\/runtimes/);
  }
});

test("no DMG mount is reported for macOS passthrough or Linux without a runtime", () => {
  for (const platform of ["darwin", "linux"]) {
    const { outputs } = runSetupXsim({
      platform,
      arch: "x64",
      env: {},
      existsFn: () => true,
      execFn: () => ({ stdout: "{}" }),
    });
    assert.equal(outputs["read-only-dmg-mount"], "false");
  }
});

test("Linux DMG import and staging alone do not prove a read-only mount", () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "setup-xsim-exec-"));
  try {
    const fakeDmg = path.join(tmpRoot, "iOS_26.5_Simulator_Runtime.dmg");
    fs.writeFileSync(fakeDmg, "koly");
    const calls = [];
    const fakeSha = "a".repeat(64);
    const homeDir = path.join(tmpRoot, "tb");
    const xtoolboxBin = path.join(homeDir, "data", "bin", "xtoolbox");

    const { plan, outputs } = runSetupXsim({
      platform: "linux",
      arch: "x64",
      rawInputs: {
        engine: "docker",
        iosRuntime: "26.5",
        runtimeDmgPath: fakeDmg,
        xtoolboxHome: homeDir,
        dryRun: "false",
      },
      env: {},
      existsFn: (p) => p === fakeDmg || p === xtoolboxBin,
      execFn: (cmd, args) => {
        calls.push([cmd, ...args]);
        if (args[0] === "apple" && args[1] === "import") {
          return { stdout: JSON.stringify({ record: { sha256: fakeSha } }), stderr: "" };
        }
        if (args[1] === "stage-runtime") {
          return { stdout: JSON.stringify({
            artifact_sha256: fakeSha,
            runtime_version: "26.5",
            runtime_dir: path.join(homeDir, "data/runtimes/ios/26.5"),
            reference_id: "xsim-runtime-26.5",
          }) };
        }
        return { stdout: "{}", stderr: "" };
      },
    });

    assert.equal(plan.platform, "linux-x86_64");
    assert.equal(outputs["read-only-dmg-mount"], "false");
    assert.equal(outputs.engine, "docker");
    assert.ok(calls.some((c) => c[1] === "setup" && c[3] === "docker"));
    assert.ok(calls.some((c) => c[1] === "apple" && c[2] === "import" && c[4] === "--copy"));
    assert.ok(calls.some((c) => c[1] === "apple" && c[2] === "stage-runtime" && c[3] === fakeSha && c[4] === "26.5"));
    assert.ok(!calls.some((c) => c.includes("login") || c.join(" ").includes("Xcode.xip")));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("buildSetupPlan selects unauthenticated MobileAsset Pallas download when runtimeDmgPath is omitted", () => {
  const cfg = validateInputs(
    { iosRuntime: "26.5", runtimeArch: "auto", engine: "podman" },
    { RUNNER_TEMP: "/tmp" },
    resolveTarget({ platform: "linux", arch: "x64" })
  );
  const plan = buildSetupPlan(cfg);
  const dlStep = plan.steps.find((s) => s.id === "download-mobileasset-runtime");
  assert.ok(dlStep);
  assert.deepEqual(dlStep.args, [
    "apple",
    "download",
    "26.5",
    "--kind",
    "simulator",
    "--arch",
    "universal",
    "--json",
  ]);
});

test("the default channel is the one that has releases", () => {
  const cfg = validateInputs({}, { RUNNER_TEMP: "/tmp" }, resolveTarget({ platform: "linux", arch: "x64" }));
  assert.equal(cfg.channel, "nightly");
  const action = fs.readFileSync(new URL("../action.yml", import.meta.url), "utf8");
  const readme = fs.readFileSync(new URL("../README.md", import.meta.url), "utf8");
  assert.match(action, /\n  channel:\n.*\n.*\n    default: "nightly"\n/);
  assert.match(readme, /\| `channel` \| `nightly` \|/);
});

test("prepare-runtime adds the protected DMG to xsim after it is staged", () => {
  const sha = "d".repeat(64);
  const run = (rawInputs, platform = "linux") => {
    const calls = [];
    const quiet = [];
    const { plan } = runSetupXsim({
      platform,
      arch: "x64",
      env: { RUNNER_TEMP: "/tmp" },
      rawInputs,
      existsFn: () => true,
      execFn: (cmd, args, env) => {
        calls.push(args.join(" "));
        if (env.XSIM_DISABLE_AUTO_TEMPLATE) quiet.push(args.slice(0, 3).join(" "));
        if (args[1] === "download") return { stdout: JSON.stringify({ import: { record: { sha256: sha } } }) };
        if (args[1] === "stage-runtime") {
          return { stdout: JSON.stringify({
            artifact_sha256: sha,
            runtime_version: "26.5",
            runtime_dir: "/tmp/xtoolbox-home/data/runtimes/ios/26.5",
            reference_id: "xsim-runtime-26.5",
          }) };
        }
        return { stdout: "{}" };
      },
    });
    return { plan, calls, quiet };
  };
  const { calls, quiet } = run({ iosRuntime: "26.5", prepareRuntime: "true" });
  assert.deepEqual(quiet, ["simctl runtime add"]);
  const add = calls.indexOf(`simctl runtime add /tmp/xtoolbox-home/data/apple/blobs/sha256/${sha}`);
  assert.ok(add > calls.findIndex((call) => call.startsWith("apple stage-runtime")));
  assert.ok(add < calls.findIndex((call) => call.startsWith("doctor")));
  assert.ok(!run({ iosRuntime: "26.5" }).calls.some((call) => call.includes("runtime add")));
  assert.throws(() => run({ prepareRuntime: "true" }), /prepare-runtime needs/);
  assert.throws(() => run({ iosRuntime: "26.5", prepareRuntime: "yes" }), /Invalid boolean/);
  assert.throws(() => run({ iosRuntime: "26.5", prepareRuntime: "true" }, "darwin"), /prepare-runtime .*Linux/);
});

test("DMG-only staging uses the same fallback version for the command and output", () => {
  const { plan, outputs } = runSetupXsim({
    platform: "linux",
    arch: "x64",
    env: { RUNNER_TEMP: "/tmp" },
    rawInputs: { runtimeDmgPath: "/tmp/runtime.dmg", dryRun: true },
  });
  const stages = plan.steps.filter((step) => step.id === "stage-runtime-ref");
  assert.equal(stages.length, 1);
  assert.equal(stages[0].args[3], "staged");
  assert.equal(outputs["runtime-path"], "/tmp/xtoolbox-home/data/runtimes/ios/staged");
  assert.equal(outputs["read-only-dmg-mount"], "false");
});

test("read-only mount requires the matching staged DMG and verified mount options", () => {
  const sha = "b".repeat(64);
  const runtime = "/tmp/xtoolbox-home/data/runtimes/ios/26.5";
  const blob = `/tmp/xtoolbox-home/data/apple/blobs/sha256/${sha}`;
  const run = (options, override = {}) => runSetupXsim({
    platform: "linux",
    arch: "x64",
    env: { RUNNER_TEMP: "/tmp" },
    rawInputs: { iosRuntime: "26.5" },
    existsFn: () => true,
    execFn: (cmd, args) => {
      if (args[1] === "download") {
        return { stdout: JSON.stringify({ import: { record: { sha256: sha } } }) };
      }
      if (args[1] === "stage-runtime") {
        return { stdout: JSON.stringify({
          artifact_sha256: sha,
          runtime_version: "26.5",
          runtime_dir: runtime,
          reference_id: "xsim-runtime-26.5",
          ...override,
        }) };
      }
      if (cmd === "findmnt") {
        assert.deepEqual(args, ["--source", blob, "--mountpoint", runtime, "--noheadings", "--output", "VFS-OPTIONS"]);
        if (options === null) throw new Error("mount unavailable");
        return { stdout: options };
      }
      return { stdout: "{}" };
    },
  });
  for (const options of [null, "", "rw,noexec", "errors=remount-ro", "ro,rw", "ro\nrw"]) {
    assert.equal(run(options).outputs["read-only-dmg-mount"], "false");
  }
  assert.equal(run("ro,nosuid\n").outputs["read-only-dmg-mount"], "true");
  for (const mismatch of [
    { artifact_sha256: "c".repeat(64) },
    { runtime_version: "27" },
    { runtime_dir: "/tmp/unrelated" },
    { reference_id: "" },
  ]) {
    assert.throws(() => run("ro", mismatch), /stage-runtime/);
  }
});
