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

test("dry-run plans all 4 targets cleanly with zero commands executed", () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "setup-xsim-test-"));
  try {
    const cases = [
      { platform: "linux", arch: "x64", expectedPlatform: "linux-x86_64", expectedEngine: "podman", runtimeArch: "universal" },
      { platform: "linux", arch: "arm64", expectedPlatform: "linux-aarch64", expectedEngine: "podman", runtimeArch: "arm64" },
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
      assert.equal(plan.read_only_dmg_mount, true);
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

test("executes read-only DMG import + stage-runtime pipeline on Linux arm64 with mock commands", () => {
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
      arch: "arm64",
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
        return { stdout: "{}", stderr: "" };
      },
    });

    assert.equal(plan.platform, "linux-aarch64");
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
