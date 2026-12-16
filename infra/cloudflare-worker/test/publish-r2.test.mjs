import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { buildPublishPlan, executePublishPlan } from "../scripts/publish-r2.mjs";

function makeTempReleaseDir({
  channel = "stable",
  version = "0.1.0",
  extraFiles = {},
} = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-r2-test-"));
  fs.mkdirSync(path.join(dir, channel), { recursive: true });
  fs.writeFileSync(path.join(dir, channel, "latest"), `${version}\n`);
  fs.writeFileSync(
    path.join(dir, "manifest.json"),
    JSON.stringify({ schema: 1, channel, xtoolbox: { version } }),
  );
  fs.writeFileSync(path.join(dir, "manifest.json.minisig"), "untrusted comment: sig\n");
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), "0".repeat(64) + "  xtoolbox-linux-x86_64.tar.gz\n");
  fs.writeFileSync(path.join(dir, "SHA256SUMS.minisig"), "untrusted comment: sums\n");
  fs.writeFileSync(path.join(dir, "xtoolbox-linux-x86_64.tar.gz"), "tarball-bytes");
  fs.writeFileSync(path.join(dir, "xtoolbox-linux-x86_64.tar.gz.zsync"), "zsync-bytes");
  for (const [name, content] of Object.entries(extraFiles)) {
    const dest = path.join(dir, name);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, content);
  }
  return dir;
}

test("orders uploads strictly: immutable -> install.sh -> manifest -> latest -> cache purge", async () => {
  const dir = makeTempReleaseDir({ channel: "nightly", version: "0.1.0-nightly.3" });
  const installSh = path.join(os.tmpdir(), `xtoolbox-inst-${process.pid}.sh`);
  fs.writeFileSync(installSh, "#!/bin/sh\nset -eu\n");
  try {
    const plan = buildPublishPlan({
      dir,
      channel: "nightly",
      installShPath: installSh,
      bucket: "xtoolbox-releases",
      siteUrl: "https://xtoolbox.dev",
    });

    const keys = plan.uploads.map((u) => u.key);
    const immutableEnd = plan.uploads.findLastIndex((u) => u.phase === "immutable");
    const installerIdx = keys.indexOf("install.sh");
    const sigIdx = keys.indexOf("manifests/nightly/manifest.json.minisig");
    const manifestIdx = keys.indexOf("manifests/nightly/manifest.json");
    const latestIdx = keys.indexOf("releases/nightly/latest");

    assert.ok(immutableEnd >= 3);
    assert.ok(immutableEnd < installerIdx);
    assert.ok(installerIdx < sigIdx);
    assert.ok(sigIdx < manifestIdx);
    assert.equal(latestIdx, keys.length - 1);

    const execCalls = [];
    const fetchCalls = [];
    const report = await executePublishPlan(plan, {
      env: {
        CLOUDFLARE_API_TOKEN: "tok-redacted",
        CLOUDFLARE_ACCOUNT_ID: "acct-123",
        CLOUDFLARE_ZONE_ID: "zone-456",
        WRANGLER_BIN: "wrangler",
      },
      execFn(cmd, args) {
        execCalls.push({ cmd, args });
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        fetchCalls.push({ url, init });
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });

    assert.equal(report.ok, true);
    assert.equal(report.dry_run, false);
    assert.equal(execCalls.length, plan.uploads.length);
    assert.equal(execCalls[0].cmd, "wrangler");
    assert.ok(execCalls[0].args.includes("--remote"));
    assert.ok(execCalls[0].args.includes("public, max-age=31536000, immutable, no-transform"));

    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "https://api.cloudflare.com/client/v4/zones/zone-456/purge_cache");
    const purged = JSON.parse(fetchCalls[0].init.body).files;
    assert.deepEqual(purged, [
      "https://xtoolbox.dev/install.sh",
      "https://xtoolbox.dev/releases/install.sh",
      "https://xtoolbox.dev/manifests/nightly/manifest.json",
      "https://xtoolbox.dev/manifests/nightly/manifest.json.minisig",
      "https://xtoolbox.dev/releases/nightly/latest",
    ]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(installSh, { force: true });
  }
});

test("ADR-002 guardrail: refuses .xip, .dmg, and stray secret files before uploading", () => {
  const withDmg = makeTempReleaseDir({
    extraFiles: { "iOS_26.5_Simulator_Runtime.dmg": "apple-bytes" },
  });
  const withKey = makeTempReleaseDir({
    extraFiles: { "release.key": "secret" },
  });
  try {
    assert.throws(
      () => buildPublishPlan({ dir: withDmg, channel: "stable" }),
      /ADR-002 violation/,
    );
    assert.throws(
      () => buildPublishPlan({ dir: withKey, channel: "stable" }),
      /Disallowed file 'release\.key'/,
    );
  } finally {
    fs.rmSync(withDmg, { recursive: true, force: true });
    fs.rmSync(withKey, { recursive: true, force: true });
  }
});

test("rejects channel/version mismatch between manifest.json and latest pointer", () => {
  const dir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  try {
    fs.writeFileSync(path.join(dir, "stable", "latest"), "0.2.0\n");
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable" }),
      /does not match stable\/latest/,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("supports install-sh-only mode and dry-run without Cloudflare credentials", async () => {
  const installSh = path.join(os.tmpdir(), `xtoolbox-inst-only-${process.pid}.sh`);
  fs.writeFileSync(installSh, "#!/bin/sh\necho hi\n");
  try {
    const plan = buildPublishPlan({
      installShOnly: true,
      installShPath: installSh,
    });
    const report = await executePublishPlan(plan, { dryRun: true, env: {} });
    assert.equal(report.ok, true);
    assert.equal(report.dry_run, true);
    assert.deepEqual(
      report.uploaded_keys.map((u) => u.key),
      ["install.sh"],
    );
    assert.deepEqual(report.purged_urls, [
      "https://xtoolbox.dev/install.sh",
      "https://xtoolbox.dev/releases/install.sh",
    ]);
  } finally {
    fs.rmSync(installSh, { force: true });
  }
});

test("plans all four build-desktop-release matrix archives and SHA256SUMS", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const matrixOut = execFileSync(
    "sh",
    [path.join(repoRoot, "scripts/build-desktop-release.sh"), "--dry-run-matrix"],
    { cwd: repoRoot, encoding: "utf8" },
  );
  const artifacts = [...matrixOut.matchAll(/artifact=(\S+)/g)].map((m) => m[1]);
  assert.equal(artifacts.length, 4);

  const dir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const desktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-matrix-"));
  try {
    for (const artifact of artifacts) {
      fs.writeFileSync(path.join(desktopDir, artifact), "desktop-tarball");
    }
    fs.writeFileSync(path.join(desktopDir, "SHA256SUMS"), "0".repeat(64) + `  ${artifacts[0]}\n`);
    const plan = buildPublishPlan({ dir, desktopDir, channel: "stable" });
    const keys = plan.uploads.map((u) => u.key);
    for (const artifact of artifacts) {
      assert.ok(keys.includes(`releases/0.1.0/${artifact}`), `missing upload key for ${artifact}`);
    }
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-SHA256SUMS"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(desktopDir, { recursive: true, force: true });
  }
});
