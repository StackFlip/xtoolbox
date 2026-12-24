import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { buildPublishPlan, executePublishPlan, signR2S3Request } from "../scripts/publish-r2.mjs";
import { handleRequest } from "../src/worker.mjs";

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
    JSON.stringify({
      schema: 1,
      channel,
      xtoolbox: {
        version,
        assets: {
          "linux-x86_64": {
            url: `https://xtoolbox.dev/releases/${version}/xtoolbox-linux-x86_64.tar.gz`,
            zsync: `https://xtoolbox.dev/releases/${version}/xtoolbox-linux-x86_64.tar.gz.zsync`,
          },
        },
      },
    }),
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
    const genSigIdx = keys.indexOf(
      `manifests/nightly/generations/${plan.manifestGeneration}/manifest.json.minisig`,
    );
    const genManifestIdx = keys.indexOf(
      `manifests/nightly/generations/${plan.manifestGeneration}/manifest.json`,
    );
    const currentPtrIdx = keys.indexOf("manifests/nightly/current.json");
    const latestIdx = keys.indexOf("releases/nightly/latest");

    assert.match(plan.manifestGeneration, /^[0-9a-f]{64}$/);
    assert.ok(immutableEnd >= 5);
    assert.ok(genSigIdx >= 0 && genManifestIdx > genSigIdx && genManifestIdx <= immutableEnd);
    assert.ok(immutableEnd < installerIdx);
    assert.ok(installerIdx < currentPtrIdx);
    assert.ok(currentPtrIdx < latestIdx);
    assert.equal(latestIdx, keys.length - 1);

    const execCalls = [];
    const fetchCalls = [];
    const report = await executePublishPlan(plan, {
      env: {
        CLOUDFLARE_API_TOKEN: "tok-redacted",
        CLOUDFLARE_ACCOUNT_ID: "acct-123",
        CLOUDFLARE_ZONE_ID: "zone-456",
        R2_ACCESS_KEY_ID: "r2-key-id",
        R2_SECRET_ACCESS_KEY: "r2-secret",
        WRANGLER_BIN: "wrangler",
      },
      execFn(cmd, args) {
        execCalls.push({ cmd, args });
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        assert.ok(init?.signal instanceof AbortSignal, `missing timeout AbortSignal on ${url}`);
        fetchCalls.push({ url, init });
        if (url.includes(".r2.cloudflarestorage.com/")) {
          assert.equal(init.method, "PUT");
          assert.equal(init.headers["if-none-match"], "*");
          assert.match(init.headers.authorization || "", /^AWS4-HMAC-SHA256 Credential=r2-key-id\//);
          assert.match(init.headers["x-amz-content-sha256"] || "", /^[0-9a-f]{64}$/);
          assert.equal(execCalls.length, 0, "atomic S3 PUTs must precede mutable wrangler uploads");
          if (init.body) {
            await new Response(init.body).arrayBuffer();
          }
          return new Response(null, { status: 200 });
        }
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });

    assert.equal(report.ok, true);
    assert.equal(report.dry_run, false);
    assert.equal(report.manifest_generation, plan.manifestGeneration);
    const immutableCount = plan.uploads.filter((u) => u.phase === "immutable").length;
    const mutableCount = plan.uploads.length - immutableCount;
    assert.equal(mutableCount, 3);
    assert.equal(execCalls.length, mutableCount);
    assert.equal(execCalls[0].cmd, "wrangler");
    assert.ok(execCalls[0].args.includes("--remote"));
    assert.ok(!execCalls.some((c) => c.args.some((a) => a.includes("releases/0.1.0-nightly.3/"))));
    assert.ok(!execCalls.some((c) => c.args.some((a) => a.includes("manifests/nightly/generations/"))));
    assert.ok(
      execCalls.some((c) => c.args.includes("xtoolbox-releases/manifests/nightly/current.json")),
    );
    assert.equal(fetchCalls.length, immutableCount + 1);
    const purgeCall = fetchCalls[fetchCalls.length - 1];
    assert.equal(purgeCall.url, "https://api.cloudflare.com/client/v4/zones/zone-456/purge_cache");
    const purged = JSON.parse(purgeCall.init.body).files;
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

test("ADR-002 guardrail: refuses .xip, non-canonical .dmg, and stray secret files before uploading", () => {
  const withDmg = makeTempReleaseDir({
    extraFiles: { "iOS_26.5_Simulator_Runtime.dmg": "apple-bytes" },
  });
  const cliWithDesktopDmg = makeTempReleaseDir({
    extraFiles: { "xtoolbox-app-macos-aarch64.dmg": "not-allowed-in-cli-bundle" },
  });
  const withKey = makeTempReleaseDir({
    extraFiles: { "release.key": "secret" },
  });
  const cleanDir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const desktopBadDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-adr002-"));
  try {
    assert.throws(
      () => buildPublishPlan({ dir: withDmg, channel: "stable" }),
      /ADR-002 violation/,
    );
    assert.throws(
      () => buildPublishPlan({ dir: cliWithDesktopDmg, channel: "stable" }),
      /ADR-002 violation/,
    );
    assert.throws(
      () => buildPublishPlan({ dir: withKey, channel: "stable" }),
      /Disallowed file 'release\.key'/,
    );
    for (const badDesktopName of [
      "iOS_26.5_Simulator_23F77.dmg",
      "runtime.dmg",
      "Xcode.xip",
      "xtoolbox-app-macos-x86_64.DMG",
      "xtoolbox-app-linux-x86_64.dmg",
      "nested/xtoolbox-app-macos-aarch64.dmg",
    ]) {
      const target = path.join(desktopBadDir, badDesktopName);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, "forbidden");
      assert.throws(
        () => buildPublishPlan({ dir: cleanDir, desktopDir: desktopBadDir, channel: "stable" }),
        /ADR-002 violation/,
      );
      fs.rmSync(target, { force: true });
    }
  } finally {
    fs.rmSync(withDmg, { recursive: true, force: true });
    fs.rmSync(cliWithDesktopDmg, { recursive: true, force: true });
    fs.rmSync(withKey, { recursive: true, force: true });
    fs.rmSync(cleanDir, { recursive: true, force: true });
    fs.rmSync(desktopBadDir, { recursive: true, force: true });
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

    const liveExecs = [];
    const liveReport = await executePublishPlan(plan, {
      env: {
        CLOUDFLARE_API_TOKEN: "tok-redacted",
        CLOUDFLARE_ACCOUNT_ID: "acct-123",
        CLOUDFLARE_ZONE_ID: "zone-456",
        WRANGLER_BIN: "wrangler",
      },
      execFn(cmd, args) {
        liveExecs.push({ cmd, args });
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        assert.ok(url.endsWith("/purge_cache"));
        assert.ok(init?.signal instanceof AbortSignal);
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });
    assert.equal(liveExecs.length, 1);
    assert.equal(liveReport.purged_urls.length, 2);
  } finally {
    fs.rmSync(installSh, { force: true });
  }
});

test("signs R2 S3 requests with RFC 3986 encoding, sorted headers, and SigV4", () => {
  const signed = signR2S3Request({
    method: "PUT",
    accountId: "acct-123",
    bucket: "xtoolbox-releases",
    key: "releases/0.1.0-rc+1/file (1)!*.tar.gz",
    headers: {
      "Content-Type": "application/gzip",
      "If-None-Match": "*",
    },
    payloadSha256: "a".repeat(64),
    accessKeyId: "ak-test",
    secretAccessKey: "sk-test",
    now: new Date("2026-12-16T01:02:03Z"),
  });
  assert.equal(
    signed.url,
    "https://acct-123.r2.cloudflarestorage.com/xtoolbox-releases/releases/0.1.0-rc%2B1/file%20%281%29%21%2A.tar.gz",
  );
  assert.equal(signed.headers["x-amz-date"], "20261216T010203Z");
  assert.equal(
    signed.headers.authorization,
    "AWS4-HMAC-SHA256 Credential=ak-test/20261216/auto/s3/aws4_request, " +
      "SignedHeaders=content-type;host;if-none-match;x-amz-content-sha256;x-amz-date, " +
      "Signature=007d65bd05a47bdc86370c5a472dd60763adbfe9f35d2a0362acb6b0c86379fb",
  );
  assert.throws(
    () =>
      signR2S3Request({
        method: "GET",
        accountId: "bad/acct",
        bucket: "xtoolbox-releases",
        key: "releases/0.1.0/a",
        payloadSha256: "a".repeat(64),
        accessKeyId: "ak",
        secretAccessKey: "sk",
      }),
    /Invalid Cloudflare account ID/,
  );
});

function makeTestMinisig(trustedComment, algPrefix = "ED") {
  const sig = Buffer.concat([Buffer.from(algPrefix, "ascii"), Buffer.alloc(72, 0x11)]).toString(
    "base64",
  );
  const globalSig = Buffer.alloc(64, 0x22).toString("base64");
  return `untrusted comment: desktop\n${sig}\ntrusted comment: ${trustedComment}\n${globalSig}\n`;
}

test("plans all four build-desktop-release matrix archives, installers, latest pointer, and SHA256SUMS", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const matrixOut = execFileSync(
    "sh",
    [path.join(repoRoot, "scripts/build-desktop-release.sh"), "--dry-run-matrix"],
    { cwd: repoRoot, encoding: "utf8" },
  );
  const artifacts = [...matrixOut.matchAll(/artifact=(\S+)/g)].map((m) => m[1]);
  const installers = [...matrixOut.matchAll(/installer=(\S+)/g)].map((m) => m[1]);
  assert.equal(artifacts.length, 4);
  assert.equal(installers.length, 4);

  const dir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const desktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-matrix-"));
  const emptyDesktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-empty-"));
  const dupDesktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-dup-"));
  try {
    for (const artifact of artifacts) {
      fs.writeFileSync(path.join(desktopDir, artifact), "desktop-tarball");
    }
    for (const installer of installers) {
      fs.writeFileSync(path.join(desktopDir, installer), "desktop-installer");
    }
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS"),
      "0".repeat(64) + `  ${artifacts[0]}\n`,
    );
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      makeTestMinisig("xtoolbox-app:0.1.0"),
    );
    const plan = buildPublishPlan({ dir, desktopDir, channel: "stable" });
    const keys = plan.uploads.map((u) => u.key);
    for (const artifact of [...artifacts, ...installers]) {
      assert.ok(keys.includes(`releases/0.1.0/${artifact}`), `missing upload key for ${artifact}`);
    }
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-SHA256SUMS"));
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-SHA256SUMS.minisig"));
    assert.ok(keys.includes("releases/stable/desktop-latest"));
    assert.ok(plan.purgeUrls.includes("https://xtoolbox.dev/releases/stable/desktop-latest"));
    assert.ok(
      plan.purgeUrls.includes("https://xtoolbox.dev/releases/latest/xtoolbox-app-macos-aarch64.dmg"),
    );
    assert.ok(
      plan.purgeUrls.includes(
        "https://xtoolbox.dev/releases/latest/xtoolbox-app-linux-x86_64.AppImage",
      ),
    );

    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      makeTestMinisig("xtoolbox-app:0.2.0"),
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /does not match release version '0\.1\.0'/,
    );
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      "untrusted comment: desktop\n\ntrusted comment: xtoolbox-app:0.1.0\n\n",
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /malformed signature record/,
    );
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      "untrusted comment: desktop\nsig\ntrusted comment: xtoolbox-app:0.1.0\ngsig\n",
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /malformed signature record/,
    );
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      makeTestMinisig("xtoolbox-app:0.1.0", "Ed"),
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /invalid minisign signature body/,
    );
    const validSigLine = makeTestMinisig("xtoolbox-app:0.1.0").split("\n")[1];
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      `untrusted comment: desktop\n${validSigLine}\ntrusted comment: xtoolbox-app:0.1.0\nbad!\n`,
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /malformed global signature record/,
    );
    const shortGlobalSig = Buffer.alloc(32, 0x22).toString("base64");
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      `untrusted comment: desktop\n${validSigLine}\ntrusted comment: xtoolbox-app:0.1.0\n${shortGlobalSig}\n`,
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /invalid minisign global signature/,
    );
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      "untrusted comment: sig\n",
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /missing trusted comment metadata/,
    );
    fs.unlinkSync(path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"));
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir, channel: "stable" }),
      /missing required xtoolbox-app-SHA256SUMS\.minisig/,
    );

    assert.throws(
      () => buildPublishPlan({ dir, desktopDir: emptyDesktopDir, channel: "stable" }),
      /No desktop tarballs or installers found/,
    );
    fs.writeFileSync(path.join(dupDesktopDir, artifacts[0]), "desktop-tarball");
    fs.writeFileSync(path.join(dupDesktopDir, "SHA256SUMS"), "0".repeat(64) + `  ${artifacts[0]}\n`);
    fs.writeFileSync(
      path.join(dupDesktopDir, "xtoolbox-app-SHA256SUMS"),
      "0".repeat(64) + `  ${artifacts[0]}\n`,
    );
    assert.throws(
      () => buildPublishPlan({ dir, desktopDir: dupDesktopDir, channel: "stable" }),
      /Duplicate desktop remote target/,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(desktopDir, { recursive: true, force: true });
    fs.rmSync(emptyDesktopDir, { recursive: true, force: true });
    fs.rmSync(dupDesktopDir, { recursive: true, force: true });
  }
});

test("GitHub release, promote, and CDN workflows enforce input switches, desktop delivery, and stable policy", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const publishCdn = fs.readFileSync(path.join(repoRoot, ".github/workflows/publish-cdn.yml"), "utf8");
  const releaseYml = fs.readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8");
  const promoteYml = fs.readFileSync(path.join(repoRoot, ".github/workflows/promote.yml"), "utf8");
  const deploySite = fs.readFileSync(path.join(repoRoot, ".github/workflows/deploy-site.yml"), "utf8");

  assert.equal(publishCdn.includes("github.event_name"), false);
  assert.match(publishCdn, /inputs\.artifact_name != ''/);
  assert.match(publishCdn, /inputs\.desktop_artifact_name != ''/);
  assert.match(publishCdn, /inputs\.artifact_name == '' && inputs\.release_tag != ''/);
  assert.match(publishCdn, /exact '-dev' release tag/);
  assert.match(publishCdn, /prerelease tag '.*' cannot be published on the 'stable' channel/);
  assert.match(publishCdn, /EXPECTED_VERSION="\$\{RELEASE_TAG#v\}"/);
  assert.match(publishCdn, /if \[ "\$\{CLI_VERSION\}" != "\$\{EXPECTED_VERSION\}" \]/);
  assert.match(publishCdn, /--expected-version "\$\{EXPECTED_VERSION\}"/);
  assert.match(publishCdn, /--desktop-dir desktop-in/);
  assert.match(publishCdn, /R2_ACCESS_KEY_ID:/);
  assert.match(publishCdn, /R2_SECRET_ACCESS_KEY:/);

  assert.match(deploySite, /sync-installer:[\s\S]*needs:\s*\[verify,\s*deploy-worker\]/);
  assert.match(deploySite, /!cancelled\(\)/);
  assert.match(deploySite, /needs\.verify\.result == 'success'/);
  assert.match(deploySite, /needs\.deploy-worker\.result == 'skipped'/);

  assert.match(releaseYml, /needs:\s*\[prepare,\s*build,\s*build-desktop\]/);
  assert.equal(releaseYml.includes("0.1.0-nightly."), false);
  assert.equal(releaseYml.includes("enforce_version"), false);
  assert.equal(releaseYml.includes("ENFORCE_VERSION"), false);
  const tagPushGuards = releaseYml.match(
    /if: github\.event_name == 'push' && startsWith\(github\.ref, 'refs\/tags\/v'\)/g,
  );
  assert.equal(tagPushGuards?.length, 2);
  assert.match(releaseYml, /--expected-version "\$\{RELEASE_VERSION\}"/);
  assert.match(releaseYml, /--expected-version "\$RELEASE_VERSION"/);
  assert.match(releaseYml, /xtoolbox-release sign-desktop/);
  assert.match(releaseYml, /--version "\$\{RELEASE_VERSION\}"/);
  assert.match(releaseYml, /xtoolbox-release verify-desktop/);
  assert.match(releaseYml, /desktop-out\/xtoolbox-app-linux-x86_64\.AppImage/);
  assert.match(releaseYml, /desktop-out\/xtoolbox-app-macos-aarch64\.dmg/);
  assert.match(releaseYml, /appimagetool-1\.9\.1-/);
  assert.match(releaseYml, /desktop-out\/xtoolbox-app-SHA256SUMS\.minisig/);
  assert.match(releaseYml, /desktop_artifact_name:\s*desktop-bundle-/);

  const releaseFromArtifactsYml = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release-from-artifacts.yml"),
    "utf8",
  );
  assert.match(releaseFromArtifactsYml, /desktop-out\/xtoolbox-app-linux-x86_64\.AppImage/);
  assert.match(releaseFromArtifactsYml, /desktop-out\/xtoolbox-app-macos-aarch64\.dmg/);
  assert.match(publishCdn, /xtoolbox-app-linux-x86_64\.AppImage/);
  assert.match(publishCdn, /xtoolbox-app-macos-aarch64\.dmg/);
  assert.match(releaseYml, /desktop_artifact_name:\s*desktop-bundle-/);
  assert.match(releaseYml, /R2_ACCESS_KEY_ID:/);
  assert.match(releaseYml, /R2_SECRET_ACCESS_KEY:/);

  assert.match(promoteYml, /release_run_id:/);
  assert.equal(promoteYml.includes("nightly_tag"), false);
  assert.match(promoteYml, /cannot be promoted to the 'stable' channel/);
  assert.match(promoteYml, /PROMOTED_VERSION.*EXPECTED_VERSION/s);
  assert.match(promoteYml, /xtoolbox-release verify-desktop/);
  assert.match(promoteYml, /--expected-version "\$\{EXPECTED_VERSION\}"/);
  assert.match(promoteYml, /find stable-out -type f \\\( -iname '\*\.xip' -o -iname '\*\.dmg' \\\)/);
  assert.match(promoteYml, /desktop-in\/xtoolbox-app-macos-x86_64\.dmg/);
  assert.match(promoteYml, /desktop-in\/xtoolbox-app-macos-aarch64\.dmg/);
  assert.match(promoteYml, /desktop_artifact_name:\s*promoted-desktop-/);
  assert.match(promoteYml, /R2_ACCESS_KEY_ID:/);
  assert.match(promoteYml, /R2_SECRET_ACCESS_KEY:/);

  // Exercise the exact strict SemVer 2.0.0 regex across all 3 release workflows and
  // verify release.yml metadata gating (-dev tag refusal vs workflow_dispatch dry-run).
  const pyOut = execFileSync(
    "python3",
    [
      "-c",
      [
        "import os, pathlib, re, subprocess, sys, tempfile, textwrap, tomllib",
        "for wf in ('.github/workflows/release.yml', '.github/workflows/promote.yml', '.github/workflows/publish-cdn.yml'):",
        "  text = pathlib.Path(wf).read_text()",
        "  m = re.search(r'semver_re = re\\.compile\\((.*?)\\n\\s*\\)', text, re.S)",
        "  assert m, f'missing semver_re in {wf}'",
        "  ns = {'re': re}",
        "  exec('semver_re = re.compile(' + m.group(1) + ')', ns)",
        "  rx = ns['semver_re']",
        "  assert (g := rx.match('0.1.0')) and g.group('pre') is None",
        "  assert (g := rx.match('0.1.0-rc.1')) and g.group('pre') == 'rc.1'",
        "  assert (g := rx.match('1.2.3+ci-linux')) and g.group('pre') is None",
        "  assert rx.match('01.2.3') is None",
        "  assert rx.match('1.2.3+abc..foo') is None",
        "rel_text = pathlib.Path('.github/workflows/release.yml').read_text()",
        "script_m = re.search(r\"python3 - <<'PY'\\n(.*?)\\n\\s*PY\", rel_text, re.S)",
        "assert script_m, 'missing prepare python script in release.yml'",
        "prepare_py = textwrap.dedent(script_m.group(1))",
        "ws_ver = tomllib.loads(pathlib.Path('Cargo.toml').read_text())['workspace']['package']['version']",
        "with tempfile.NamedTemporaryFile('w+', encoding='utf-8') as out_f:",
        "  bad_env = {**os.environ, 'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': 'refs/tags/v0.1.0-dev', 'GITHUB_REF_NAME': 'v0.1.0-dev', 'GITHUB_OUTPUT': out_f.name}",
        "  bad_res = subprocess.run([sys.executable, '-c', prepare_py], env=bad_env, capture_output=True, text=True)",
        "  assert bad_res.returncode != 0 and \"exact '-dev' version\" in bad_res.stderr, bad_res.stderr",
        "  ok_env = {**os.environ, 'GITHUB_EVENT_NAME': 'workflow_dispatch', 'INPUT_CHANNEL': 'nightly', 'INPUT_VERSION': '', 'INPUT_SPEC_PATH': 'release/components.template.json', 'GITHUB_OUTPUT': out_f.name}",
        "  subprocess.run([sys.executable, '-c', prepare_py], env=ok_env, check=True, capture_output=True, text=True)",
        "  written = pathlib.Path(out_f.name).read_text()",
        "  assert 'channel=nightly' in written and f'version={ws_ver}' in written, written",
        "print('semver_ok')",
      ].join("\n"),
    ],
    { cwd: repoRoot, encoding: "utf8" },
  );
  assert.equal(pyOut.trim(), "semver_ok");
});

test("remaps desktop SHA256SUMS and SHA256SUMS.minisig to xtoolbox-app-SHA256SUMS*", () => {
  const dir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const remapDesktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-remap-"));
  try {
    fs.writeFileSync(path.join(remapDesktopDir, "xtoolbox-app-linux-x86_64.tar.gz"), "desktop-tarball");
    fs.writeFileSync(
      path.join(remapDesktopDir, "SHA256SUMS"),
      "0".repeat(64) + "  xtoolbox-app-linux-x86_64.tar.gz\n",
    );
    fs.writeFileSync(
      path.join(remapDesktopDir, "SHA256SUMS.minisig"),
      makeTestMinisig("xtoolbox-app:0.1.0"),
    );
    const plan = buildPublishPlan({ dir, desktopDir: remapDesktopDir, channel: "stable" });
    const keys = plan.uploads.map((u) => u.key);
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-linux-x86_64.tar.gz"));
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-SHA256SUMS"));
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-SHA256SUMS.minisig"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(remapDesktopDir, { recursive: true, force: true });
  }
});

test("enforces write-once immutable R2 uploads: skips identical retries and rejects conflicts", async () => {
  const dir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const env = {
    CLOUDFLARE_API_TOKEN: "tok-redacted",
    CLOUDFLARE_ACCOUNT_ID: "acct-123",
    CLOUDFLARE_ZONE_ID: "zone-456",
    R2_ACCESS_KEY_ID: "r2-key-id",
    R2_SECRET_ACCESS_KEY: "r2-secret",
    WRANGLER_BIN: "wrangler",
  };
  try {
    const plan = buildPublishPlan({ dir, channel: "stable" });
    const tarItem = plan.uploads.find((u) => u.key.endsWith("xtoolbox-linux-x86_64.tar.gz"));
    const tarBytes = fs.readFileSync(tarItem.localPath);
    assert.equal(tarItem.sha256, crypto.createHash("sha256").update(tarBytes).digest("hex"));
    const mutableCount = plan.uploads.filter((u) => u.phase !== "immutable").length;

    const retryExec = [];
    const retryPurges = [];
    const retryReport = await executePublishPlan(plan, {
      env,
      execFn(cmd, args) {
        retryExec.push({ cmd, args });
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        assert.ok(init?.signal instanceof AbortSignal);
        if (url.endsWith(`/xtoolbox-releases/${tarItem.key}`)) {
          if (init.method === "PUT") {
            assert.equal(init.headers["if-none-match"], "*");
            if (init.body) {
              await new Response(init.body).arrayBuffer();
            }
            return new Response("PreconditionFailed", { status: 412 });
          }
          if (init.method === "GET") {
            return new Response(tarBytes, { status: 200, headers: { "content-length": String(tarBytes.byteLength) } });
          }
        }
        if (url.includes(".r2.cloudflarestorage.com/")) {
          if (init.body) {
            await new Response(init.body).arrayBuffer();
          }
          return new Response(null, { status: 200 });
        }
        if (url.includes("/purge_cache")) {
          retryPurges.push(url);
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response(null, { status: 404 });
      },
    });
    assert.equal(retryExec.length, mutableCount);
    assert.ok(!retryExec.some((c) => c.args.includes(`xtoolbox-releases/${tarItem.key}`)));
    assert.equal(retryPurges.length, 1);
    assert.equal(retryReport.uploaded_keys.find((k) => k.key === tarItem.key)?.skipped_identical, true);
    assert.equal(
      retryReport.uploaded_keys.find((k) => k.key.endsWith("SHA256SUMS"))?.skipped_identical,
      false,
    );

    for (const conflictCase of [
      "size-mismatch",
      "digest-mismatch",
      "get-body-too-large",
      "put-500",
      "get-500",
    ]) {
      const execs = [];
      await assert.rejects(
        () =>
          executePublishPlan(plan, {
            env,
            execFn(cmd, args) {
              execs.push({ cmd, args });
              return { stdout: "", stderr: "" };
            },
            async fetchImpl(url, init) {
              if (!url.includes(".r2.cloudflarestorage.com/")) {
                throw new Error(`unexpected non-R2 request ${url}`);
              }
              if (url.endsWith(`/xtoolbox-releases/${tarItem.key}`)) {
                if (init.method === "PUT") {
                  if (init.body) {
                    await new Response(init.body).arrayBuffer();
                  }
                  if (conflictCase === "put-500") {
                    return new Response("err", { status: 500 });
                  }
                  return new Response("PreconditionFailed", { status: 412 });
                }
                if (conflictCase === "get-500") {
                  return new Response("get-err", { status: 500 });
                }
                if (conflictCase === "size-mismatch") {
                  return new Response("x", {
                    status: 200,
                    headers: { "content-length": String(tarBytes.byteLength + 1) },
                  });
                }
                if (conflictCase === "get-body-too-large") {
                  return new Response(Buffer.concat([tarBytes, Buffer.from("!")]), { status: 200 });
                }
                return new Response("rebuilt-bytes", { status: 200 });
              }
              if (init.body) {
                await new Response(init.body).arrayBuffer();
              }
              return new Response(null, { status: 200 });
            },
          }),
        conflictCase === "put-500"
          ? /R2 conditional PUT failed/
          : conflictCase === "get-500"
            ? /R2 conflict verification GET failed/
            : /Refusing to overwrite immutable CDN object/,
      );
      assert.equal(execs.length, 0, `${conflictCase} must abort before mutable uploads or cache purge`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("prevents concurrent immutable replacement race under atomic If-None-Match: *", async () => {
  const dirA = makeTempReleaseDir({
    channel: "stable",
    version: "0.1.0",
    extraFiles: { "xtoolbox-linux-x86_64.tar.gz": "tarball-writer-A" },
  });
  const dirB = makeTempReleaseDir({
    channel: "stable",
    version: "0.1.0",
    extraFiles: { "xtoolbox-linux-x86_64.tar.gz": "tarball-writer-B" },
  });
  const env = {
    CLOUDFLARE_API_TOKEN: "tok-redacted",
    CLOUDFLARE_ACCOUNT_ID: "acct-123",
    CLOUDFLARE_ZONE_ID: "zone-456",
    R2_ACCESS_KEY_ID: "r2-key-id",
    R2_SECRET_ACCESS_KEY: "r2-secret",
    WRANGLER_BIN: "wrangler",
  };
  try {
    const planA = buildPublishPlan({ dir: dirA, channel: "stable" });
    const planB = buildPublishPlan({ dir: dirB, channel: "stable" });
    const objects = new Map();
    const execA = [];
    const execB = [];
    const purges = [];

    const targetKey = "releases/0.1.0/xtoolbox-linux-x86_64.tar.gz";
    let barrierArrivals = [];
    const waitForBothWritersOnTarget = (tag) =>
      new Promise((resolve) => {
        barrierArrivals.push({ tag, resolve });
        if (barrierArrivals.length === 2) {
          const arrivals = barrierArrivals;
          barrierArrivals = [];
          const first = arrivals.find((a) => a.tag === "A") || arrivals[0];
          const second = arrivals.find((a) => a !== first);
          first.resolve();
          queueMicrotask(() => second.resolve());
        }
      });

    const makeFetch = (tag) => async (url, init) => {
      assert.ok(init?.signal instanceof AbortSignal);
      if (url.includes("/purge_cache")) {
        purges.push(tag);
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      }
      const prefix = "https://acct-123.r2.cloudflarestorage.com/xtoolbox-releases/";
      assert.ok(url.startsWith(prefix), `unexpected url ${url}`);
      const key = decodeURIComponent(url.slice(prefix.length));
      if (init.method === "PUT") {
        assert.equal(init.headers["if-none-match"], "*");
        const bytes = Buffer.from(await new Response(init.body).arrayBuffer());
        if (key === targetKey) {
          await waitForBothWritersOnTarget(tag);
        } else {
          await Promise.resolve();
        }
        if (objects.has(key)) {
          return new Response("PreconditionFailed", { status: 412 });
        }
        objects.set(key, bytes);
        return new Response(null, { status: 200 });
      }
      if (init.method === "GET") {
        const stored = objects.get(key);
        if (!stored) {
          return new Response("NotFound", { status: 404 });
        }
        return new Response(stored, {
          status: 200,
          headers: { "content-length": String(stored.byteLength) },
        });
      }
      throw new Error(`unexpected method ${init.method}`);
    };

    const [resA, resB] = await Promise.allSettled([
      executePublishPlan(planA, {
        env,
        execFn: (cmd, args) => {
          execA.push({ cmd, args });
          return { stdout: "", stderr: "" };
        },
        fetchImpl: makeFetch("A"),
      }),
      executePublishPlan(planB, {
        env,
        execFn: (cmd, args) => {
          execB.push({ cmd, args });
          return { stdout: "", stderr: "" };
        },
        fetchImpl: makeFetch("B"),
      }),
    ]);

    assert.equal(resA.status, "fulfilled");
    assert.equal(resB.status, "rejected");
    assert.match(resB.reason.message, /Refusing to overwrite immutable CDN object/);
    assert.equal(
      objects.get("releases/0.1.0/xtoolbox-linux-x86_64.tar.gz")?.toString("utf8"),
      "tarball-writer-A",
    );
    assert.ok(execA.length > 0);
    assert.equal(execB.length, 0);
    assert.deepEqual(purges, ["A"]);

    // Concurrent identical writers on a fresh store both succeed cleanly.
    objects.clear();
    const identA = [];
    const identB = [];
    const [ok1, ok2] = await Promise.all([
      executePublishPlan(planA, {
        env,
        execFn: (cmd, args) => {
          identA.push({ cmd, args });
          return { stdout: "", stderr: "" };
        },
        fetchImpl: makeFetch("A"),
      }),
      executePublishPlan(planA, {
        env,
        execFn: (cmd, args) => {
          identB.push({ cmd, args });
          return { stdout: "", stderr: "" };
        },
        fetchImpl: makeFetch("B"),
      }),
    ]);
    assert.equal(ok1.ok, true);
    assert.equal(ok2.ok, true);
    assert.equal(
      ok1.uploaded_keys.find((u) => u.key.endsWith("xtoolbox-linux-x86_64.tar.gz"))
        ?.skipped_identical,
      false,
    );
    assert.equal(
      ok2.uploaded_keys.find((u) => u.key.endsWith("xtoolbox-linux-x86_64.tar.gz"))
        ?.skipped_identical,
      true,
    );
  } finally {
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test("bounds directory traversal depth, entry count, object byte ceiling, and cache purge response sizes", async () => {
  const deepDir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const wideDir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const bigDir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const purgeDir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  try {
    let nested = deepDir;
    for (let i = 0; i < 18; i += 1) {
      nested = path.join(nested, `d${i}`);
      fs.mkdirSync(nested);
    }
    assert.throws(() => buildPublishPlan({ dir: deepDir, channel: "stable" }), /safety bound/);

    for (let i = 0; i < 1_025; i += 1) {
      fs.writeFileSync(path.join(wideDir, `extra-${i}`), "");
    }
    assert.throws(
      () => buildPublishPlan({ dir: wideDir, channel: "stable" }),
      /exceeds 1024-entry safety bound/,
    );

    const overCeiling = 512 * 1024 * 1024 + 1;
    fs.truncateSync(path.join(bigDir, "xtoolbox-linux-x86_64.tar.gz"), overCeiling);
    assert.throws(
      () => buildPublishPlan({ dir: bigDir, channel: "stable" }),
      /exceeds 536870912-byte safety limit/,
    );

    const plan = buildPublishPlan({ dir: purgeDir, channel: "stable" });
    const badPlan = structuredClone(plan);
    const badImmutable = badPlan.uploads.find((u) => u.phase === "immutable");
    badImmutable.bytes = overCeiling;
    let calledOnOversized = false;
    await assert.rejects(
      () =>
        executePublishPlan(badPlan, {
          env: {
            CLOUDFLARE_API_TOKEN: "tok-redacted",
            CLOUDFLARE_ACCOUNT_ID: "acct-123",
            CLOUDFLARE_ZONE_ID: "zone-456",
            R2_ACCESS_KEY_ID: "r2-key-id",
            R2_SECRET_ACCESS_KEY: "r2-secret",
            WRANGLER_BIN: "wrangler",
          },
          execFn: () => {
            calledOnOversized = true;
            return { stdout: "", stderr: "" };
          },
          fetchImpl: async () => {
            calledOnOversized = true;
            return new Response(null, { status: 200 });
          },
        }),
      /exceeds 536870912-byte safety limit/,
    );
    assert.equal(calledOnOversized, false);

    let pulls = 0;
    await assert.rejects(
      () =>
        executePublishPlan(plan, {
          env: {
            CLOUDFLARE_API_TOKEN: "tok-redacted",
            CLOUDFLARE_ACCOUNT_ID: "acct-123",
            CLOUDFLARE_ZONE_ID: "zone-456",
            R2_ACCESS_KEY_ID: "r2-key-id",
            R2_SECRET_ACCESS_KEY: "r2-secret",
            WRANGLER_BIN: "wrangler",
          },
          execFn: () => ({ stdout: "", stderr: "" }),
          async fetchImpl(url, init) {
            if (url.includes(".r2.cloudflarestorage.com/")) {
              if (init.body) {
                await new Response(init.body).arrayBuffer();
              }
              return new Response(null, { status: 200 });
            }
            const hugeBody = new ReadableStream({
              pull(controller) {
                pulls += 1;
                if (pulls > 20) {
                  controller.close();
                  return;
                }
                controller.enqueue(new Uint8Array(16_384).fill(0x78));
              },
            });
            return new Response(hugeBody, { status: 502 });
          },
        }),
      /exceeded 65536-byte safety bound/,
    );
    assert.ok(pulls <= 6, `expected reader cancel before consuming full stream, saw ${pulls} pulls`);
  } finally {
    fs.rmSync(deepDir, { recursive: true, force: true });
    fs.rmSync(wideDir, { recursive: true, force: true });
    fs.rmSync(bigDir, { recursive: true, force: true });
    fs.rmSync(purgeDir, { recursive: true, force: true });
  }
});

test("preserves consistent live manifest pair when CDN publication fails mid-publish", async () => {
  const manifestV1 = JSON.stringify({
    schema: 1,
    channel: "stable",
    xtoolbox: {
      version: "0.1.0",
      assets: {
        "linux-x86_64": {
          url: "https://xtoolbox.dev/releases/0.1.0/xtoolbox-linux-x86_64.tar.gz",
          zsync: "https://xtoolbox.dev/releases/0.1.0/xtoolbox-linux-x86_64.tar.gz.zsync",
        },
      },
    },
  });
  const sigV1 = "untrusted comment: sig-v1\nSIGV1_PAYLOAD\n";
  const manifestV2 = JSON.stringify({
    schema: 1,
    channel: "stable",
    xtoolbox: {
      version: "0.2.0",
      assets: {
        "linux-x86_64": {
          url: "https://xtoolbox.dev/releases/0.2.0/xtoolbox-linux-x86_64.tar.gz",
          zsync: "https://xtoolbox.dev/releases/0.2.0/xtoolbox-linux-x86_64.tar.gz.zsync",
        },
      },
    },
  });
  const sigV2 = "untrusted comment: sig-v2\nSIGV2_PAYLOAD\n";

  const dirV1 = makeTempReleaseDir({
    channel: "stable",
    version: "0.1.0",
    extraFiles: {
      "manifest.json": manifestV1,
      "manifest.json.minisig": sigV1,
    },
  });
  const dirV2 = makeTempReleaseDir({
    channel: "stable",
    version: "0.2.0",
    extraFiles: {
      "manifest.json": manifestV2,
      "manifest.json.minisig": sigV2,
    },
  });

  const store = new Map();
  const bucket = {
    async head(key) {
      const bytes = store.get(key);
      if (!bytes) return null;
      const etag = crypto.createHash("md5").update(bytes).digest("hex");
      return { key, size: bytes.byteLength, etag, httpEtag: `"${etag}"` };
    },
    async get(key) {
      const bytes = store.get(key);
      if (!bytes) return null;
      const etag = crypto.createHash("md5").update(bytes).digest("hex");
      return {
        key,
        size: bytes.byteLength,
        etag,
        httpEtag: `"${etag}"`,
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(bytes);
            controller.close();
          },
        }),
      };
    },
  };
  const workerEnv = { RELEASES_BUCKET: bucket };
  const publishEnv = {
    CLOUDFLARE_API_TOKEN: "tok-redacted",
    CLOUDFLARE_ACCOUNT_ID: "acct-123",
    CLOUDFLARE_ZONE_ID: "zone-456",
    R2_ACCESS_KEY_ID: "r2-key-id",
    R2_SECRET_ACCESS_KEY: "r2-secret",
    WRANGLER_BIN: "wrangler",
  };

  const runPublish = (plan, { failImmutableKey = "", failMutableKey = "" } = {}) =>
    executePublishPlan(plan, {
      env: publishEnv,
      execFn(_cmd, args) {
        const targetArg = args[args.indexOf("put") + 1];
        const key = targetArg.replace(/^xtoolbox-releases\//, "");
        if (failMutableKey && key === failMutableKey) {
          throw new Error(`simulated mutable upload failure on ${key}`);
        }
        const filePath = args[args.indexOf("--file") + 1];
        store.set(key, fs.readFileSync(filePath));
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        if (url.includes("/purge_cache")) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        const prefix = "https://acct-123.r2.cloudflarestorage.com/xtoolbox-releases/";
        const key = decodeURIComponent(url.slice(prefix.length));
        if (init.method === "PUT") {
          const bytes = Buffer.from(await new Response(init.body).arrayBuffer());
          if (failImmutableKey && key === failImmutableKey) {
            return new Response("simulated S3 error", { status: 500 });
          }
          if (store.has(key)) {
            return new Response("PreconditionFailed", { status: 412 });
          }
          store.set(key, bytes);
          return new Response(null, { status: 200 });
        }
        if (init.method === "GET") {
          const existing = store.get(key);
          if (!existing) return new Response("NotFound", { status: 404 });
          return new Response(existing, {
            status: 200,
            headers: { "content-length": String(existing.byteLength) },
          });
        }
        throw new Error(`unexpected method ${init.method}`);
      },
    });

  const assertServedPair = async (expectedManifest, expectedSig, expectedLatest) => {
    const manifestRes = await handleRequest(
      new Request("https://xtoolbox.dev/manifests/stable/manifest.json"),
      workerEnv,
    );
    const sigRes = await handleRequest(
      new Request("https://xtoolbox.dev/manifests/stable/manifest.json.minisig"),
      workerEnv,
    );
    const latestRes = await handleRequest(
      new Request("https://xtoolbox.dev/releases/stable/latest"),
      workerEnv,
    );
    assert.equal(manifestRes.status, 200);
    assert.equal(sigRes.status, 200);
    assert.equal(latestRes.status, 200);
    assert.equal(await manifestRes.text(), expectedManifest);
    assert.equal(await sigRes.text(), expectedSig);
    assert.equal(await latestRes.text(), `${expectedLatest}\n`);
  };

  try {
    const planV1 = buildPublishPlan({ dir: dirV1, channel: "stable" });
    await runPublish(planV1);
    await assertServedPair(manifestV1, sigV1, "0.1.0");

    const planV2 = buildPublishPlan({ dir: dirV2, channel: "stable" });
    const genV2ManifestKey = `manifests/stable/generations/${planV2.manifestGeneration}/manifest.json`;
    const genV2SigKey = `${genV2ManifestKey}.minisig`;

    // Fault 1: v0.2.0 .minisig generation uploads, then v0.2.0 manifest generation fails before switch.
    await assert.rejects(
      () => runPublish(planV2, { failImmutableKey: genV2ManifestKey }),
      /R2 conditional PUT failed/,
    );
    assert.ok(store.has(genV2SigKey));
    await assertServedPair(manifestV1, sigV1, "0.1.0");

    // Fault 2: both immutable v0.2.0 generation objects upload, then current.json pointer write fails.
    await assert.rejects(
      () => runPublish(planV2, { failMutableKey: "manifests/stable/current.json" }),
      /simulated mutable upload failure/,
    );
    assert.ok(store.has(genV2ManifestKey));
    await assertServedPair(manifestV1, sigV1, "0.1.0");

    // Clean retry resumes cleanly (skips already uploaded v0.2.0 signature/manifest generations) and switches atomically.
    const retryReport = await runPublish(planV2);
    assert.equal(
      retryReport.uploaded_keys.find((u) => u.key === genV2SigKey)?.skipped_identical,
      true,
    );
    assert.equal(
      retryReport.uploaded_keys.find((u) => u.key === genV2ManifestKey)?.skipped_identical,
      true,
    );
    await assertServedPair(manifestV2, sigV2, "0.2.0");
  } finally {
    fs.rmSync(dirV1, { recursive: true, force: true });
    fs.rmSync(dirV2, { recursive: true, force: true });
  }
});

test("rejects stale release archives, undeclared zsync sidecars, and missing manifest targets", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-r2-stale-"));
  const tarBytes = Buffer.from("linux-tarball-bytes");
  const tarSha = crypto.createHash("sha256").update(tarBytes).digest("hex");
  const writeManifest = (assets) => {
    fs.writeFileSync(
      path.join(dir, "manifest.json"),
      JSON.stringify({ schema: 1, channel: "stable", xtoolbox: { version: "1.2.3", assets } }),
    );
  };
  try {
    fs.mkdirSync(path.join(dir, "stable"), { recursive: true });
    fs.writeFileSync(path.join(dir, "stable", "latest"), "1.2.3\n");
    fs.writeFileSync(path.join(dir, "manifest.json.minisig"), "untrusted comment: sig\n");
    fs.writeFileSync(path.join(dir, "SHA256SUMS"), `${tarSha}  xtoolbox-linux-x86_64.tar.gz\n`);
    fs.writeFileSync(path.join(dir, "SHA256SUMS.minisig"), "untrusted comment: sums\n");
    fs.writeFileSync(path.join(dir, "xtoolbox-linux-x86_64.tar.gz"), tarBytes);
    const linuxSpec = {
      url: "https://xtoolbox.dev/releases/1.2.3/xtoolbox-linux-x86_64.tar.gz",
      sha256: tarSha,
      bytes: tarBytes.byteLength,
    };
    writeManifest({ "linux-x86_64": linuxSpec });

    fs.writeFileSync(path.join(dir, "xtoolbox-macos-aarch64.tar.gz"), "obsolete-macos");
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable" }),
      /not declared in manifest\.json xtoolbox\.assets/,
    );
    fs.rmSync(path.join(dir, "xtoolbox-macos-aarch64.tar.gz"));

    fs.writeFileSync(path.join(dir, "xtoolbox-linux-x86_64.tar.gz.zsync"), "stale-zsync");
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable" }),
      /not declared in manifest\.json xtoolbox\.assets/,
    );
    fs.rmSync(path.join(dir, "xtoolbox-linux-x86_64.tar.gz.zsync"));

    const cleanPlan = buildPublishPlan({ dir, channel: "stable" });
    const immutableKeys = cleanPlan.uploads.filter((u) => u.phase === "immutable").map((u) => u.key);
    assert.ok(immutableKeys.includes("releases/1.2.3/xtoolbox-linux-x86_64.tar.gz"));
    assert.ok(!immutableKeys.some((k) => k.includes("macos") || k.endsWith(".zsync")));

    writeManifest({
      "linux-x86_64": linuxSpec,
      "macos-aarch64": {
        url: "https://xtoolbox.dev/releases/1.2.3/xtoolbox-macos-aarch64.tar.gz",
        sha256: tarSha,
        bytes: 12,
      },
    });
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable" }),
      /Missing declared release archive 'xtoolbox-macos-aarch64\.tar\.gz'/,
    );

    writeManifest({});
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable" }),
      /manifest\.json xtoolbox\.assets must declare at least one release target/,
    );

    writeManifest({ "linux-x86_64": { ...linuxSpec, sha256: "f".repeat(64) } });
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable" }),
      /SHA-256 does not match manifest\.json/,
    );

    writeManifest({ "linux-x86_64": { ...linuxSpec, bytes: tarBytes.byteLength + 1 } });
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable" }),
      /size .* does not match manifest\.json bytes/,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("executes desktop .AppImage and canonical .dmg uploads with desktop-latest pointer and batched cache purge", async () => {
  const dir = makeTempReleaseDir({ channel: "nightly", version: "0.1.0-preview.2" });
  const desktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-exec-"));
  try {
    for (const name of [
      "xtoolbox-app-linux-x86_64.tar.gz",
      "xtoolbox-app-linux-aarch64.tar.gz",
      "xtoolbox-app-macos-x86_64.tar.gz",
      "xtoolbox-app-macos-aarch64.tar.gz",
      "xtoolbox-app-linux-x86_64.AppImage",
      "xtoolbox-app-linux-aarch64.AppImage",
      "xtoolbox-app-macos-x86_64.dmg",
      "xtoolbox-app-macos-aarch64.dmg",
    ]) {
      fs.writeFileSync(path.join(desktopDir, name), `bytes-${name}`);
    }
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS"),
      "0".repeat(64) + "  xtoolbox-app-linux-x86_64.tar.gz\n",
    );
    fs.writeFileSync(
      path.join(desktopDir, "xtoolbox-app-SHA256SUMS.minisig"),
      makeTestMinisig("xtoolbox-app:0.1.0-preview.2"),
    );

    const plan = buildPublishPlan({ dir, desktopDir, channel: "nightly" });
    const execCalls = [];
    const purgeBatches = [];
    const uploadedDesktopPtrs = [];
    const report = await executePublishPlan(plan, {
      env: {
        CLOUDFLARE_API_TOKEN: "tok-redacted",
        CLOUDFLARE_ACCOUNT_ID: "acct-123",
        CLOUDFLARE_ZONE_ID: "zone-456",
        R2_ACCESS_KEY_ID: "r2-key-id",
        R2_SECRET_ACCESS_KEY: "r2-secret",
        WRANGLER_BIN: "wrangler",
      },
      execFn(cmd, args) {
        execCalls.push({ cmd, args });
        const key = args[args.indexOf("put") + 1];
        if (key === "xtoolbox-releases/releases/nightly/desktop-latest") {
          uploadedDesktopPtrs.push(fs.readFileSync(args[args.indexOf("--file") + 1], "utf8"));
        }
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        if (url.includes(".r2.cloudflarestorage.com/")) {
          if (init.body) {
            await new Response(init.body).arrayBuffer();
          }
          return new Response(null, { status: 200 });
        }
        purgeBatches.push(JSON.parse(init.body).files);
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });

    assert.equal(report.ok, true);
    assert.deepEqual(uploadedDesktopPtrs, ["0.1.0-preview.2\n"]);
    assert.equal(purgeBatches.length, 1);
    assert.ok(purgeBatches[0].length <= 30);
    assert.ok(
      purgeBatches[0].includes("https://xtoolbox.dev/releases/latest/xtoolbox-app-macos-aarch64.dmg"),
    );
    assert.ok(execCalls.some((c) => c.args.includes("xtoolbox-releases/releases/nightly/desktop-latest")));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(desktopDir, { recursive: true, force: true });
  }
});

test("manifest-only publishes only generation pair and current.json, serves via worker, and rejects stray inputs", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-manifest-only-"));
  const channel = "nightly";
  const version = "0.1.0-preview.3";
  fs.mkdirSync(path.join(dir, channel), { recursive: true });
  fs.writeFileSync(path.join(dir, channel, "latest"), `${version}\n`);
  const manifestBody = JSON.stringify({
    schema: 1,
    channel,
    xtoolbox: {
      version,
      assets: {
        "linux-x86_64": {
          url: `https://xtoolbox.dev/releases/${version}/xtoolbox-linux-x86_64.tar.gz`,
        },
      },
    },
    components: {
      xtool: { version: "1.26.0" },
    },
  });
  const sigBody = "untrusted comment: sig\n";
  fs.writeFileSync(path.join(dir, "manifest.json"), manifestBody);
  fs.writeFileSync(path.join(dir, "manifest.json.minisig"), sigBody);
  try {
    const plan = buildPublishPlan({ dir, channel, manifestOnly: true });
    assert.deepEqual(
      plan.uploads.map((u) => u.key),
      [
        `manifests/${channel}/generations/${plan.manifestGeneration}/manifest.json.minisig`,
        `manifests/${channel}/generations/${plan.manifestGeneration}/manifest.json`,
        `manifests/${channel}/current.json`,
      ],
    );
    assert.deepEqual(plan.purgeUrls, [
      `https://xtoolbox.dev/manifests/${channel}/manifest.json`,
      `https://xtoolbox.dev/manifests/${channel}/manifest.json.minisig`,
    ]);

    const objects = new Map();
    const report = await executePublishPlan(plan, {
      env: {
        CLOUDFLARE_API_TOKEN: "tok-redacted",
        CLOUDFLARE_ACCOUNT_ID: "acct-123",
        CLOUDFLARE_ZONE_ID: "zone-456",
        R2_ACCESS_KEY_ID: "r2-key-id",
        R2_SECRET_ACCESS_KEY: "r2-secret",
        WRANGLER_BIN: "wrangler",
      },
      execFn(_cmd, args) {
        const key = args[args.indexOf("put") + 1].replace(/^xtoolbox-releases\//, "");
        const body = fs.readFileSync(args[args.indexOf("--file") + 1]);
        objects.set(key, {
          body,
          contentType: args[args.indexOf("--content-type") + 1],
          cacheControl: args[args.indexOf("--cache-control") + 1],
          etag: `"etag-${key}"`,
        });
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        if (url.includes(".r2.cloudflarestorage.com/")) {
          const parsed = new URL(url);
          const key = parsed.pathname.replace(/^\/xtoolbox-releases\//, "");
          const bytes = Buffer.from(await new Response(init.body).arrayBuffer());
          objects.set(key, {
            body: bytes,
            contentType: init.headers["content-type"],
            cacheControl: init.headers["cache-control"],
            etag: `"etag-${key}"`,
          });
          return new Response(null, { status: 200 });
        }
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });
    assert.equal(report.ok, true);
    const fakeEnv = {
      RELEASES_BUCKET: {
        async get(key) {
          const entry = objects.get(key);
          if (!entry) return null;
          return {
            body: new Response(entry.body).body,
            size: entry.body.byteLength,
            etag: entry.etag,
            httpEtag: entry.etag,
            httpMetadata: { contentType: entry.contentType, cacheControl: entry.cacheControl },
            async text() {
              return entry.body.toString("utf8");
            },
          };
        },
        async head(key) {
          const entry = objects.get(key);
          if (!entry) return null;
          return {
            size: entry.body.byteLength,
            etag: entry.etag,
            httpEtag: entry.etag,
            httpMetadata: { contentType: entry.contentType, cacheControl: entry.cacheControl },
          };
        },
      },
    };
    const resp = await handleRequest(
      new Request(`https://xtoolbox.dev/manifests/${channel}/manifest.json`),
      fakeEnv,
    );
    assert.equal(resp.status, 200);
    assert.equal(await resp.text(), manifestBody);

    assert.throws(
      () => buildPublishPlan({ dir, channel, manifestOnly: true, desktopDir: dir }),
      /cannot be combined/,
    );
    assert.throws(
      () => buildPublishPlan({ dir, channel: "stable", manifestOnly: true }),
      /Unexpected directory 'nightly'/,
    );
    fs.writeFileSync(path.join(dir, "release.key"), "secret");
    assert.throws(
      () => buildPublishPlan({ dir, channel, manifestOnly: true }),
      /Disallowed file 'release\.key'/,
    );
    fs.rmSync(path.join(dir, "release.key"));
    fs.symlinkSync(path.join(dir, "manifest.json"), path.join(dir, "link.json"));
    assert.throws(
      () => buildPublishPlan({ dir, channel, manifestOnly: true }),
      /Refusing symlink/,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
