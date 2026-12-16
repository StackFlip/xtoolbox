import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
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
        if (init?.method === "HEAD") {
          assert.equal(execCalls.length, 0, "preflight HEAD must precede wrangler uploads");
          return new Response(null, { status: 404 });
        }
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });

    assert.equal(report.ok, true);
    assert.equal(report.dry_run, false);
    assert.equal(execCalls.length, plan.uploads.length);
    assert.equal(execCalls[0].cmd, "wrangler");
    assert.ok(execCalls[0].args.includes("--remote"));
    assert.ok(execCalls[0].args.includes("public, max-age=31536000, immutable, no-transform"));

    const immutableCount = plan.uploads.filter((u) => u.phase === "immutable").length;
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

function makeTestMinisig(trustedComment, algPrefix = "ED") {
  const sig = Buffer.concat([Buffer.from(algPrefix, "ascii"), Buffer.alloc(72, 0x11)]).toString(
    "base64",
  );
  const globalSig = Buffer.alloc(64, 0x22).toString("base64");
  return `untrusted comment: desktop\n${sig}\ntrusted comment: ${trustedComment}\n${globalSig}\n`;
}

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
  const emptyDesktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-empty-"));
  const dupDesktopDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-desktop-dup-"));
  try {
    for (const artifact of artifacts) {
      fs.writeFileSync(path.join(desktopDir, artifact), "desktop-tarball");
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
    for (const artifact of artifacts) {
      assert.ok(keys.includes(`releases/0.1.0/${artifact}`), `missing upload key for ${artifact}`);
    }
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-SHA256SUMS"));
    assert.ok(keys.includes("releases/0.1.0/xtoolbox-app-SHA256SUMS.minisig"));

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
      /No desktop tarballs found/,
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
  assert.match(releaseYml, /desktop-out\/xtoolbox-app-SHA256SUMS\.minisig/);
  assert.match(releaseYml, /desktop_artifact_name:\s*desktop-bundle-/);

  assert.match(promoteYml, /release_run_id:/);
  assert.equal(promoteYml.includes("nightly_tag"), false);
  assert.match(promoteYml, /cannot be promoted to the 'stable' channel/);
  assert.match(promoteYml, /PROMOTED_VERSION.*EXPECTED_VERSION/s);
  assert.match(promoteYml, /xtoolbox-release verify-desktop/);
  assert.match(promoteYml, /--expected-version "\$\{EXPECTED_VERSION\}"/);
  assert.match(promoteYml, /desktop_artifact_name:\s*promoted-desktop-/);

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
    WRANGLER_BIN: "wrangler",
  };
  try {
    const plan = buildPublishPlan({ dir, channel: "stable" });
    const tarItem = plan.uploads.find((u) => u.key.endsWith("xtoolbox-linux-x86_64.tar.gz"));
    const tarBytes = fs.readFileSync(tarItem.localPath);
    assert.equal(tarItem.sha256, crypto.createHash("sha256").update(tarBytes).digest("hex"));

    const retryExec = [];
    const retryPurges = [];
    const retryReport = await executePublishPlan(plan, {
      env,
      execFn(cmd, args) {
        retryExec.push({ cmd, args });
        return { stdout: "", stderr: "" };
      },
      async fetchImpl(url, init) {
        if (url.endsWith(`/objects/${tarItem.key}`)) {
          if (init.method === "HEAD") {
            return new Response(null, { status: 200, headers: { "content-length": String(tarBytes.byteLength) } });
          }
          return new Response(tarBytes, { status: 200 });
        }
        if (url.includes("/purge_cache")) {
          retryPurges.push(url);
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response(null, { status: 404 });
      },
    });
    assert.equal(retryExec.length, plan.uploads.length - 1);
    assert.ok(!retryExec.some((c) => c.args.includes(`xtoolbox-releases/${tarItem.key}`)));
    assert.equal(retryPurges.length, 1);
    assert.equal(retryReport.uploaded_keys.find((k) => k.key === tarItem.key)?.skipped_identical, true);

    for (const conflictCase of ["size-mismatch", "digest-mismatch", "preflight-500"]) {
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
              if (!url.includes("/objects/")) {
                throw new Error(`unexpected request ${url}`);
              }
              if (url.endsWith(`/objects/${tarItem.key}`)) {
                if (conflictCase === "preflight-500") {
                  return new Response("err", { status: 500 });
                }
                if (init.method === "HEAD") {
                  const len = conflictCase === "size-mismatch" ? tarBytes.byteLength + 1 : tarBytes.byteLength;
                  return new Response(null, { status: 200, headers: { "content-length": String(len) } });
                }
                return new Response("rebuilt-bytes", { status: 200 });
              }
              return new Response(null, { status: 404 });
            },
          }),
        conflictCase === "preflight-500"
          ? /R2 preflight HEAD failed/
          : /Refusing to overwrite immutable CDN object/,
      );
      assert.equal(execs.length, 0, `${conflictCase} must abort before uploading any objects`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("bounds directory traversal depth and cache purge response sizes", async () => {
  const deepDir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  const purgeDir = makeTempReleaseDir({ channel: "stable", version: "0.1.0" });
  try {
    let nested = deepDir;
    for (let i = 0; i < 18; i += 1) {
      nested = path.join(nested, `d${i}`);
      fs.mkdirSync(nested);
    }
    assert.throws(() => buildPublishPlan({ dir: deepDir, channel: "stable" }), /safety bound/);

    const plan = buildPublishPlan({ dir: purgeDir, channel: "stable" });
    let pulls = 0;
    await assert.rejects(
      () =>
        executePublishPlan(plan, {
          env: {
            CLOUDFLARE_API_TOKEN: "tok-redacted",
            CLOUDFLARE_ACCOUNT_ID: "acct-123",
            CLOUDFLARE_ZONE_ID: "zone-456",
            WRANGLER_BIN: "wrangler",
          },
          execFn: () => ({ stdout: "", stderr: "" }),
          async fetchImpl(url, init) {
            if (init?.method === "HEAD") {
              return new Response(null, { status: 404 });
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
    fs.rmSync(purgeDir, { recursive: true, force: true });
  }
});
