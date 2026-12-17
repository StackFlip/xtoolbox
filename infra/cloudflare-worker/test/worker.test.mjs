import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { handleRequest, MAX_PROXY_BODY_BYTES, parseSingleByteRange } from "../src/worker.mjs";

function createMockR2Bucket(entries) {
  const store = new Map();
  let getCalls = 0;
  let headCalls = 0;

  for (const [key, value] of Object.entries(entries)) {
    const bytes = typeof value.body === "string" ? new TextEncoder().encode(value.body) : value.body;
    const etag = value.etag ?? `etag-${key.replace(/[^a-zA-Z0-9]/g, "")}`;
    store.set(key, {
      key,
      bytes,
      size: bytes.byteLength,
      etag,
      httpEtag: `"${etag}"`,
    });
  }

  return {
    get calls() {
      return { getCalls, headCalls };
    },
    async head(key) {
      headCalls += 1;
      const item = store.get(key);
      if (!item) return null;
      return {
        key: item.key,
        size: item.size,
        etag: item.etag,
        httpEtag: item.httpEtag,
      };
    },
    async get(key, options = {}) {
      getCalls += 1;
      const item = store.get(key);
      if (!item) return null;

      if (options.onlyIf?.etagMatches && options.onlyIf.etagMatches !== item.etag) {
        return {
          key: item.key,
          size: item.size,
          etag: item.etag,
          httpEtag: item.httpEtag,
        };
      }

      let slice = item.bytes;
      if (options.range && typeof options.range.offset === "number") {
        const start = options.range.offset;
        const end =
          typeof options.range.length === "number" ? start + options.range.length : item.bytes.byteLength;
        slice = item.bytes.slice(start, end);
      }

      return {
        key: item.key,
        size: item.size,
        etag: item.etag,
        httpEtag: item.httpEtag,
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(slice);
            controller.close();
          },
        }),
      };
    },
  };
}

function makeEnv(bucket, extra = {}) {
  return {
    RELEASES_BUCKET: bucket,
    POSTHOG_HOST: "eu.i.posthog.com",
    POSTHOG_ASSETS_HOST: "eu-assets.i.posthog.com",
    ...extra,
  };
}

test("serves install.sh at both /install.sh and /releases/install.sh", async () => {
  const bucket = createMockR2Bucket({
    "install.sh": { body: "#!/bin/sh\necho ok\n", etag: "inst-1" },
  });
  const env = makeEnv(bucket);

  for (const path of ["/install.sh", "/releases/install.sh"]) {
    const res = await handleRequest(new Request(`https://xtoolbox.dev${path}`), env);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "text/plain; charset=utf-8");
    assert.equal(res.headers.get("cache-control"), "public, max-age=300, must-revalidate, no-transform");
    assert.equal(res.headers.get("etag"), '"inst-1"');
    assert.equal(await res.text(), "#!/bin/sh\necho ok\n");
  }
});

test("serves signed manifests and channel latest pointers with short TTLs", async () => {
  const bucket = createMockR2Bucket({
    "manifests/stable/manifest.json": { body: '{"schema":1}', etag: "m-stable" },
    "manifests/stable/manifest.json.minisig": { body: "untrusted comment: sig\n", etag: "s-stable" },
    "releases/nightly/latest": { body: "0.1.0-nightly.1\n", etag: "l-nightly" },
  });
  const env = makeEnv(bucket);

  const manifestRes = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json"),
    env,
  );
  assert.equal(manifestRes.status, 200);
  assert.equal(manifestRes.headers.get("content-type"), "application/json; charset=utf-8");
  assert.equal(manifestRes.headers.get("cache-control"), "public, max-age=60, must-revalidate, no-transform");
  assert.equal(await manifestRes.text(), '{"schema":1}');

  const sigRes = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json.minisig"),
    env,
  );
  assert.equal(sigRes.status, 200);
  assert.equal(sigRes.headers.get("content-type"), "text/plain; charset=utf-8");

  const latestRes = await handleRequest(
    new Request("https://xtoolbox.dev/releases/nightly/latest"),
    env,
  );
  assert.equal(latestRes.status, 200);
  assert.equal(latestRes.headers.get("cache-control"), "public, max-age=60, must-revalidate, no-transform");
  assert.equal(await latestRes.text(), "0.1.0-nightly.1\n");
});

test("enforces exact Range 206, Content-Range, strong ETag, If-Match 412, and 416 on tarballs and zsync", async () => {
  const payload = new Uint8Array(32);
  for (let i = 0; i < payload.length; i += 1) {
    payload[i] = i;
  }
  const bucket = createMockR2Bucket({
    "releases/0.1.0/xtoolbox-linux-x86_64.tar.gz": { body: payload, etag: "tar-sha" },
    "releases/0.1.0/xtoolbox-linux-x86_64.tar.gz.zsync": {
      body: new Uint8Array([122, 115, 121, 110, 99, 0, 255]),
      etag: "zsync-sha",
    },
  });
  const env = makeEnv(bucket);
  const tarUrl = "https://xtoolbox.dev/releases/0.1.0/xtoolbox-linux-x86_64.tar.gz";

  // HEAD request
  const headRes = await handleRequest(new Request(tarUrl, { method: "HEAD" }), env);
  assert.equal(headRes.status, 200);
  assert.equal(headRes.headers.get("content-length"), "32");
  assert.equal(headRes.headers.get("accept-ranges"), "bytes");
  assert.equal(headRes.headers.get("etag"), '"tar-sha"');
  assert.equal(headRes.headers.get("cache-control"), "public, max-age=31536000, immutable, no-transform");
  assert.equal(headRes.headers.get("content-encoding"), null);

  // Explicit closed range with matching strong If-Match (NativeRangeDownloader contract)
  const rangeRes = await handleRequest(
    new Request(tarUrl, {
      headers: {
        range: "bytes=4-11",
        "if-match": '"tar-sha"',
      },
    }),
    env,
  );
  assert.equal(rangeRes.status, 206);
  assert.equal(rangeRes.headers.get("content-range"), "bytes 4-11/32");
  assert.equal(rangeRes.headers.get("content-length"), "8");
  assert.equal(rangeRes.headers.get("etag"), '"tar-sha"');
  assert.equal(rangeRes.headers.get("content-encoding"), null);
  assert.deepEqual(new Uint8Array(await rangeRes.arrayBuffer()), payload.slice(4, 12));

  // Open-ended resume range (DownloadClient contract)
  const resumeRes = await handleRequest(
    new Request(tarUrl, { headers: { range: "bytes=24-" } }),
    env,
  );
  assert.equal(resumeRes.status, 206);
  assert.equal(resumeRes.headers.get("content-range"), "bytes 24-31/32");
  assert.deepEqual(new Uint8Array(await resumeRes.arrayBuffer()), payload.slice(24));

  // If-Match mismatch -> 412 Precondition Failed
  const mismatchRes = await handleRequest(
    new Request(tarUrl, {
      headers: { range: "bytes=0-3", "if-match": '"wrong-etag"' },
    }),
    env,
  );
  assert.equal(mismatchRes.status, 412);

  // Weak ETag in If-Match must fail strong comparison -> 412
  const weakRes = await handleRequest(
    new Request(tarUrl, {
      headers: { range: "bytes=0-3", "if-match": 'W/"tar-sha"' },
    }),
    env,
  );
  assert.equal(weakRes.status, 412);

  // Out-of-bounds range -> 416 with Content-Range: bytes */<total>
  const oobRes = await handleRequest(
    new Request(tarUrl, { headers: { range: "bytes=32-40" } }),
    env,
  );
  assert.equal(oobRes.status, 416);
  assert.equal(oobRes.headers.get("content-range"), "bytes */32");

  // If-None-Match -> 304
  const notModified = await handleRequest(
    new Request(tarUrl, { headers: { "if-none-match": '"tar-sha"' } }),
    env,
  );
  assert.equal(notModified.status, 304);

  // .zsync binary sidecar served as application/octet-stream with no-transform
  const zsyncRes = await handleRequest(new Request(`${tarUrl}.zsync`), env);
  assert.equal(zsyncRes.status, 200);
  assert.equal(zsyncRes.headers.get("content-type"), "application/octet-stream");
  assert.equal(zsyncRes.headers.get("cache-control"), "public, max-age=31536000, immutable, no-transform");

  // Full GET with If-Match must reject concurrent replacement between HEAD and GET (412).
  let headCount = 0;
  const racingBucket = {
    async head(key) {
      headCount += 1;
      assert.equal(key, "releases/0.1.0/xtoolbox-linux-x86_64.tar.gz");
      return { key, size: 32, etag: "v1", httpEtag: '"v1"' };
    },
    async get(key, options = {}) {
      if (options.onlyIf?.etagMatches && options.onlyIf.etagMatches !== "v2") {
        return { key, size: 32, etag: "v2", httpEtag: '"v2"' };
      }
      return {
        key,
        size: 32,
        etag: "v2",
        httpEtag: '"v2"',
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(payload);
            controller.close();
          },
        }),
      };
    },
  };
  const raceRes = await handleRequest(
    new Request(tarUrl, { headers: { "if-match": '"v1"' } }),
    makeEnv(racingBucket),
  );
  assert.equal(headCount, 1);
  assert.equal(raceRes.status, 412);
});

test("ADR-002 negative space: refuses .xip and .dmg paths without touching R2", async () => {
  const bucket = createMockR2Bucket({});
  const env = makeEnv(bucket);

  const forbidden = [
    "/releases/0.1.0/Xcode_26.xip",
    "/releases/0.1.0/iOS_26.5_Simulator_Runtime.DMG",
    "/releases/0.1.0/nested%2Exip",
    "/manifests/stable/Xcode.dmg",
    "/manifests/stable/xtoolbox-app-macos-aarch64.dmg",
    "/xtoolbox-app-macos-aarch64.dmg",
    "/releases/0.1.0/xtoolbox-app-macos-x86_64.DMG",
    "/releases/0.1.0/xtoolbox-app-linux-x86_64.dmg",
    "/releases/0.1.0/xtoolbox-app-macos-universal.dmg",
    "/releases/0.1.0/sub/xtoolbox-app-macos-aarch64.dmg",
    "/releases/latest/iOS_26.5_Simulator_23F77.dmg",
    "/releases/nightly/latest/runtime.dmg",
  ];
  for (const path of forbidden) {
    const res = await handleRequest(new Request(`https://xtoolbox.dev${path}`), env);
    assert.equal(res.status, 403, `expected 403 for ${path}`);
  }
  assert.equal(bucket.calls.headCalls, 0);
  assert.equal(bucket.calls.getCalls, 0);
});

test("rejects traversal, unknown channels, unknown filenames, and write HTTP methods", async () => {
  const bucket = createMockR2Bucket({
    "install.sh": { body: "#!/bin/sh\n" },
    "releases/0.1.0/xtoolbox-desktop-linux-x86_64.tar.gz": { body: "legacy-desktop" },
    "releases/0.1.0/xtoolbox-desktop-SHA256SUMS": { body: "legacy-sums" },
  });
  const env = makeEnv(bucket);

  for (const badPath of [
    "/releases/0.1.0/%2e%2e%2finstall.sh",
    "/releases/0.1.0/..%5cinstall.sh",
    "/releases/0.1.0/%00SHA256SUMS",
    "/releases//0.1.0/SHA256SUMS",
    "/releases/%E0%A4%A/SHA256SUMS",
  ]) {
    const res = await handleRequest(new Request(`https://xtoolbox.dev${badPath}`), env);
    assert.equal(res.status, 400, `expected 400 for ${badPath}`);
  }

  // Raw unnormalized request.url with %2e%2e traversal segment (before Fetch API collapses it).
  const rawTraversalRes = await handleRequest(
    {
      url: "https://xtoolbox.dev/releases/0.1.0/%2e%2e/install.sh",
      method: "GET",
      headers: new Headers(),
    },
    env,
  );
  assert.equal(rawTraversalRes.status, 400);

  for (const missingPath of [
    "/manifests/beta/manifest.json",
    "/releases/beta/latest",
    "/releases/0.1..0/SHA256SUMS",
    "/releases/0.1.0/arbitrary.bin",
    "/releases/0.1.0/xtoolbox-desktop-linux-x86_64.tar.gz",
    "/releases/0.1.0/xtoolbox-desktop-SHA256SUMS",
    "/releases/stable/SHA256SUMS",
  ]) {
    const res = await handleRequest(new Request(`https://xtoolbox.dev${missingPath}`), env);
    assert.equal(res.status, 404, `expected 404 for ${missingPath}`);
  }
  assert.equal(bucket.calls.headCalls, 0);
  assert.equal(bucket.calls.getCalls, 0);

  const putRes = await handleRequest(
    new Request("https://xtoolbox.dev/install.sh", { method: "PUT", body: "x" }),
    env,
  );
  assert.equal(putRes.status, 405);
  assert.equal(putRes.headers.get("allow"), "GET, HEAD");
});

test("reverse-proxies /e/* to EU PostHog ingestion and static asset hosts without cookies", async () => {
  const env = makeEnv(createMockR2Bucket({}));
  const seen = [];
  const fakeFetch = async (url, init) => {
    seen.push({ url, init });
    return new Response('{"status":1}', {
      status: 200,
      headers: {
        "content-type": "application/json",
        "set-cookie": "ph_session=should-be-stripped",
      },
    });
  };

  // Ingestion POST
  const ingestRes = await handleRequest(
    new Request("https://xtoolbox.dev/e/batch/?ip=1", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: "session=secret",
        authorization: "Bearer should-not-forward",
        "cf-connecting-ip": "203.0.113.10",
      },
      body: '{"batch":[]}',
    }),
    env,
    { fetchImpl: fakeFetch },
  );
  assert.equal(ingestRes.status, 200);
  assert.equal(ingestRes.headers.get("set-cookie"), null);
  assert.equal(ingestRes.headers.get("cache-control"), "no-store");
  assert.equal(seen[0].url, "https://eu.i.posthog.com/batch/?ip=1");
  assert.equal(seen[0].init.headers.get("host"), "eu.i.posthog.com");
  assert.equal(seen[0].init.headers.get("cookie"), null);
  assert.equal(seen[0].init.headers.get("authorization"), null);
  assert.equal(seen[0].init.headers.get("x-forwarded-for"), "203.0.113.10");

  // Static JS asset GET
  const staticRes = await handleRequest(
    new Request("https://xtoolbox.dev/e/static/array.js"),
    env,
    { fetchImpl: fakeFetch },
  );
  assert.equal(staticRes.status, 200);
  assert.equal(seen[1].url, "https://eu-assets.i.posthog.com/static/array.js");
  assert.equal(seen[1].init.headers.get("host"), "eu-assets.i.posthog.com");
});

test("parseSingleByteRange handles suffix, open, clamping, multi-range, and empty files", () => {
  assert.deepEqual(parseSingleByteRange("bytes=-5", 20), { kind: "ok", start: 15, end: 19 });
  assert.deepEqual(parseSingleByteRange("bytes=-50", 20), { kind: "ok", start: 0, end: 19 });
  assert.deepEqual(parseSingleByteRange("bytes=10-99", 20), { kind: "ok", start: 10, end: 19 });
  assert.deepEqual(parseSingleByteRange("bytes=0-1, 2-3", 20), { kind: "ignore" });
  assert.deepEqual(parseSingleByteRange("bytes=0-0", 0), { kind: "unsatisfiable" });
  assert.deepEqual(parseSingleByteRange("bytes=-0", 20), { kind: "unsatisfiable" });
});

test("serves all four build-desktop-release matrix archives, installers, latest/, and checksums", async () => {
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

  const entries = {
    "releases/nightly/desktop-latest": { body: "0.1.0-preview.2\n" },
    "releases/0.1.0-preview.2/xtoolbox-app-SHA256SUMS": { body: "0".repeat(64) + "\n" },
    "releases/0.1.0-preview.2/xtoolbox-app-SHA256SUMS.minisig": {
      body: "untrusted comment: sig\n",
    },
  };
  for (const artifact of artifacts) {
    entries[`releases/0.1.0-preview.2/${artifact}`] = { body: "desktop-tarball" };
  }
  for (const installer of installers) {
    entries[`releases/0.1.0-preview.2/${installer}`] = { body: `installer-${installer}` };
  }
  const env = makeEnv(createMockR2Bucket(entries));

  for (const artifact of artifacts) {
    const res = await handleRequest(
      new Request(`https://xtoolbox.dev/releases/0.1.0-preview.2/${artifact}`),
      env,
    );
    assert.equal(res.status, 200, `expected 200 for ${artifact}`);
    assert.equal(res.headers.get("content-type"), "application/gzip");
    assert.match(res.headers.get("cache-control") ?? "", /immutable/);
  }
  for (const installer of installers) {
    const expectedType = installer.endsWith(".AppImage")
      ? "application/vnd.appimage"
      : "application/x-apple-diskimage";
    for (const prefix of ["0.1.0-preview.2", "v0.1.0-preview.2"]) {
      const res = await handleRequest(
        new Request(`https://xtoolbox.dev/releases/${prefix}/${installer}`),
        env,
      );
      assert.equal(res.status, 200, `expected 200 for ${prefix}/${installer}`);
      assert.equal(res.headers.get("content-type"), expectedType);
      assert.match(res.headers.get("cache-control") ?? "", /immutable/);
    }
    for (const latestPath of [`/releases/latest/${installer}`, `/releases/nightly/latest/${installer}`]) {
      const latestRes = await handleRequest(new Request(`https://xtoolbox.dev${latestPath}`), env);
      assert.equal(latestRes.status, 200, `expected 200 for ${latestPath}`);
      assert.equal(latestRes.headers.get("content-type"), expectedType);
      assert.equal(latestRes.headers.get("x-release-version"), "0.1.0-preview.2");
      assert.equal(
        latestRes.headers.get("cache-control"),
        "public, max-age=60, must-revalidate, no-transform",
      );
      assert.equal(await latestRes.text(), `installer-${installer}`);
    }
  }
  const sumsRes = await handleRequest(
    new Request("https://xtoolbox.dev/releases/0.1.0-preview.2/xtoolbox-app-SHA256SUMS"),
    env,
  );
  assert.equal(sumsRes.status, 200);
  assert.equal(sumsRes.headers.get("content-type"), "text/plain; charset=utf-8");

  const sigRes = await handleRequest(
    new Request("https://xtoolbox.dev/releases/0.1.0-preview.2/xtoolbox-app-SHA256SUMS.minisig"),
    env,
  );
  assert.equal(sigRes.status, 200);
  assert.equal(sigRes.headers.get("content-type"), "text/plain; charset=utf-8");
  assert.match(sigRes.headers.get("cache-control") ?? "", /immutable/);

  const badPtrEnv = makeEnv(
    createMockR2Bucket({ "releases/nightly/desktop-latest": { body: "../evil\n" } }),
  );
  const badPtrRes = await handleRequest(
    new Request("https://xtoolbox.dev/releases/latest/xtoolbox-app-linux-x86_64.AppImage"),
    badPtrEnv,
  );
  assert.equal(badPtrRes.status, 500);
});

test("enforces 2 MiB PostHog proxy limit while streaming without Content-Length", async () => {
  const env = makeEnv(createMockR2Bucket({}));
  let upstreamCalled = false;
  let pulledChunks = 0;
  const chunk = new Uint8Array(512 * 1024);
  const stream = new ReadableStream({
    pull(controller) {
      pulledChunks += 1;
      if (pulledChunks <= 8) {
        controller.enqueue(chunk);
      } else {
        controller.close();
      }
    },
  });
  const req = new Request("https://xtoolbox.dev/e/batch/", {
    method: "POST",
    body: stream,
    duplex: "half",
  });
  assert.equal(req.headers.get("content-length"), null);

  const res = await handleRequest(req, env, {
    fetchImpl: async () => {
      upstreamCalled = true;
      return new Response("ok");
    },
  });
  assert.equal(res.status, 413);
  assert.equal(upstreamCalled, false);
  // 4 * 512 KiB == MAX_PROXY_BODY_BYTES; 5th chunk triggers early cancel before buffering 4 MiB.
  assert.equal(MAX_PROXY_BODY_BYTES, 2 * 1024 * 1024);
  assert.ok(pulledChunks <= 6, `expected early stream abort, pulled ${pulledChunks} chunks`);
});

test("wrangler.toml keeps scoped routes at top level rather than inside [[r2_buckets]]", () => {
  const wranglerPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../wrangler.toml");
  const text = fs.readFileSync(wranglerPath, "utf8");
  const lines = text.split(/\r?\n/);

  let currentSection = "";
  const topLevelLines = [];
  const sectionLines = [];
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    const sectionMatch = line.match(/^\[+([^\]]+)\]+$/);
    if (sectionMatch) {
      currentSection = sectionMatch[1].trim();
      continue;
    }
    if (currentSection === "") {
      topLevelLines.push(line);
    } else {
      sectionLines.push({ section: currentSection, line });
    }
  }

  const topText = topLevelLines.join("\n");
  assert.match(topText, /workers_dev\s*=\s*false/);
  assert.match(topText, /routes\s*=\s*\[/);
  for (const pattern of [
    "xtoolbox.dev/install.sh",
    "xtoolbox.dev/releases/*",
    "xtoolbox.dev/manifests/*",
    "xtoolbox.dev/e/*",
  ]) {
    assert.ok(topText.includes(`"${pattern}"`), `missing top-level route ${pattern}`);
  }
  for (const entry of sectionLines) {
    assert.ok(
      !/^routes\s*=/.test(entry.line),
      `routes must not be nested inside [${entry.section}]`,
    );
  }
});

test("serves manifests through atomic current.json generation pointer and fails closed on corrupt pointers", async () => {
  const genA = "a".repeat(64);
  const manifestGenKey = `manifests/stable/generations/${genA}/manifest.json`;
  const sigGenKey = `manifests/stable/generations/${genA}/manifest.json.minisig`;
  const validPointer = JSON.stringify({
    schema: 1,
    channel: "stable",
    version: "0.2.0",
    generation: genA,
    manifest_key: manifestGenKey,
    signature_key: sigGenKey,
  });

  const bucket = createMockR2Bucket({
    "manifests/stable/current.json": { body: validPointer, etag: "ptr-a" },
    [manifestGenKey]: { body: '{"version":"0.2.0"}', etag: "gen-a-manifest" },
    [sigGenKey]: { body: "sig-v2", etag: "gen-a-sig" },
    "manifests/stable/manifest.json": { body: '{"version":"0.1.0-stale"}', etag: "legacy-manifest" },
    "manifests/stable/manifest.json.minisig": { body: "sig-v1-stale", etag: "legacy-sig" },
  });
  const env = makeEnv(bucket);

  const manifestRes = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json"),
    env,
  );
  assert.equal(manifestRes.status, 200);
  assert.equal(manifestRes.headers.get("cache-control"), "public, max-age=60, must-revalidate, no-transform");
  assert.equal(manifestRes.headers.get("etag"), '"gen-a-manifest"');
  assert.equal(manifestRes.headers.get("x-manifest-generation"), genA);
  assert.equal(await manifestRes.text(), '{"version":"0.2.0"}');

  const sigHead = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json.minisig", { method: "HEAD" }),
    env,
  );
  assert.equal(sigHead.status, 200);
  assert.equal(sigHead.headers.get("etag"), '"gen-a-sig"');
  assert.equal(sigHead.headers.get("x-manifest-generation"), genA);

  const notModified = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json", {
      headers: { "if-none-match": '"gen-a-manifest"' },
    }),
    env,
  );
  assert.equal(notModified.status, 304);
  assert.equal(notModified.headers.get("x-manifest-generation"), genA);

  // Internal pointer and generation keys are never exposed directly as public HTTP routes.
  const callsBeforeInternal = bucket.calls;
  for (const internalPath of [
    "/manifests/stable/current.json",
    `/manifests/stable/generations/${genA}/manifest.json`,
  ]) {
    const internalRes = await handleRequest(new Request(`https://xtoolbox.dev${internalPath}`), env);
    assert.equal(internalRes.status, 404);
  }
  assert.deepEqual(bucket.calls, callsBeforeInternal);

  // Corrupt/mismatched/incomplete/oversized current.json must fail closed (500) rather than serving stale legacy files.
  for (const badPointer of [
    "{not-json",
    JSON.stringify({
      schema: 2,
      channel: "stable",
      version: "0.2.0",
      generation: genA,
      manifest_key: manifestGenKey,
      signature_key: sigGenKey,
    }),
    JSON.stringify({
      schema: 1,
      channel: "nightly",
      version: "0.2.0",
      generation: genA,
      manifest_key: manifestGenKey,
      signature_key: sigGenKey,
    }),
    JSON.stringify({
      schema: 1,
      channel: "stable",
      version: "0.2.0",
      generation: genA,
    }),
    JSON.stringify({
      schema: 1,
      channel: "stable",
      version: "",
      generation: genA,
      manifest_key: manifestGenKey,
      signature_key: sigGenKey,
    }),
    JSON.stringify({
      schema: 1,
      channel: "stable",
      version: "../1.0",
      generation: genA,
      manifest_key: manifestGenKey,
      signature_key: sigGenKey,
    }),
    JSON.stringify({
      schema: 1,
      channel: "stable",
      version: "0.2.0",
      generation: "../evil",
      manifest_key: manifestGenKey,
      signature_key: sigGenKey,
    }),
    JSON.stringify({
      schema: 1,
      channel: "stable",
      version: "0.2.0",
      generation: genA,
      manifest_key: "manifests/nightly/generations/" + genA + "/manifest.json",
      signature_key: sigGenKey,
    }),
    "x".repeat(5_000),
  ]) {
    const badBucket = createMockR2Bucket({
      "manifests/stable/current.json": { body: badPointer, etag: "bad-ptr" },
      "manifests/stable/manifest.json": { body: '{"version":"0.1.0-stale"}', etag: "legacy-manifest" },
    });
    const badRes = await handleRequest(
      new Request("https://xtoolbox.dev/manifests/stable/manifest.json"),
      makeEnv(badBucket),
    );
    assert.equal(badRes.status, 500, `expected 500 for pointer ${badPointer.slice(0, 64)}`);
  }
});

test("serves generation-pinned manifest and signature across concurrent generation switch", async () => {
  const genA = "a".repeat(64);
  const genB = "b".repeat(64);
  const pointerBody = (gen, version) =>
    JSON.stringify({
      schema: 1,
      channel: "stable",
      version,
      generation: gen,
      manifest_key: `manifests/stable/generations/${gen}/manifest.json`,
      signature_key: `manifests/stable/generations/${gen}/manifest.json.minisig`,
    });

  const store = new Map([
    ["manifests/stable/current.json", Buffer.from(pointerBody(genA, "0.1.0"))],
    [`manifests/stable/generations/${genA}/manifest.json`, Buffer.from("manifest-a")],
    [`manifests/stable/generations/${genA}/manifest.json.minisig`, Buffer.from("sig-a")],
    [`manifests/stable/generations/${genB}/manifest.json`, Buffer.from("manifest-b")],
    [`manifests/stable/generations/${genB}/manifest.json.minisig`, Buffer.from("sig-b")],
  ]);
  const bucket = {
    async head(key) {
      const bytes = store.get(key);
      if (!bytes) return null;
      return { key, size: bytes.byteLength, etag: key, httpEtag: `"${key}"` };
    },
    async get(key) {
      const bytes = store.get(key);
      if (!bytes) return null;
      return {
        key,
        size: bytes.byteLength,
        etag: key,
        httpEtag: `"${key}"`,
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(bytes);
            controller.close();
          },
        }),
      };
    },
  };
  const env = makeEnv(bucket);

  const firstManifest = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json"),
    env,
  );
  assert.equal(firstManifest.status, 200);
  const resolvedGen = firstManifest.headers.get("x-manifest-generation");
  assert.equal(resolvedGen, genA);
  assert.equal(
    firstManifest.headers.get("cache-control"),
    "public, max-age=60, must-revalidate, no-transform",
  );
  assert.equal(await firstManifest.text(), "manifest-a");

  // Simulate atomic flip to generation B between client's manifest GET and signature GET.
  store.set("manifests/stable/current.json", Buffer.from(pointerBody(genB, "0.2.0")));

  const pinnedSig = await handleRequest(
    new Request(
      `https://xtoolbox.dev/manifests/stable/manifest.json.minisig?generation=${resolvedGen}`,
    ),
    env,
  );
  assert.equal(pinnedSig.status, 200);
  assert.equal(pinnedSig.headers.get("x-manifest-generation"), genA);
  assert.equal(
    pinnedSig.headers.get("cache-control"),
    "public, max-age=31536000, immutable, no-transform",
  );
  assert.equal(await pinnedSig.text(), "sig-a");

  const nextManifest = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json"),
    env,
  );
  assert.equal(nextManifest.status, 200);
  assert.equal(nextManifest.headers.get("x-manifest-generation"), genB);
  assert.equal(await nextManifest.text(), "manifest-b");

  const badGenRes = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json.minisig?generation=not-hex"),
    env,
  );
  assert.equal(badGenRes.status, 400);

  const dupGenRes = await handleRequest(
    new Request(
      `https://xtoolbox.dev/manifests/stable/manifest.json.minisig?generation=${genA}&generation=${genB}`,
    ),
    env,
  );
  assert.equal(dupGenRes.status, 400);

  const missingGenRes = await handleRequest(
    new Request(
      `https://xtoolbox.dev/manifests/stable/manifest.json.minisig?generation=${"0".repeat(64)}`,
    ),
    env,
  );
  assert.equal(missingGenRes.status, 404);

  const res416 = await handleRequest(
    new Request("https://xtoolbox.dev/manifests/stable/manifest.json", {
      headers: { range: "bytes=999999-" },
    }),
    env,
  );
  assert.equal(res416.status, 416);
  assert.equal(res416.headers.get("x-manifest-generation"), genB);

  // Bodyless R2 conditional GETs (ranged & full) must still include X-Manifest-Generation on 412.
  const bodylessKey = `manifests/stable/generations/${genA}/manifest.json`;
  const raceEnv = makeEnv({
    async head(key) {
      assert.equal(key, bodylessKey);
      return { key, size: 10, etag: "v1", httpEtag: '"v1"' };
    },
    async get(key, options = {}) {
      if (options.onlyIf?.etagMatches === "v1") {
        return { key, size: 10, etag: "v2", httpEtag: '"v2"' };
      }
      return bucket.get(key, options);
    },
  });
  for (const headers of [
    { range: "bytes=0-3", "if-match": '"v1"' },
    { "if-match": '"v1"' },
  ]) {
    const res412 = await handleRequest(
      new Request(
        `https://xtoolbox.dev/manifests/stable/manifest.json?generation=${genA}`,
        { headers },
      ),
      raceEnv,
    );
    assert.equal(res412.status, 412);
    assert.equal(res412.headers.get("x-manifest-generation"), genA);
  }
});
