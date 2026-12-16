#!/usr/bin/env node

// Fail-closed, ordered Cloudflare R2 publisher for xtoolbox.dev releases.
//
// Upload ordering guarantees zero 404 windows for clients:
//   1. Immutable versioned release artifacts (releases/<version>/*)
//   2. Optional bootstrap installer (install.sh)
//   3. Signed channel manifest pair (manifests/<channel>/manifest.json{.minisig})
//   4. Channel latest pointer (releases/<channel>/latest)
//   5. Cloudflare edge cache purge for mutable URLs only

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const VALID_CHANNELS = new Set(["stable", "nightly"]);
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const APPLE_ARTIFACT_RE = /\.(xip|dmg)$/i;
const BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const INSTALL_SH_MAX_BYTES = 262_144;
const LATEST_MAX_BYTES = 1_024;
const MANIFEST_MAX_BYTES = 1_048_576;
const MINISIG_MAX_BYTES = 4_096;
const MAX_PUBLISH_DIR_DEPTH = 16;
const MAX_PUBLISH_DIR_ENTRIES = 1_024;
const MAX_PURGE_RESPONSE_BYTES = 65_536;
const MAX_IMMUTABLE_VERIFY_BYTES = 512 * 1024 * 1024;

const IMMUTABLE_CC = "public, max-age=31536000, immutable, no-transform";
const MANIFEST_CC = "public, max-age=60, must-revalidate, no-transform";
const INSTALLER_CC = "public, max-age=300, must-revalidate, no-transform";

const ALLOWED_VERSION_FILES = [
  [/^SHA256SUMS$/, "text/plain; charset=utf-8"],
  [/^SHA256SUMS\.minisig$/, "text/plain; charset=utf-8"],
  [/^xtoolbox-(linux|macos)-(x86_64|aarch64)\.tar\.gz$/, "application/gzip"],
  [/^xtoolbox-(linux|macos)-(x86_64|aarch64)\.tar\.gz\.zsync$/, "application/octet-stream"],
  [/^xtool-[A-Za-z0-9._-]+\.AppImage\.zsync$/, "application/octet-stream"],
];

const ALLOWED_DESKTOP_FILES = [
  [/^xtoolbox-app-(linux|macos)-(x86_64|aarch64)\.tar\.gz$/, "application/gzip"],
  [/^SHA256SUMS$/, "text/plain; charset=utf-8", "xtoolbox-app-SHA256SUMS"],
  [/^SHA256SUMS\.minisig$/, "text/plain; charset=utf-8", "xtoolbox-app-SHA256SUMS.minisig"],
  [/^xtoolbox-app-SHA256SUMS(\.minisig)?$/, "text/plain; charset=utf-8"],
];

const BASE64_RECORD_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function assertRegularFile(filePath, label) {
  let stat;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    throw new Error(`Missing required ${label}: '${filePath}' (${err.message})`);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing non-regular or symlinked ${label}: '${filePath}'`);
  }
  return stat;
}

function assertRealDirectory(dirPath, label) {
  let stat;
  try {
    stat = fs.lstatSync(dirPath);
  } catch (err) {
    throw new Error(`Missing ${label} directory: '${dirPath}' (${err.message})`);
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`Refusing symlinked or non-directory ${label}: '${dirPath}'`);
  }
}

function assertNoAppleArtifactsRecursive(rootDir) {
  const stack = [{ dir: rootDir, depth: 0 }];
  let visitedEntries = 0;
  while (stack.length > 0) {
    const { dir: current, depth } = stack.pop();
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      visitedEntries += 1;
      if (visitedEntries > MAX_PUBLISH_DIR_ENTRIES) {
        throw new Error(
          `Publish directory '${rootDir}' exceeds ${MAX_PUBLISH_DIR_ENTRIES}-entry safety bound`,
        );
      }
      const full = path.join(current, entry.name);
      if (APPLE_ARTIFACT_RE.test(entry.name)) {
        throw new Error(
          `ADR-002 violation: refusing Apple artifact '${full}' in CDN publish directory`,
        );
      }
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing symlink inside publish directory: '${full}'`);
      }
      if (entry.isDirectory()) {
        const nextDepth = depth + 1;
        if (nextDepth > MAX_PUBLISH_DIR_DEPTH) {
          throw new Error(
            `Publish directory '${full}' exceeds ${MAX_PUBLISH_DIR_DEPTH}-level nesting safety bound`,
          );
        }
        stack.push({ dir: full, depth: nextDepth });
      }
    }
  }
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const buf = Buffer.allocUnsafe(65_536);
  const fd = fs.openSync(filePath, "r");
  try {
    let bytesRead = 0;
    while ((bytesRead = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function matchVersionFile(name) {
  for (const [pattern, contentType] of ALLOWED_VERSION_FILES) {
    if (pattern.test(name)) {
      return contentType;
    }
  }
  return null;
}

function matchDesktopFile(name) {
  for (const [pattern, contentType, remoteName] of ALLOWED_DESKTOP_FILES) {
    if (pattern.test(name)) {
      return { contentType, remoteName: remoteName ?? name };
    }
  }
  return null;
}

function decodeStrictBase64(line, label, sigPath) {
  if (!line || line.length % 4 !== 0 || !BASE64_RECORD_RE.test(line)) {
    throw new Error(`Desktop signature '${sigPath}' has malformed ${label} record`);
  }
  const decoded = Buffer.from(line, "base64");
  if (decoded.toString("base64") !== line) {
    throw new Error(`Desktop signature '${sigPath}' has non-canonical ${label} record`);
  }
  return decoded;
}

function assertDesktopSignatureVersion(sigPath, statSize, expectedVersion) {
  if (statSize === 0 || statSize > MINISIG_MAX_BYTES) {
    throw new Error(`Desktop signature '${sigPath}' size ${statSize} is out of bounds`);
  }
  const text = fs.readFileSync(sigPath, "utf8");
  const trimmed = text.replace(/\r?\n$/, "");
  const lines = trimmed.split(/\r?\n/);
  if (
    lines.length !== 4 ||
    !lines[0].startsWith("untrusted comment: ") ||
    !lines[2].startsWith("trusted comment: ")
  ) {
    throw new Error(`Desktop signature '${sigPath}' is missing trusted comment metadata`);
  }
  const sigBytes = decodeStrictBase64(lines[1], "signature", sigPath);
  if (sigBytes.length !== 74 || sigBytes[0] !== 0x45 || sigBytes[1] !== 0x44) {
    throw new Error(`Desktop signature '${sigPath}' has invalid minisign signature body`);
  }
  const globalSigBytes = decodeStrictBase64(lines[3], "global signature", sigPath);
  if (globalSigBytes.length !== 64) {
    throw new Error(`Desktop signature '${sigPath}' has invalid minisign global signature`);
  }
  const commentLine = lines[2];
  const expectedLine = `trusted comment: xtoolbox-app:${expectedVersion}`;
  if (commentLine !== expectedLine) {
    throw new Error(
      `Desktop signature '${sigPath}' metadata '${commentLine}' does not match release version '${expectedVersion}'`,
    );
  }
}

function validateVersion(version) {
  if (
    !version ||
    VALID_CHANNELS.has(version) ||
    version.includes("..") ||
    !VERSION_RE.test(version)
  ) {
    throw new Error(`Invalid release version '${version}'`);
  }
}

function validateInstallSh(installShPath) {
  const stat = assertRegularFile(installShPath, "install.sh");
  if (stat.size === 0 || stat.size > INSTALL_SH_MAX_BYTES) {
    throw new Error(
      `install.sh size ${stat.size} bytes is outside bounds (1..=${INSTALL_SH_MAX_BYTES})`,
    );
  }
  const head = fs.readFileSync(installShPath, "utf8").slice(0, 32);
  if (!head.startsWith("#!/bin/sh\n")) {
    throw new Error(`install.sh must begin with '#!/bin/sh': '${installShPath}'`);
  }
  return stat.size;
}

/**
 * Validates release inputs and builds an ordered upload + edge cache purge plan.
 */
export function buildPublishPlan({
  dir = "",
  desktopDir = "",
  channel = "",
  installShPath = "",
  installShOnly = false,
  bucket = "xtoolbox-releases",
  siteUrl = "https://xtoolbox.dev",
}) {
  if (!BUCKET_RE.test(bucket)) {
    throw new Error(`Invalid R2 bucket name '${bucket}'`);
  }
  const normalizedSiteUrl = String(siteUrl).trim().replace(/\/+$/, "");
  if (!/^https:\/\/[A-Za-z0-9.-]+$/.test(normalizedSiteUrl)) {
    throw new Error(`Invalid site URL '${siteUrl}' (expected https://<host>)`);
  }

  const uploads = [];
  const purgeUrls = [];

  if (installShOnly) {
    if (!installShPath) {
      throw new Error("--install-sh-only requires a path to install.sh");
    }
    const resolvedInstall = path.resolve(installShPath);
    const bytes = validateInstallSh(resolvedInstall);
    uploads.push({
      phase: "installer",
      key: "install.sh",
      localPath: resolvedInstall,
      contentType: "text/plain; charset=utf-8",
      cacheControl: INSTALLER_CC,
      bytes,
    });
    purgeUrls.push(`${normalizedSiteUrl}/install.sh`, `${normalizedSiteUrl}/releases/install.sh`);
    return {
      bucket,
      siteUrl: normalizedSiteUrl,
      channel: null,
      version: null,
      uploads,
      purgeUrls,
    };
  }

  if (!VALID_CHANNELS.has(channel)) {
    throw new Error(`Invalid --channel '${channel}' (expected 'stable' or 'nightly')`);
  }
  if (!dir) {
    throw new Error("--dir <release-out> is required");
  }
  const resolvedDir = path.resolve(dir);
  assertRealDirectory(resolvedDir, "release bundle");
  assertNoAppleArtifactsRecursive(resolvedDir);

  const manifestPath = path.join(resolvedDir, "manifest.json");
  const manifestSigPath = path.join(resolvedDir, "manifest.json.minisig");
  const sumsPath = path.join(resolvedDir, "SHA256SUMS");
  const sumsSigPath = path.join(resolvedDir, "SHA256SUMS.minisig");
  const latestPath = path.join(resolvedDir, channel, "latest");

  const manifestStat = assertRegularFile(manifestPath, "manifest.json");
  if (manifestStat.size > MANIFEST_MAX_BYTES) {
    throw new Error(`manifest.json exceeds ${MANIFEST_MAX_BYTES} bytes`);
  }
  const manifestSigStat = assertRegularFile(manifestSigPath, "manifest.json.minisig");
  assertRegularFile(sumsPath, "SHA256SUMS");
  assertRegularFile(sumsSigPath, "SHA256SUMS.minisig");
  const latestStat = assertRegularFile(latestPath, `${channel}/latest`);
  if (latestStat.size === 0 || latestStat.size > LATEST_MAX_BYTES) {
    throw new Error(`${channel}/latest size ${latestStat.size} is invalid`);
  }

  const version = fs.readFileSync(latestPath, "utf8").trim();
  validateVersion(version);

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (manifest?.channel !== channel) {
    throw new Error(
      `manifest.json channel '${manifest?.channel}' does not match --channel '${channel}'`,
    );
  }
  if (manifest?.xtoolbox?.version !== version) {
    throw new Error(
      `manifest.json xtoolbox.version '${manifest?.xtoolbox?.version}' does not match ${channel}/latest '${version}'`,
    );
  }

  // Validate top-level files strictly so unexpected/secret files never upload.
  const topEntries = fs
    .readdirSync(resolvedDir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  let tarballCount = 0;

  for (const entry of topEntries) {
    if (entry.isDirectory()) {
      if (entry.name !== channel) {
        throw new Error(`Unexpected directory '${entry.name}' in release bundle '${resolvedDir}'`);
      }
      const subEntries = fs.readdirSync(path.join(resolvedDir, entry.name));
      if (subEntries.length !== 1 || subEntries[0] !== "latest") {
        throw new Error(`Expected only '${channel}/latest' inside '${channel}/'`);
      }
      continue;
    }
    if (entry.name === "manifest.json" || entry.name === "manifest.json.minisig") {
      continue;
    }
    const contentType = matchVersionFile(entry.name);
    if (!contentType) {
      throw new Error(`Disallowed file '${entry.name}' in release bundle '${resolvedDir}'`);
    }
    const localPath = path.join(resolvedDir, entry.name);
    const stat = assertRegularFile(localPath, entry.name);
    if (/^xtoolbox-(linux|macos)-(x86_64|aarch64)\.tar\.gz$/.test(entry.name)) {
      tarballCount += 1;
    }
    uploads.push({
      phase: "immutable",
      key: `releases/${version}/${entry.name}`,
      localPath,
      contentType,
      cacheControl: IMMUTABLE_CC,
      bytes: stat.size,
      sha256: sha256File(localPath),
    });
  }

  if (tarballCount === 0) {
    throw new Error(`No xtoolbox-<os>-<arch>.tar.gz archives found in '${resolvedDir}'`);
  }

  if (desktopDir) {
    const resolvedDesktopDir = path.resolve(desktopDir);
    assertRealDirectory(resolvedDesktopDir, "desktop bundle");
    assertNoAppleArtifactsRecursive(resolvedDesktopDir);
    const desktopEntries = fs
      .readdirSync(resolvedDesktopDir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    let desktopTarballCount = 0;
    const seenDesktopKeys = new Set();
    for (const entry of desktopEntries) {
      if (!entry.isFile()) {
        throw new Error(`Unexpected non-file '${entry.name}' in desktop dir`);
      }
      const matched = matchDesktopFile(entry.name);
      if (!matched) {
        throw new Error(`Disallowed file '${entry.name}' in desktop dir '${resolvedDesktopDir}'`);
      }
      if (seenDesktopKeys.has(matched.remoteName)) {
        throw new Error(
          `Duplicate desktop remote target '${matched.remoteName}' in '${resolvedDesktopDir}'`,
        );
      }
      seenDesktopKeys.add(matched.remoteName);
      if (/\.tar\.gz$/.test(entry.name)) {
        desktopTarballCount += 1;
      }
      const localPath = path.join(resolvedDesktopDir, entry.name);
      const stat = assertRegularFile(localPath, entry.name);
      if (matched.remoteName === "xtoolbox-app-SHA256SUMS.minisig") {
        assertDesktopSignatureVersion(localPath, stat.size, version);
      }
      uploads.push({
        phase: "immutable",
        key: `releases/${version}/${matched.remoteName}`,
        localPath,
        contentType: matched.contentType,
        cacheControl: IMMUTABLE_CC,
        bytes: stat.size,
        sha256: sha256File(localPath),
      });
    }
    if (desktopTarballCount === 0) {
      throw new Error(`No desktop tarballs found in '${resolvedDesktopDir}'`);
    }
    if (!seenDesktopKeys.has("xtoolbox-app-SHA256SUMS")) {
      throw new Error(
        `Desktop directory '${resolvedDesktopDir}' is missing required xtoolbox-app-SHA256SUMS`,
      );
    }
    if (!seenDesktopKeys.has("xtoolbox-app-SHA256SUMS.minisig")) {
      throw new Error(
        `Desktop directory '${resolvedDesktopDir}' is missing required xtoolbox-app-SHA256SUMS.minisig`,
      );
    }
  }

  // Phase 2: Optional install.sh (after immutable release tarballs exist).
  if (installShPath) {
    const resolvedInstall = path.resolve(installShPath);
    const bytes = validateInstallSh(resolvedInstall);
    uploads.push({
      phase: "installer",
      key: "install.sh",
      localPath: resolvedInstall,
      contentType: "text/plain; charset=utf-8",
      cacheControl: INSTALLER_CC,
      bytes,
    });
    purgeUrls.push(`${normalizedSiteUrl}/install.sh`, `${normalizedSiteUrl}/releases/install.sh`);
  }

  // Phase 3: Mutable signed manifest pair (.minisig first, then manifest.json).
  uploads.push(
    {
      phase: "manifest",
      key: `manifests/${channel}/manifest.json.minisig`,
      localPath: manifestSigPath,
      contentType: "text/plain; charset=utf-8",
      cacheControl: MANIFEST_CC,
      bytes: manifestSigStat.size,
    },
    {
      phase: "manifest",
      key: `manifests/${channel}/manifest.json`,
      localPath: manifestPath,
      contentType: "application/json; charset=utf-8",
      cacheControl: MANIFEST_CC,
      bytes: manifestStat.size,
    },
  );

  // Phase 4: Mutable latest pointer LAST so install.sh never observes a 404.
  uploads.push({
    phase: "pointer",
    key: `releases/${channel}/latest`,
    localPath: latestPath,
    contentType: "text/plain; charset=utf-8",
    cacheControl: MANIFEST_CC,
    bytes: latestStat.size,
  });

  purgeUrls.push(
    `${normalizedSiteUrl}/manifests/${channel}/manifest.json`,
    `${normalizedSiteUrl}/manifests/${channel}/manifest.json.minisig`,
    `${normalizedSiteUrl}/releases/${channel}/latest`,
  );

  return {
    bucket,
    siteUrl: normalizedSiteUrl,
    channel,
    version,
    uploads,
    purgeUrls,
  };
}

function defaultExec(cmd, args, env) {
  const res = spawnSync(cmd, args, {
    env: { ...process.env, ...env },
    encoding: "utf8",
    shell: false,
  });
  if (res.error) {
    throw res.error;
  }
  if (res.status !== 0) {
    throw new Error(
      `Command '${cmd} ${args.join(" ")}' failed (exit ${res.status}): ${(res.stderr || res.stdout || "").trim()}`,
    );
  }
  return { stdout: res.stdout || "", stderr: res.stderr || "" };
}

/**
 * Executes a validated publish plan against Cloudflare R2 and purges mutable CDN URLs.
 */
function r2ObjectApiUrl(accountId, bucket, key) {
  const encodedKey = key
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  return `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/r2/buckets/${encodeURIComponent(bucket)}/objects/${encodedKey}`;
}

async function readBoundedResponseText(response, maxBytes) {
  if (!response.body) {
    const raw = await response.text();
    const rawBytes = Buffer.byteLength(raw, "utf8");
    return {
      text: rawBytes > maxBytes ? raw.slice(0, maxBytes) : raw,
      truncated: rawBytes > maxBytes,
    };
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
    const remaining = maxBytes - total;
    if (chunk.byteLength > remaining) {
      if (remaining > 0) {
        chunks.push(Buffer.from(chunk.subarray(0, remaining)));
      }
      await reader.cancel("response exceeded bound");
      truncated = true;
      break;
    }
    chunks.push(Buffer.from(chunk));
    total += chunk.byteLength;
  }
  return {
    text: Buffer.concat(chunks).toString("utf8"),
    truncated,
  };
}

async function hashBoundedResponseBody(response, expectedBytes, key) {
  if (expectedBytes > MAX_IMMUTABLE_VERIFY_BYTES) {
    throw new Error(
      `Immutable CDN object '${key}' size ${expectedBytes} exceeds ${MAX_IMMUTABLE_VERIFY_BYTES}-byte verification limit`,
    );
  }
  const hash = crypto.createHash("sha256");
  let totalBytes = 0;
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    totalBytes = bytes.byteLength;
    hash.update(bytes);
    return { totalBytes, sha256: hash.digest("hex") };
  }
  const reader = response.body.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
    totalBytes += chunk.byteLength;
    if (totalBytes > expectedBytes || totalBytes > MAX_IMMUTABLE_VERIFY_BYTES) {
      await reader.cancel("remote object exceeded expected size");
      throw new Error(
        `Refusing to overwrite immutable CDN object '${key}': existing body exceeds expected size ${expectedBytes}`,
      );
    }
    hash.update(chunk);
  }
  return { totalBytes, sha256: hash.digest("hex") };
}

async function inspectImmutableObject(bucket, item, { accountId, apiToken, fetchImpl }) {
  const objectUrl = r2ObjectApiUrl(accountId, bucket, item.key);
  const authHeaders = { authorization: `Bearer ${apiToken}` };
  const headRes = await fetchImpl(objectUrl, { method: "HEAD", headers: authHeaders });
  if (headRes.status === 404) {
    return { exists: false, identical: false };
  }
  if (headRes.status !== 200) {
    throw new Error(`R2 preflight HEAD failed for '${item.key}' (HTTP ${headRes.status})`);
  }
  const declaredLen = headRes.headers?.get?.("content-length");
  if (declaredLen !== null && declaredLen !== undefined) {
    const remoteBytes = Number(declaredLen);
    if (!Number.isInteger(remoteBytes) || remoteBytes < 0) {
      throw new Error(`R2 preflight HEAD returned invalid content-length '${declaredLen}' for '${item.key}'`);
    }
    if (remoteBytes !== item.bytes) {
      throw new Error(
        `Refusing to overwrite immutable CDN object '${item.key}': existing size ${remoteBytes} differs from local size ${item.bytes}`,
      );
    }
  }
  const getRes = await fetchImpl(objectUrl, { method: "GET", headers: authHeaders });
  if (getRes.status !== 200) {
    throw new Error(`R2 preflight GET failed for '${item.key}' (HTTP ${getRes.status})`);
  }
  const localSha256 = item.sha256 || sha256File(item.localPath);
  const { totalBytes, sha256: remoteSha256 } = await hashBoundedResponseBody(
    getRes,
    item.bytes,
    item.key,
  );
  if (totalBytes !== item.bytes) {
    throw new Error(
      `Refusing to overwrite immutable CDN object '${item.key}': existing size ${totalBytes} differs from local size ${item.bytes}`,
    );
  }
  if (remoteSha256 !== localSha256) {
    throw new Error(
      `Refusing to overwrite immutable CDN object '${item.key}': remote SHA-256 '${remoteSha256}' differs from local SHA-256 '${localSha256}'`,
    );
  }
  return { exists: true, identical: true };
}

export async function executePublishPlan(
  plan,
  {
    dryRun = false,
    skipPurge = false,
    env = process.env,
    execFn = defaultExec,
    fetchImpl = fetch,
  } = {},
) {
  if (dryRun) {
    return {
      ok: true,
      dry_run: true,
      bucket: plan.bucket,
      channel: plan.channel,
      version: plan.version,
      uploaded_keys: plan.uploads.map((u) => ({
        phase: u.phase,
        key: u.key,
        content_type: u.contentType,
        cache_control: u.cacheControl,
        bytes: u.bytes,
      })),
      purged_urls: skipPurge ? [] : plan.purgeUrls,
    };
  }

  const apiToken = String(env.CLOUDFLARE_API_TOKEN || "").trim();
  const accountId = String(env.CLOUDFLARE_ACCOUNT_ID || "").trim();
  const zoneId = String(env.CLOUDFLARE_ZONE_ID || "").trim();

  if (!apiToken) {
    throw new Error("CLOUDFLARE_API_TOKEN is required for live R2 publish");
  }
  if (!accountId) {
    throw new Error("CLOUDFLARE_ACCOUNT_ID is required for live R2 publish");
  }
  if (!skipPurge && !zoneId) {
    throw new Error("CLOUDFLARE_ZONE_ID is required to purge mutable CDN URLs (or pass --skip-purge)");
  }

  const skippedImmutableKeys = new Set();
  for (const item of plan.uploads) {
    if (item.phase !== "immutable") {
      continue;
    }
    const existing = await inspectImmutableObject(plan.bucket, item, {
      accountId,
      apiToken,
      fetchImpl,
    });
    if (existing.exists && existing.identical) {
      skippedImmutableKeys.add(item.key);
    }
  }

  const wranglerBin = String(env.WRANGLER_BIN || "").trim();
  const cmd = wranglerBin || "npx";

  for (const item of plan.uploads) {
    if (skippedImmutableKeys.has(item.key)) {
      continue;
    }
    const baseArgs = wranglerBin ? [] : ["--yes", "wrangler"];
    const args = [
      ...baseArgs,
      "r2",
      "object",
      "put",
      `${plan.bucket}/${item.key}`,
      "--file",
      item.localPath,
      "--remote",
      "--content-type",
      item.contentType,
      "--cache-control",
      item.cacheControl,
    ];
    execFn(cmd, args, {
      CLOUDFLARE_API_TOKEN: apiToken,
      CLOUDFLARE_ACCOUNT_ID: accountId,
    });
  }

  const purgedUrls = [];
  if (!skipPurge && plan.purgeUrls.length > 0) {
    const purgeEndpoint = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/purge_cache`;
    const response = await fetchImpl(purgeEndpoint, {
      method: "POST",
      headers: {
        authorization: `Bearer ${apiToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ files: plan.purgeUrls }),
    });
    const { text, truncated } = await readBoundedResponseText(response, MAX_PURGE_RESPONSE_BYTES);
    let parsed = null;
    if (!truncated) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }
    if (truncated || !response.ok || parsed?.success !== true) {
      const detail = truncated
        ? `response exceeded ${MAX_PURGE_RESPONSE_BYTES}-byte safety bound: ${text.slice(0, 200)}`
        : parsed?.errors
          ? JSON.stringify(parsed.errors)
          : text.slice(0, 200);
      throw new Error(`Cloudflare cache purge failed (HTTP ${response.status}): ${detail}`);
    }
    purgedUrls.push(...plan.purgeUrls);
  }

  return {
    ok: true,
    dry_run: false,
    bucket: plan.bucket,
    channel: plan.channel,
    version: plan.version,
    uploaded_keys: plan.uploads.map((u) => ({
      phase: u.phase,
      key: u.key,
      content_type: u.contentType,
      cache_control: u.cacheControl,
      bytes: u.bytes,
      skipped_identical: skippedImmutableKeys.has(u.key),
    })),
    purged_urls: purgedUrls,
  };
}

function parseCliArgs(argv) {
  const opts = {
    dir: "",
    desktopDir: "",
    channel: "",
    installShPath: "",
    installShOnly: false,
    bucket: "xtoolbox-releases",
    siteUrl: "https://xtoolbox.dev",
    dryRun: false,
    skipPurge: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length) {
        throw new Error(`${arg} requires a value`);
      }
      return argv[i];
    };
    switch (arg) {
      case "--dir":
        opts.dir = next();
        break;
      case "--desktop-dir":
        opts.desktopDir = next();
        break;
      case "--channel":
        opts.channel = next();
        break;
      case "--install-sh":
        opts.installShPath = next();
        break;
      case "--install-sh-only":
        opts.installShOnly = true;
        opts.installShPath = next();
        break;
      case "--bucket":
        opts.bucket = next();
        break;
      case "--site-url":
        opts.siteUrl = next();
        break;
      case "--dry-run":
        opts.dryRun = true;
        break;
      case "--skip-purge":
        opts.skipPurge = true;
        break;
      case "--json":
        opts.json = true;
        break;
      case "-h":
      case "--help":
        process.stdout.write(
          [
            "Usage: publish-r2.mjs --dir <release-out> --channel <stable|nightly> [options]",
            "       publish-r2.mjs --install-sh-only <path/to/install.sh> [options]",
            "",
            "Options:",
            "  --desktop-dir <dir>   Optional desktop archive directory to upload under releases/<ver>/",
            "  --install-sh <path>   Also publish install.sh and purge /install.sh + /releases/install.sh",
            "  --bucket <name>       R2 bucket name (default: xtoolbox-releases)",
            "  --site-url <url>      Public origin for cache purge (default: https://xtoolbox.dev)",
            "  --dry-run             Validate files and print the exact upload & purge plan",
            "  --skip-purge          Skip Cloudflare zone cache purge after uploading",
            "  --json                Emit structured JSON report to stdout",
            "",
          ].join("\n"),
        );
        process.exit(0);
        break;
      default:
        throw new Error(`Unknown argument '${arg}'`);
    }
  }
  return opts;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    const plan = buildPublishPlan(opts);
    const report = await executePublishPlan(plan, {
      dryRun: opts.dryRun,
      skipPurge: opts.skipPurge,
    });
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      const mode = report.dry_run ? "DRY RUN" : "PUBLISHED";
      process.stdout.write(
        `${mode}: ${report.uploaded_keys.length} object(s) to r2://${report.bucket} ` +
          `(purged ${report.purged_urls.length} URL(s))\n`,
      );
    }
  } catch (err) {
    process.stderr.write(`publish-r2 error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}
