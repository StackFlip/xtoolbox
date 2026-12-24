#!/usr/bin/env node

// Fail-closed, ordered Cloudflare R2 publisher for xtoolbox.dev releases.
//
// Upload ordering guarantees zero 404 or mismatched-signature windows for clients:
//   1. Immutable versioned release artifacts (releases/<version>/*) and
//      immutable manifest generation pair (manifests/<channel>/generations/<sha256>/manifest.json{.minisig})
//   2. Optional bootstrap installer (install.sh)
//   3. Atomic manifest generation pointer (manifests/<channel>/current.json)
//   4. Channel latest pointer (releases/<channel>/latest)
//   5. Cloudflare edge cache purge for mutable URLs only

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";

const VALID_CHANNELS = new Set(["stable", "nightly"]);
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const APPLE_ARTIFACT_RE = /\.(xip|dmg)$/i;
const CANONICAL_DESKTOP_DMGS = new Set([
  "xtoolbox-app-macos-x86_64.dmg",
  "xtoolbox-app-macos-aarch64.dmg",
]);
const PURGE_URLS_BATCH_MAX = 30;
const BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const ACCOUNT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
const INSTALL_SH_MAX_BYTES = 262_144;
const LATEST_MAX_BYTES = 1_024;
const MANIFEST_MAX_BYTES = 1_048_576;
const MAX_MANIFEST_POINTER_BYTES = 4_096;
const MINISIG_MAX_BYTES = 4_096;
const MAX_PUBLISH_DIR_DEPTH = 16;
const MAX_PUBLISH_DIR_ENTRIES = 1_024;
const MAX_PURGE_RESPONSE_BYTES = 65_536;
const MAX_ERROR_RESPONSE_BYTES = 16_384;
const MAX_IMMUTABLE_OBJECT_BYTES = 512 * 1024 * 1024;
const R2_OBJECT_TIMEOUT_MS = 120_000;
const PURGE_REQUEST_TIMEOUT_MS = 30_000;
const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const IMMUTABLE_CC = "public, max-age=31536000, immutable, no-transform";
const MANIFEST_CC = "public, max-age=60, must-revalidate, no-transform";
const INSTALLER_CC = "public, max-age=300, must-revalidate, no-transform";

const TARGET_RE = /^(linux|macos)-(x86_64|aarch64)$/;
const XTOOLBOX_TARBALL_RE = /^xtoolbox-(linux|macos)-(x86_64|aarch64)\.tar\.gz$/;
const XTOOLBOX_ZSYNC_RE = /^xtoolbox-(linux|macos)-(x86_64|aarch64)\.tar\.gz\.zsync$/;
const XTOOL_ZSYNC_RE = /^xtool-[A-Za-z0-9._-]+\.AppImage\.zsync$/;

const ALLOWED_VERSION_FILES = [
  [/^SHA256SUMS$/, "text/plain; charset=utf-8"],
  [/^SHA256SUMS\.minisig$/, "text/plain; charset=utf-8"],
  [XTOOLBOX_TARBALL_RE, "application/gzip"],
  [XTOOLBOX_ZSYNC_RE, "application/octet-stream"],
  [XTOOL_ZSYNC_RE, "application/octet-stream"],
];

function parseUrlBasename(rawUrl, label) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (err) {
    throw new Error(`Invalid ${label} URL '${rawUrl}' in manifest.json: ${err.message}`);
  }
  if (parsed.pathname.includes("..")) {
    throw new Error(`Unsafe traversal in ${label} URL '${rawUrl}' in manifest.json`);
  }
  const segments = parsed.pathname.split("/").filter(Boolean);
  const basename = segments[segments.length - 1] ?? "";
  if (!basename) {
    throw new Error(`Missing filename in ${label} URL '${rawUrl}' in manifest.json`);
  }
  return { pathname: parsed.pathname, basename };
}

function extractManifestReleaseFiles(manifest, version) {
  const rawAssets = manifest?.xtoolbox?.assets;
  if (rawAssets === null || typeof rawAssets !== "object" || Array.isArray(rawAssets)) {
    throw new Error("manifest.json xtoolbox.assets must be an object declaring release targets");
  }
  const entries = Object.entries(rawAssets);
  if (entries.length === 0) {
    throw new Error("manifest.json xtoolbox.assets must declare at least one release target");
  }
  const expectedTarballs = new Map();
  const expectedZsyncs = new Set();
  for (const [target, spec] of entries) {
    if (!TARGET_RE.test(target)) {
      throw new Error(`Unsupported release target '${target}' in manifest.json xtoolbox.assets`);
    }
    if (spec === null || typeof spec !== "object" || Array.isArray(spec)) {
      throw new Error(`Invalid asset spec for '${target}' in manifest.json xtoolbox.assets`);
    }
    const tarballName = `xtoolbox-${target}.tar.gz`;
    if (spec.url !== undefined) {
      if (typeof spec.url !== "string") {
        throw new Error(`Invalid url for '${target}' in manifest.json xtoolbox.assets`);
      }
      const { pathname, basename } = parseUrlBasename(spec.url, `xtoolbox.assets.${target}`);
      if (basename !== tarballName) {
        throw new Error(
          `manifest.json xtoolbox.assets.${target}.url filename '${basename}' does not match '${tarballName}'`,
        );
      }
      if (pathname.includes("/releases/") && !pathname.endsWith(`/releases/${version}/${tarballName}`)) {
        throw new Error(
          `manifest.json xtoolbox.assets.${target}.url path '${pathname}' does not match release version '${version}'`,
        );
      }
    }
    expectedTarballs.set(tarballName, spec);
    if (spec.zsync !== undefined && spec.zsync !== null) {
      if (typeof spec.zsync !== "string") {
        throw new Error(`Invalid zsync URL for '${target}' in manifest.json xtoolbox.assets`);
      }
      const zsyncName = `${tarballName}.zsync`;
      const { pathname, basename } = parseUrlBasename(
        spec.zsync,
        `xtoolbox.assets.${target}.zsync`,
      );
      if (basename !== zsyncName) {
        throw new Error(
          `manifest.json xtoolbox.assets.${target}.zsync filename '${basename}' does not match '${zsyncName}'`,
        );
      }
      if (pathname.includes("/releases/") && !pathname.endsWith(`/releases/${version}/${zsyncName}`)) {
        throw new Error(
          `manifest.json xtoolbox.assets.${target}.zsync path '${pathname}' does not match release version '${version}'`,
        );
      }
      expectedZsyncs.add(zsyncName);
    }
  }
  const expectedComponentZsyncs = new Set();
  if (manifest?.components && typeof manifest.components === "object" && !Array.isArray(manifest.components)) {
    for (const [compName, comp] of Object.entries(manifest.components)) {
      const compAssets = comp?.assets;
      if (compAssets && typeof compAssets === "object" && !Array.isArray(compAssets)) {
        for (const [compTarget, assetSpec] of Object.entries(compAssets)) {
          if (typeof assetSpec?.zsync === "string") {
            const { basename } = parseUrlBasename(
              assetSpec.zsync,
              `components.${compName}.assets.${compTarget}.zsync`,
            );
            if (XTOOL_ZSYNC_RE.test(basename)) {
              expectedComponentZsyncs.add(basename);
            }
          }
        }
      }
    }
  }
  return { expectedTarballs, expectedZsyncs, expectedComponentZsyncs };
}

const ALLOWED_DESKTOP_FILES = [
  [/^xtoolbox-app-(linux|macos)-(x86_64|aarch64)\.tar\.gz$/, "application/gzip"],
  [/^xtoolbox-app-linux-(x86_64|aarch64)\.AppImage$/, "application/vnd.appimage"],
  [/^xtoolbox-app-macos-(x86_64|aarch64)\.dmg$/, "application/x-apple-diskimage"],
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

function assertNoAppleArtifactsRecursive(rootDir, { allowCanonicalDesktopDmg = false } = {}) {
  const stack = [{ dir: rootDir, depth: 0 }];
  let visitedEntries = 0;
  while (stack.length > 0) {
    const { dir: current, depth } = stack.pop();
    const dir = fs.opendirSync(current);
    try {
      let entry;
      while ((entry = dir.readSync()) !== null) {
        visitedEntries += 1;
        if (visitedEntries > MAX_PUBLISH_DIR_ENTRIES) {
          throw new Error(
            `Publish directory '${rootDir}' exceeds ${MAX_PUBLISH_DIR_ENTRIES}-entry safety bound`,
          );
        }
        const full = path.join(current, entry.name);
        if (APPLE_ARTIFACT_RE.test(entry.name)) {
          const isAllowedCanonicalDmg =
            allowCanonicalDesktopDmg && depth === 0 && CANONICAL_DESKTOP_DMGS.has(entry.name);
          if (!isAllowedCanonicalDmg) {
            throw new Error(
              `ADR-002 violation: refusing Apple artifact '${full}' in CDN publish directory`,
            );
          }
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
    } finally {
      dir.closeSync();
    }
  }
}

function sha256File(filePath, maxBytes = MAX_IMMUTABLE_OBJECT_BYTES) {
  const hash = crypto.createHash("sha256");
  const buf = Buffer.allocUnsafe(65_536);
  const fd = fs.openSync(filePath, "r");
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`Refusing non-regular file for SHA-256: '${filePath}'`);
    }
    if (stat.size > maxBytes) {
      throw new Error(
        `File '${filePath}' size ${stat.size} exceeds ${maxBytes}-byte safety limit`,
      );
    }
    let bytesRead = 0;
    let totalBytes = 0;
    while ((bytesRead = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      totalBytes += bytesRead;
      if (totalBytes > maxBytes) {
        throw new Error(
          `File '${filePath}' size ${totalBytes} exceeds ${maxBytes}-byte safety limit`,
        );
      }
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

function buildManifestOnlyPlan({ dir, channel, bucket, normalizedSiteUrl }) {
  if (!VALID_CHANNELS.has(channel)) {
    throw new Error(`Invalid --channel '${channel}' (expected 'stable' or 'nightly')`);
  }
  if (!dir) {
    throw new Error("--dir <manifest-out> is required for --manifest-only");
  }
  const resolvedDir = path.resolve(dir);
  assertRealDirectory(resolvedDir, "manifest bundle");
  assertNoAppleArtifactsRecursive(resolvedDir);

  const manifestPath = path.join(resolvedDir, "manifest.json");
  const manifestSigPath = path.join(resolvedDir, "manifest.json.minisig");
  const manifestStat = assertRegularFile(manifestPath, "manifest.json");
  if (manifestStat.size === 0 || manifestStat.size > MANIFEST_MAX_BYTES) {
    throw new Error(`manifest.json size ${manifestStat.size} is invalid`);
  }
  const manifestSigStat = assertRegularFile(manifestSigPath, "manifest.json.minisig");
  if (manifestSigStat.size === 0 || manifestSigStat.size > MINISIG_MAX_BYTES) {
    throw new Error(`manifest.json.minisig size ${manifestSigStat.size} is invalid`);
  }

  let hasLatest = false;
  for (const entry of fs.readdirSync(resolvedDir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (entry.name !== channel) {
        throw new Error(`Unexpected directory '${entry.name}' in manifest-only bundle '${resolvedDir}'`);
      }
      const subEntries = fs.readdirSync(path.join(resolvedDir, entry.name));
      if (subEntries.length !== 1 || subEntries[0] !== "latest") {
        throw new Error(`Expected only '${channel}/latest' inside '${channel}/'`);
      }
      hasLatest = true;
      continue;
    }
    if (entry.name !== "manifest.json" && entry.name !== "manifest.json.minisig") {
      throw new Error(`Disallowed file '${entry.name}' in manifest-only bundle '${resolvedDir}'`);
    }
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (manifest?.channel !== channel) {
    throw new Error(
      `manifest.json channel '${manifest?.channel}' does not match --channel '${channel}'`,
    );
  }
  const version = manifest?.xtoolbox?.version;
  validateVersion(version);
  extractManifestReleaseFiles(manifest, version);

  if (hasLatest) {
    const latestPath = path.join(resolvedDir, channel, "latest");
    const latestStat = assertRegularFile(latestPath, `${channel}/latest`);
    if (latestStat.size === 0 || latestStat.size > LATEST_MAX_BYTES) {
      throw new Error(`${channel}/latest size ${latestStat.size} is invalid`);
    }
    const latestVersion = fs.readFileSync(latestPath, "utf8").trim();
    if (latestVersion !== version) {
      throw new Error(
        `manifest.json xtoolbox.version '${version}' does not match ${channel}/latest '${latestVersion}'`,
      );
    }
  }

  const manifestSha256 = sha256File(manifestPath, MANIFEST_MAX_BYTES);
  const manifestSigSha256 = sha256File(manifestSigPath, MINISIG_MAX_BYTES);
  const manifestGeneration = crypto
    .createHash("sha256")
    .update(`${channel}\n${version}\n${manifestSha256}\n${manifestSigSha256}\n`, "utf8")
    .digest("hex");
  const manifestGenKey = `manifests/${channel}/generations/${manifestGeneration}/manifest.json`;
  const manifestGenSigKey = `manifests/${channel}/generations/${manifestGeneration}/manifest.json.minisig`;
  const manifestPointerBody = `${JSON.stringify({
    schema: 1,
    channel,
    version,
    generation: manifestGeneration,
    manifest_key: manifestGenKey,
    signature_key: manifestGenSigKey,
  })}\n`;

  return {
    bucket,
    siteUrl: normalizedSiteUrl,
    channel,
    version,
    manifestGeneration,
    uploads: [
      {
        phase: "immutable",
        key: manifestGenSigKey,
        localPath: manifestSigPath,
        contentType: "text/plain; charset=utf-8",
        cacheControl: IMMUTABLE_CC,
        bytes: manifestSigStat.size,
        sha256: manifestSigSha256,
      },
      {
        phase: "immutable",
        key: manifestGenKey,
        localPath: manifestPath,
        contentType: "application/json; charset=utf-8",
        cacheControl: IMMUTABLE_CC,
        bytes: manifestStat.size,
        sha256: manifestSha256,
      },
      {
        phase: "manifest",
        key: `manifests/${channel}/current.json`,
        inlineBody: manifestPointerBody,
        contentType: "application/json; charset=utf-8",
        cacheControl: MANIFEST_CC,
        bytes: Buffer.byteLength(manifestPointerBody, "utf8"),
      },
    ],
    purgeUrls: [
      `${normalizedSiteUrl}/manifests/${channel}/manifest.json`,
      `${normalizedSiteUrl}/manifests/${channel}/manifest.json.minisig`,
    ],
  };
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
  manifestOnly = false,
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

  if (manifestOnly) {
    if (desktopDir || installShPath || installShOnly) {
      throw new Error("--manifest-only cannot be combined with --desktop-dir, --install-sh, or --install-sh-only");
    }
    return buildManifestOnlyPlan({ dir, channel, bucket, normalizedSiteUrl });
  }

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
      manifestGeneration: null,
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
  if (manifestStat.size === 0 || manifestStat.size > MANIFEST_MAX_BYTES) {
    throw new Error(`manifest.json size ${manifestStat.size} is invalid`);
  }
  const manifestSigStat = assertRegularFile(manifestSigPath, "manifest.json.minisig");
  if (manifestSigStat.size === 0 || manifestSigStat.size > MINISIG_MAX_BYTES) {
    throw new Error(`manifest.json.minisig size ${manifestSigStat.size} is invalid`);
  }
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

  const { expectedTarballs, expectedZsyncs, expectedComponentZsyncs } =
    extractManifestReleaseFiles(manifest, version);

  // Validate top-level files strictly against the signed manifest target set so unexpected, stale, or secret files never upload.
  const topEntries = fs
    .readdirSync(resolvedDir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  const seenTarballs = new Set();
  const seenZsyncs = new Set();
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
    if (XTOOLBOX_TARBALL_RE.test(entry.name)) {
      if (!expectedTarballs.has(entry.name)) {
        throw new Error(
          `Release archive '${entry.name}' in '${resolvedDir}' is not declared in manifest.json xtoolbox.assets`,
        );
      }
      seenTarballs.add(entry.name);
      tarballCount += 1;
    } else if (XTOOLBOX_ZSYNC_RE.test(entry.name)) {
      if (!expectedZsyncs.has(entry.name)) {
        throw new Error(
          `Release zsync sidecar '${entry.name}' in '${resolvedDir}' is not declared in manifest.json xtoolbox.assets`,
        );
      }
      seenZsyncs.add(entry.name);
    } else if (XTOOL_ZSYNC_RE.test(entry.name) && !expectedComponentZsyncs.has(entry.name)) {
      throw new Error(
        `Component zsync sidecar '${entry.name}' in '${resolvedDir}' is not declared in manifest.json components`,
      );
    }
    const localPath = path.join(resolvedDir, entry.name);
    const stat = assertRegularFile(localPath, entry.name);
    const key = `releases/${version}/${entry.name}`;
    if (stat.size > MAX_IMMUTABLE_OBJECT_BYTES) {
      throw new Error(
        `Immutable CDN object '${key}' size ${stat.size} exceeds ${MAX_IMMUTABLE_OBJECT_BYTES}-byte safety limit`,
      );
    }
    const digest = sha256File(localPath, MAX_IMMUTABLE_OBJECT_BYTES);
    const declaredSpec = expectedTarballs.get(entry.name);
    if (declaredSpec) {
      if (
        declaredSpec.bytes !== undefined &&
        (typeof declaredSpec.bytes !== "number" ||
          !Number.isInteger(declaredSpec.bytes) ||
          stat.size !== declaredSpec.bytes)
      ) {
        throw new Error(
          `Release archive '${entry.name}' size ${stat.size} does not match manifest.json bytes ${declaredSpec.bytes}`,
        );
      }
      if (
        declaredSpec.sha256 !== undefined &&
        (typeof declaredSpec.sha256 !== "string" || digest !== declaredSpec.sha256)
      ) {
        throw new Error(
          `Release archive '${entry.name}' SHA-256 does not match manifest.json`,
        );
      }
    }
    uploads.push({
      phase: "immutable",
      key,
      localPath,
      contentType,
      cacheControl: IMMUTABLE_CC,
      bytes: stat.size,
      sha256: digest,
    });
  }

  for (const requiredTarball of expectedTarballs.keys()) {
    if (!seenTarballs.has(requiredTarball)) {
      throw new Error(
        `Missing declared release archive '${requiredTarball}' in '${resolvedDir}'`,
      );
    }
  }
  for (const requiredZsync of expectedZsyncs) {
    if (!seenZsyncs.has(requiredZsync)) {
      throw new Error(
        `Missing declared release zsync sidecar '${requiredZsync}' in '${resolvedDir}'`,
      );
    }
  }

  if (tarballCount === 0) {
    throw new Error(`No xtoolbox-<os>-<arch>.tar.gz archives found in '${resolvedDir}'`);
  }

  const desktopRemoteNames = [];
  if (desktopDir) {
    const resolvedDesktopDir = path.resolve(desktopDir);
    assertRealDirectory(resolvedDesktopDir, "desktop bundle");
    assertNoAppleArtifactsRecursive(resolvedDesktopDir, { allowCanonicalDesktopDmg: true });
    const desktopEntries = fs
      .readdirSync(resolvedDesktopDir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    let desktopArtifactCount = 0;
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
      if (/\.(tar\.gz|AppImage|dmg)$/.test(entry.name)) {
        desktopArtifactCount += 1;
      }
      const localPath = path.join(resolvedDesktopDir, entry.name);
      const stat = assertRegularFile(localPath, entry.name);
      const key = `releases/${version}/${matched.remoteName}`;
      if (stat.size > MAX_IMMUTABLE_OBJECT_BYTES) {
        throw new Error(
          `Immutable CDN object '${key}' size ${stat.size} exceeds ${MAX_IMMUTABLE_OBJECT_BYTES}-byte safety limit`,
        );
      }
      if (matched.remoteName === "xtoolbox-app-SHA256SUMS.minisig") {
        assertDesktopSignatureVersion(localPath, stat.size, version);
      }
      desktopRemoteNames.push(matched.remoteName);
      uploads.push({
        phase: "immutable",
        key,
        localPath,
        contentType: matched.contentType,
        cacheControl: IMMUTABLE_CC,
        bytes: stat.size,
        sha256: sha256File(localPath, MAX_IMMUTABLE_OBJECT_BYTES),
      });
    }
    if (desktopArtifactCount === 0) {
      throw new Error(`No desktop tarballs or installers found in '${resolvedDesktopDir}'`);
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

  // Phase 1b: Immutable manifest + signature generation objects (always precede current.json switch).
  const manifestSha256 = sha256File(manifestPath, MANIFEST_MAX_BYTES);
  const manifestSigSha256 = sha256File(manifestSigPath, MINISIG_MAX_BYTES);
  const manifestGeneration = crypto
    .createHash("sha256")
    .update(`${channel}\n${version}\n${manifestSha256}\n${manifestSigSha256}\n`, "utf8")
    .digest("hex");
  const manifestGenKey = `manifests/${channel}/generations/${manifestGeneration}/manifest.json`;
  const manifestGenSigKey = `manifests/${channel}/generations/${manifestGeneration}/manifest.json.minisig`;
  uploads.push(
    {
      phase: "immutable",
      key: manifestGenSigKey,
      localPath: manifestSigPath,
      contentType: "text/plain; charset=utf-8",
      cacheControl: IMMUTABLE_CC,
      bytes: manifestSigStat.size,
      sha256: manifestSigSha256,
    },
    {
      phase: "immutable",
      key: manifestGenKey,
      localPath: manifestPath,
      contentType: "application/json; charset=utf-8",
      cacheControl: IMMUTABLE_CC,
      bytes: manifestStat.size,
      sha256: manifestSha256,
    },
  );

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

  // Phase 3: Atomic single-object switch for the signed manifest + signature pair.
  const manifestPointerBody = `${JSON.stringify({
    schema: 1,
    channel,
    version,
    generation: manifestGeneration,
    manifest_key: manifestGenKey,
    signature_key: manifestGenSigKey,
  })}\n`;
  uploads.push({
    phase: "manifest",
    key: `manifests/${channel}/current.json`,
    inlineBody: manifestPointerBody,
    contentType: "application/json; charset=utf-8",
    cacheControl: MANIFEST_CC,
    bytes: Buffer.byteLength(manifestPointerBody, "utf8"),
  });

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

  if (desktopRemoteNames.length > 0) {
    const desktopLatestBody = `${version}\n`;
    uploads.push({
      phase: "pointer",
      key: `releases/${channel}/desktop-latest`,
      inlineBody: desktopLatestBody,
      contentType: "text/plain; charset=utf-8",
      cacheControl: MANIFEST_CC,
      bytes: Buffer.byteLength(desktopLatestBody, "utf8"),
    });
    purgeUrls.push(`${normalizedSiteUrl}/releases/${channel}/desktop-latest`);
    for (const remoteName of desktopRemoteNames) {
      purgeUrls.push(
        `${normalizedSiteUrl}/releases/latest/${remoteName}`,
        `${normalizedSiteUrl}/releases/${channel}/latest/${remoteName}`,
      );
    }
  }

  return {
    bucket,
    siteUrl: normalizedSiteUrl,
    channel,
    version,
    manifestGeneration,
    uploads,
    purgeUrls,
  };
}

function defaultExec(cmd, args, env) {
  const res = spawnSync(cmd, args, {
    env: { ...process.env, ...env },
    encoding: "utf8",
    shell: false,
    timeout: R2_OBJECT_TIMEOUT_MS,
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

function awsUriEncodeSegment(segment) {
  return encodeURIComponent(segment).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function r2S3ObjectTarget(accountId, bucket, key) {
  if (!ACCOUNT_ID_RE.test(accountId)) {
    throw new Error(`Invalid Cloudflare account ID '${accountId}'`);
  }
  if (!BUCKET_RE.test(bucket)) {
    throw new Error(`Invalid R2 bucket name '${bucket}'`);
  }
  const cleanKey = String(key || "").replace(/^\/+/, "");
  if (!cleanKey || cleanKey.split("/").some((seg) => !seg || seg === "." || seg === "..")) {
    throw new Error(`Unsafe R2 object key '${key}'`);
  }
  const encodedKey = cleanKey.split("/").map(awsUriEncodeSegment).join("/");
  const host = `${accountId}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${awsUriEncodeSegment(bucket)}/${encodedKey}`;
  return {
    host,
    canonicalUri,
    url: `https://${host}${canonicalUri}`,
  };
}

function formatAmzDate(now) {
  const date = now instanceof Date ? now : new Date(now);
  if (Number.isNaN(date.getTime())) {
    throw new Error("Invalid timestamp for R2 SigV4 signing");
  }
  const iso = date.toISOString();
  const amzDate = `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}T${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}Z`;
  return { amzDate, dateStamp: amzDate.slice(0, 8) };
}

function hmacSha256(key, data) {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

/**
 * Signs an S3-compatible Cloudflare R2 object request with AWS Signature Version 4.
 */
export function signR2S3Request({
  method,
  accountId,
  bucket,
  key,
  headers = {},
  payloadSha256,
  accessKeyId,
  secretAccessKey,
  now = new Date(),
}) {
  const target = r2S3ObjectTarget(accountId, bucket, key);
  const { amzDate, dateStamp } = formatAmzDate(now);
  const normalized = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined || rawValue === null) {
      continue;
    }
    const lowerKey = rawKey.toLowerCase().trim();
    const cleanValue = String(rawValue).trim().replace(/\s+/g, " ");
    if (lowerKey && cleanValue !== "") {
      normalized[lowerKey] = cleanValue;
    }
  }
  normalized.host = target.host;
  normalized["x-amz-content-sha256"] = payloadSha256;
  normalized["x-amz-date"] = amzDate;

  const sortedNames = Object.keys(normalized).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalHeaders = sortedNames.map((name) => `${name}:${normalized[name]}\n`).join("");
  const signedHeaders = sortedNames.join(";");
  const canonicalRequest = [
    String(method).toUpperCase(),
    target.canonicalUri,
    "",
    canonicalHeaders,
    signedHeaders,
    payloadSha256,
  ].join("\n");

  const canonicalRequestHash = crypto.createHash("sha256").update(canonicalRequest, "utf8").digest("hex");
  const credentialScope = `${dateStamp}/auto/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    canonicalRequestHash,
  ].join("\n");
  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, "auto");
  const kService = hmacSha256(kRegion, "s3");
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = hmacSha256(kSigning, stringToSign).toString("hex");
  const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return {
    url: target.url,
    headers: {
      ...normalized,
      authorization,
    },
  };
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
  if (expectedBytes > MAX_IMMUTABLE_OBJECT_BYTES) {
    throw new Error(
      `Immutable CDN object '${key}' size ${expectedBytes} exceeds ${MAX_IMMUTABLE_OBJECT_BYTES}-byte safety limit`,
    );
  }
  const hash = crypto.createHash("sha256");
  let totalBytes = 0;
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    totalBytes = bytes.byteLength;
    if (totalBytes > expectedBytes || totalBytes > MAX_IMMUTABLE_OBJECT_BYTES) {
      throw new Error(
        `Refusing to overwrite immutable CDN object '${key}': existing body exceeds expected size ${expectedBytes}`,
      );
    }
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
    if (totalBytes > expectedBytes || totalBytes > MAX_IMMUTABLE_OBJECT_BYTES) {
      await reader.cancel("remote object exceeded expected size");
      throw new Error(
        `Refusing to overwrite immutable CDN object '${key}': existing body exceeds expected size ${expectedBytes}`,
      );
    }
    hash.update(chunk);
  }
  return { totalBytes, sha256: hash.digest("hex") };
}

async function publishImmutableObject(
  bucket,
  item,
  { accountId, r2AccessKeyId, r2SecretAccessKey, fetchImpl },
) {
  if (
    !Number.isInteger(item.bytes) ||
    item.bytes < 0 ||
    item.bytes > MAX_IMMUTABLE_OBJECT_BYTES
  ) {
    throw new Error(
      `Immutable CDN object '${item.key}' size ${item.bytes} exceeds ${MAX_IMMUTABLE_OBJECT_BYTES}-byte safety limit`,
    );
  }
  const localStat = assertRegularFile(item.localPath, item.key);
  if (localStat.size > MAX_IMMUTABLE_OBJECT_BYTES) {
    throw new Error(
      `Immutable CDN object '${item.key}' size ${localStat.size} exceeds ${MAX_IMMUTABLE_OBJECT_BYTES}-byte safety limit`,
    );
  }
  if (localStat.size !== item.bytes) {
    throw new Error(
      `Immutable CDN object '${item.key}' local size ${localStat.size} changed since planning (${item.bytes})`,
    );
  }
  const localSha256 =
    typeof item.sha256 === "string" && /^[0-9a-f]{64}$/.test(item.sha256)
      ? item.sha256
      : sha256File(item.localPath, MAX_IMMUTABLE_OBJECT_BYTES);

  const putReq = signR2S3Request({
    method: "PUT",
    accountId,
    bucket,
    key: item.key,
    headers: {
      "cache-control": item.cacheControl,
      "content-length": String(item.bytes),
      "content-type": item.contentType,
      "if-none-match": "*",
    },
    payloadSha256: localSha256,
    accessKeyId: r2AccessKeyId,
    secretAccessKey: r2SecretAccessKey,
  });

  const fileStream = fs.createReadStream(item.localPath);
  let putRes;
  try {
    putRes = await fetchImpl(putReq.url, {
      method: "PUT",
      headers: putReq.headers,
      body: Readable.toWeb(fileStream),
      duplex: "half",
      signal: AbortSignal.timeout(R2_OBJECT_TIMEOUT_MS),
    });
  } finally {
    fileStream.destroy();
  }

  if (putRes.status === 200 || putRes.status === 201 || putRes.status === 204) {
    await putRes.body?.cancel?.().catch(() => {});
    return { created: true, identical: false };
  }

  if (putRes.status !== 412) {
    const errBody = await readBoundedResponseText(putRes, MAX_ERROR_RESPONSE_BYTES);
    throw new Error(
      `R2 conditional PUT failed for '${item.key}' (HTTP ${putRes.status}): ${errBody.text.slice(0, 200)}`,
    );
  }

  await putRes.body?.cancel?.().catch(() => {});

  const getReq = signR2S3Request({
    method: "GET",
    accountId,
    bucket,
    key: item.key,
    payloadSha256: EMPTY_SHA256,
    accessKeyId: r2AccessKeyId,
    secretAccessKey: r2SecretAccessKey,
  });
  const getRes = await fetchImpl(getReq.url, {
    method: "GET",
    headers: getReq.headers,
    signal: AbortSignal.timeout(R2_OBJECT_TIMEOUT_MS),
  });
  if (getRes.status !== 200) {
    const errBody = await readBoundedResponseText(getRes, MAX_ERROR_RESPONSE_BYTES);
    throw new Error(
      `R2 conflict verification GET failed for '${item.key}' (HTTP ${getRes.status}): ${errBody.text.slice(0, 200)}`,
    );
  }

  const declaredLen = getRes.headers?.get?.("content-length");
  if (declaredLen !== null && declaredLen !== undefined) {
    const trimmedLen = String(declaredLen).trim();
    const remoteBytes = /^\d+$/.test(trimmedLen) ? Number(trimmedLen) : Number.NaN;
    if (!Number.isSafeInteger(remoteBytes) || remoteBytes < 0) {
      await getRes.body?.cancel?.().catch(() => {});
      throw new Error(
        `R2 conflict verification GET returned invalid content-length '${declaredLen}' for '${item.key}'`,
      );
    }
    if (remoteBytes !== item.bytes) {
      await getRes.body?.cancel?.().catch(() => {});
      throw new Error(
        `Refusing to overwrite immutable CDN object '${item.key}': existing size ${remoteBytes} differs from local size ${item.bytes}`,
      );
    }
  }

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
  return { created: false, identical: true };
}

/**
 * Executes a validated publish plan against Cloudflare R2 and purges mutable CDN URLs.
 */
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
      manifest_generation: plan.manifestGeneration ?? null,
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
  const r2AccessKeyId = String(env.R2_ACCESS_KEY_ID || "").trim();
  const r2SecretAccessKey = String(env.R2_SECRET_ACCESS_KEY || "").trim();

  if (!apiToken) {
    throw new Error("CLOUDFLARE_API_TOKEN is required for live R2 publish");
  }
  if (!accountId) {
    throw new Error("CLOUDFLARE_ACCOUNT_ID is required for live R2 publish");
  }
  if (!ACCOUNT_ID_RE.test(accountId)) {
    throw new Error(`Invalid CLOUDFLARE_ACCOUNT_ID '${accountId}'`);
  }
  const hasImmutableUploads = plan.uploads.some((u) => u.phase === "immutable");
  if (hasImmutableUploads) {
    if (!r2AccessKeyId) {
      throw new Error("R2_ACCESS_KEY_ID is required for live immutable R2 publish");
    }
    if (!r2SecretAccessKey) {
      throw new Error("R2_SECRET_ACCESS_KEY is required for live immutable R2 publish");
    }
  }
  if (!skipPurge && !zoneId) {
    throw new Error("CLOUDFLARE_ZONE_ID is required to purge mutable CDN URLs (or pass --skip-purge)");
  }

  const skippedImmutableKeys = new Set();
  for (const item of plan.uploads) {
    if (item.phase !== "immutable") {
      continue;
    }
    const outcome = await publishImmutableObject(plan.bucket, item, {
      accountId,
      r2AccessKeyId,
      r2SecretAccessKey,
      fetchImpl,
    });
    if (outcome.identical) {
      skippedImmutableKeys.add(item.key);
    }
  }

  const wranglerBin = String(env.WRANGLER_BIN || "").trim();
  const cmd = wranglerBin || "npx";

  for (const item of plan.uploads) {
    if (item.phase === "immutable") {
      continue;
    }
    const uploadMutableFile = (filePath) => {
      const baseArgs = wranglerBin ? [] : ["--yes", "wrangler"];
      const args = [
        ...baseArgs,
        "r2",
        "object",
        "put",
        `${plan.bucket}/${item.key}`,
        "--file",
        filePath,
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
    };
    if (typeof item.inlineBody === "string") {
      if (Buffer.byteLength(item.inlineBody, "utf8") > MAX_MANIFEST_POINTER_BYTES) {
        throw new Error(
          `Manifest generation pointer '${item.key}' exceeds ${MAX_MANIFEST_POINTER_BYTES}-byte safety limit`,
        );
      }
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "xtoolbox-r2-pointer-"));
      try {
        const tempFile = path.join(tempDir, path.basename(item.key));
        fs.writeFileSync(tempFile, item.inlineBody, { encoding: "utf8", mode: 0o600 });
        uploadMutableFile(tempFile);
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    } else {
      uploadMutableFile(item.localPath);
    }
  }

  const purgedUrls = [];
  if (!skipPurge && plan.purgeUrls.length > 0) {
    const purgeEndpoint = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/purge_cache`;
    for (let offset = 0; offset < plan.purgeUrls.length; offset += PURGE_URLS_BATCH_MAX) {
      const batch = plan.purgeUrls.slice(offset, offset + PURGE_URLS_BATCH_MAX);
      const response = await fetchImpl(purgeEndpoint, {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ files: batch }),
        signal: AbortSignal.timeout(PURGE_REQUEST_TIMEOUT_MS),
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
      purgedUrls.push(...batch);
    }
  }

  return {
    ok: true,
    dry_run: false,
    bucket: plan.bucket,
    channel: plan.channel,
    version: plan.version,
    manifest_generation: plan.manifestGeneration ?? null,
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
    manifestOnly: false,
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
      case "--manifest-only":
        opts.manifestOnly = true;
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
            "       publish-r2.mjs --manifest-only --dir <manifest-out> --channel <stable|nightly> [options]",
            "       publish-r2.mjs --install-sh-only <path/to/install.sh> [options]",
            "",
            "Options:",
            "  --manifest-only       Publish only the signed manifest generation pair and current.json pointer",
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
