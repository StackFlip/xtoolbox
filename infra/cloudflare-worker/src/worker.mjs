// Cloudflare Worker serving xtoolbox.dev distribution endpoints from R2
// (/install.sh, /releases/*, /manifests/*) and reverse-proxying cookieless
// EU PostHog analytics (/e/*) alongside Cloudflare Pages docs.
//
// Invariants enforced:
// - ADR-002: Fail-closed 403 on any .xip or non-canonical .dmg path before querying R2
//   (only canonical xtoolbox-app-macos-{x86_64,aarch64}.dmg installers under /releases/ are permitted).
// - Strong quoted ETag, Accept-Ranges: bytes, exact 206 Partial Content with
//   Content-Range, 412 on If-Match mismatch, 416 on unsatisfiable Range,
//   and Cache-Control: no-transform (required by NativeRangeDownloader/.zsync).
// - Mutable files (install.sh, manifests/*, releases/<channel>/latest, releases/latest/*)
//   use short TTLs; immutable versioned release assets use 1-year immutable TTLs.

export const MAX_PATH_LEN = 256;
export const MAX_PROXY_BODY_BYTES = 2 * 1024 * 1024;
export const MAX_MANIFEST_POINTER_BYTES = 4_096;
export const MAX_LATEST_POINTER_BYTES = 1_024;
export const DEFAULT_POSTHOG_HOST = "eu.i.posthog.com";
export const DEFAULT_POSTHOG_ASSETS_HOST = "eu-assets.i.posthog.com";

const CHANNELS = new Set(["stable", "nightly"]);
const GENERATION_HEX_RE = /^[0-9a-f]{64}$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const SEMVER_V_PREFIX_RE = /^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const APPLE_ARTIFACT_RE = /\.(xip|dmg)$/i;
const CANONICAL_DESKTOP_DMGS = new Set([
  "xtoolbox-app-macos-x86_64.dmg",
  "xtoolbox-app-macos-aarch64.dmg",
]);

const RELEASE_FILE_CONTENT_TYPES = [
  [/^SHA256SUMS$/, "text/plain; charset=utf-8"],
  [/^SHA256SUMS\.minisig$/, "text/plain; charset=utf-8"],
  [/^xtoolbox-(linux|macos)-(x86_64|aarch64)\.tar\.gz$/, "application/gzip"],
  [/^xtoolbox-(linux|macos)-(x86_64|aarch64)\.tar\.gz\.zsync$/, "application/octet-stream"],
  [/^xtoolbox-app-(linux|macos)-(x86_64|aarch64)\.tar\.gz$/, "application/gzip"],
  [/^xtoolbox-app-linux-(x86_64|aarch64)\.AppImage$/, "application/vnd.appimage"],
  [/^xtoolbox-app-macos-(x86_64|aarch64)\.dmg$/, "application/x-apple-diskimage"],
  [/^xtoolbox-app-SHA256SUMS(\.minisig)?$/, "text/plain; charset=utf-8"],
  [/^xtool-[A-Za-z0-9._-]+\.AppImage\.zsync$/, "application/octet-stream"],
];

const IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable, no-transform";
const MANIFEST_CACHE_CONTROL = "public, max-age=60, must-revalidate, no-transform";
const INSTALLER_CACHE_CONTROL = "public, max-age=300, must-revalidate, no-transform";

const PROXY_FORWARDED_HEADERS = [
  "accept",
  "accept-encoding",
  "accept-language",
  "content-encoding",
  "content-type",
  "origin",
  "referer",
  "user-agent",
];

function errorResponse(status, message, extraHeaders = {}) {
  return new Response(`${message}\n`, {
    status,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extraHeaders,
    },
  });
}

function hasUnsafePathChars(raw) {
  if (!raw || raw.length > MAX_PATH_LEN) {
    return true;
  }
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || raw[i] === "\\") {
      return true;
    }
  }
  return false;
}

function extractRawPathname(rawUrl) {
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd === -1) {
    return null;
  }
  const pathStart = rawUrl.indexOf("/", schemeEnd + 3);
  if (pathStart === -1) {
    return "/";
  }
  let pathEnd = rawUrl.length;
  const queryIdx = rawUrl.indexOf("?", pathStart);
  const hashIdx = rawUrl.indexOf("#", pathStart);
  if (queryIdx !== -1 && queryIdx < pathEnd) {
    pathEnd = queryIdx;
  }
  if (hashIdx !== -1 && hashIdx < pathEnd) {
    pathEnd = hashIdx;
  }
  return rawUrl.slice(pathStart, pathEnd);
}

function decodeAndValidatePath(rawUrl, parsedPathname) {
  const rawPathname = extractRawPathname(rawUrl) ?? parsedPathname;
  if (hasUnsafePathChars(rawPathname) || !rawPathname.startsWith("/")) {
    return { error: errorResponse(400, "invalid path") };
  }
  if (/%2f|%5c/i.test(rawPathname)) {
    return { error: errorResponse(400, "encoded path separator forbidden") };
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return { error: errorResponse(400, "malformed percent encoding") };
  }
  if (hasUnsafePathChars(decoded) || !decoded.startsWith("/")) {
    return { error: errorResponse(400, "invalid decoded path") };
  }
  const trimmed = decoded.slice(1);
  if (trimmed.length === 0) {
    return { pathname: decoded, segments: [] };
  }
  const segments = trimmed.split("/");
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    // Allow trailing slash only on PostHog proxy routes (/e/.../).
    if (seg === "" && !(segments[0] === "e" && i === segments.length - 1)) {
      return { error: errorResponse(400, "empty path segment") };
    }
    if (seg === "." || seg === "..") {
      return { error: errorResponse(400, "path traversal forbidden") };
    }
    if (APPLE_ARTIFACT_RE.test(seg)) {
      const isCanonicalDesktopDmgPath =
        CANONICAL_DESKTOP_DMGS.has(seg) &&
        segments[0] === "releases" &&
        i === segments.length - 1 &&
        (segments.length === 3 ||
          (segments.length === 4 && CHANNELS.has(segments[1]) && segments[2] === "latest"));
      if (!isCanonicalDesktopDmgPath) {
        return { error: errorResponse(403, "apple artifacts are never hosted on xtoolbox.dev") };
      }
    }
  }
  return { pathname: decoded, segments };
}

function releaseContentType(filename) {
  for (const [pattern, contentType] of RELEASE_FILE_CONTENT_TYPES) {
    if (pattern.test(filename)) {
      return contentType;
    }
  }
  return null;
}

/**
 * Resolves a validated pathname into an R2 route, PostHog proxy route, or null (404).
 */
export function resolveRoute(pathname, segments) {
  if (segments.length === 0) {
    return null;
  }
  if (segments[0] === "e") {
    const upstreamPath = pathname.slice(2) || "/";
    return { kind: "posthog", upstreamPath };
  }
  if (segments.length === 1 && segments[0] === "install.sh") {
    return {
      kind: "r2",
      key: "install.sh",
      contentType: "text/plain; charset=utf-8",
      cacheControl: INSTALLER_CACHE_CONTROL,
    };
  }
  if (segments[0] === "manifests" && segments.length === 3) {
    const [, channel, filename] = segments;
    if (!CHANNELS.has(channel)) {
      return null;
    }
    if (filename === "manifest.json") {
      return {
        kind: "r2",
        key: `manifests/${channel}/manifest.json`,
        manifestChannel: channel,
        manifestRole: "manifest",
        contentType: "application/json; charset=utf-8",
        cacheControl: MANIFEST_CACHE_CONTROL,
      };
    }
    if (filename === "manifest.json.minisig") {
      return {
        kind: "r2",
        key: `manifests/${channel}/manifest.json.minisig`,
        manifestChannel: channel,
        manifestRole: "signature",
        contentType: "text/plain; charset=utf-8",
        cacheControl: MANIFEST_CACHE_CONTROL,
      };
    }
    return null;
  }
  if (segments[0] === "releases") {
    if (segments.length === 2 && segments[1] === "install.sh") {
      return {
        kind: "r2",
        key: "install.sh",
        contentType: "text/plain; charset=utf-8",
        cacheControl: INSTALLER_CACHE_CONTROL,
      };
    }
    if (segments.length === 3 && CHANNELS.has(segments[1]) && segments[2] === "latest") {
      return {
        kind: "r2",
        key: `releases/${segments[1]}/latest`,
        contentType: "text/plain; charset=utf-8",
        cacheControl: MANIFEST_CACHE_CONTROL,
      };
    }
    if (segments.length === 3 && segments[1] === "latest") {
      const filename = segments[2];
      const contentType = releaseContentType(filename);
      if (!contentType) {
        return null;
      }
      return {
        kind: "r2",
        latestPointerCandidates: filename.startsWith("xtoolbox-app-")
          ? [
              "releases/stable/desktop-latest",
              "releases/nightly/desktop-latest",
              "releases/stable/latest",
              "releases/nightly/latest",
            ]
          : ["releases/stable/latest", "releases/nightly/latest"],
        latestFilename: filename,
        contentType,
        cacheControl: MANIFEST_CACHE_CONTROL,
      };
    }
    if (segments.length === 4 && CHANNELS.has(segments[1]) && segments[2] === "latest") {
      const [, channel, , filename] = segments;
      const contentType = releaseContentType(filename);
      if (!contentType) {
        return null;
      }
      return {
        kind: "r2",
        latestPointerCandidates: filename.startsWith("xtoolbox-app-")
          ? [`releases/${channel}/desktop-latest`, `releases/${channel}/latest`]
          : [`releases/${channel}/latest`],
        latestFilename: filename,
        contentType,
        cacheControl: MANIFEST_CACHE_CONTROL,
      };
    }
    if (segments.length === 3) {
      const [, rawVersion, filename] = segments;
      if (CHANNELS.has(rawVersion) || rawVersion === "latest") {
        return null;
      }
      const version = SEMVER_V_PREFIX_RE.test(rawVersion) ? rawVersion.slice(1) : rawVersion;
      if (!VERSION_RE.test(version) || version.includes("..")) {
        return null;
      }
      const contentType = releaseContentType(filename);
      if (!contentType) {
        return null;
      }
      return {
        kind: "r2",
        key: `releases/${version}/${filename}`,
        contentType,
        cacheControl: IMMUTABLE_CACHE_CONTROL,
      };
    }
  }
  return null;
}

export function formatStrongEtag(object) {
  if (
    typeof object.httpEtag === "string" &&
    object.httpEtag.startsWith('"') &&
    object.httpEtag.endsWith('"') &&
    object.httpEtag.length >= 2
  ) {
    return object.httpEtag;
  }
  if (typeof object.etag === "string" && object.etag.length > 0) {
    const clean = object.etag.replace(/^W\//, "").replace(/^"+|"+$/g, "");
    return `"${clean}"`;
  }
  return null;
}

function splitEtagList(headerValue) {
  return headerValue
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

export function matchesIfMatch(headerValue, strongEtag) {
  if (!strongEtag) {
    return false;
  }
  for (const candidate of splitEtagList(headerValue)) {
    if (candidate === "*") {
      return true;
    }
    // RFC 9110 §13.1.1: If-Match uses strong comparison (weak ETags never match).
    if (!candidate.startsWith("W/") && candidate === strongEtag) {
      return true;
    }
  }
  return false;
}

export function matchesIfNoneMatch(headerValue, strongEtag) {
  if (!strongEtag) {
    return false;
  }
  for (const candidate of splitEtagList(headerValue)) {
    if (candidate === "*") {
      return true;
    }
    const normalized = candidate.startsWith("W/") ? candidate.slice(2) : candidate;
    if (normalized === strongEtag) {
      return true;
    }
  }
  return false;
}

/**
 * Parses a single RFC 9110 byte range header against `totalSize`.
 * Returns:
 * - `{ kind: "ok", start, end }` (inclusive bounds)
 * - `{ kind: "unsatisfiable" }` (caller must return 416)
 * - `{ kind: "ignore" }` (multi-range or invalid syntax -> serve 200)
 */
export function parseSingleByteRange(headerValue, totalSize) {
  if (typeof headerValue !== "string") {
    return { kind: "ignore" };
  }
  const trimmed = headerValue.trim();
  if (!/^bytes=/i.test(trimmed)) {
    return { kind: "ignore" };
  }
  const spec = trimmed.slice(6).trim();
  if (!spec || spec.includes(",")) {
    return { kind: "ignore" };
  }
  const dashIdx = spec.indexOf("-");
  if (dashIdx === -1) {
    return { kind: "ignore" };
  }
  const rawStart = spec.slice(0, dashIdx).trim();
  const rawEnd = spec.slice(dashIdx + 1).trim();

  if (rawStart === "") {
    if (!/^\d+$/.test(rawEnd)) {
      return { kind: "ignore" };
    }
    const suffix = Number(rawEnd);
    if (!Number.isSafeInteger(suffix) || suffix <= 0 || totalSize === 0) {
      return { kind: "unsatisfiable" };
    }
    const start = Math.max(0, totalSize - suffix);
    return { kind: "ok", start, end: totalSize - 1 };
  }

  if (!/^\d+$/.test(rawStart)) {
    return { kind: "ignore" };
  }
  const start = Number(rawStart);
  if (!Number.isSafeInteger(start) || start < 0) {
    return { kind: "ignore" };
  }

  if (rawEnd === "") {
    if (totalSize === 0 || start >= totalSize) {
      return { kind: "unsatisfiable" };
    }
    return { kind: "ok", start, end: totalSize - 1 };
  }

  if (!/^\d+$/.test(rawEnd)) {
    return { kind: "ignore" };
  }
  const end = Number(rawEnd);
  if (!Number.isSafeInteger(end) || end < start) {
    return { kind: "ignore" };
  }
  if (totalSize === 0 || start >= totalSize) {
    return { kind: "unsatisfiable" };
  }
  return { kind: "ok", start, end: Math.min(end, totalSize - 1) };
}

function buildObjectHeaders(route, size, strongEtag, extra = {}) {
  const headers = new Headers({
    "content-type": route.contentType,
    "content-length": String(size),
    "accept-ranges": "bytes",
    "cache-control": route.cacheControl,
    "x-content-type-options": "nosniff",
    ...extra,
  });
  if (strongEtag) {
    headers.set("etag", strongEtag);
  }
  return headers;
}

function evaluateConditionals(request, strongEtag, cacheControl, extraHeaders = {}) {
  const ifMatch = request.headers.get("if-match");
  if (ifMatch !== null && !matchesIfMatch(ifMatch, strongEtag)) {
    const extra = strongEtag ? { etag: strongEtag, ...extraHeaders } : extraHeaders;
    return errorResponse(412, "precondition failed", extra);
  }
  const ifNoneMatch = request.headers.get("if-none-match");
  if (ifNoneMatch !== null && matchesIfNoneMatch(ifNoneMatch, strongEtag)) {
    const headers = new Headers({
      "cache-control": cacheControl,
      "x-content-type-options": "nosniff",
      ...extraHeaders,
    });
    if (strongEtag) {
      headers.set("etag", strongEtag);
    }
    return new Response(null, { status: 304, headers });
  }
  return null;
}

async function resolveActiveManifestKey(bucket, route, url) {
  if (!route.manifestChannel) {
    return { key: route.key, cacheControl: route.cacheControl, generation: null };
  }
  const requestedGens = url.searchParams.getAll("generation");
  if (requestedGens.length > 1) {
    return { error: errorResponse(400, "duplicate manifest generation") };
  }
  if (requestedGens.length === 1) {
    const requestedGen = requestedGens[0];
    if (!GENERATION_HEX_RE.test(requestedGen)) {
      return { error: errorResponse(400, "invalid manifest generation") };
    }
    const filename =
      route.manifestRole === "manifest" ? "manifest.json" : "manifest.json.minisig";
    return {
      key: `manifests/${route.manifestChannel}/generations/${requestedGen}/${filename}`,
      cacheControl: IMMUTABLE_CACHE_CONTROL,
      generation: requestedGen,
    };
  }
  const pointerKey = `manifests/${route.manifestChannel}/current.json`;
  const pointerObj = await bucket.get(pointerKey);
  if (!pointerObj) {
    return { key: route.key, cacheControl: route.cacheControl, generation: null };
  }
  if (
    (typeof pointerObj.size === "number" && pointerObj.size > MAX_MANIFEST_POINTER_BYTES) ||
    !("body" in pointerObj) ||
    pointerObj.body === null
  ) {
    await pointerObj.body?.cancel?.().catch(() => {});
    return { error: errorResponse(500, "invalid manifest generation pointer") };
  }
  const read = await readBoundedStream(pointerObj.body, MAX_MANIFEST_POINTER_BYTES);
  if (read.tooLarge) {
    return { error: errorResponse(500, "invalid manifest generation pointer") };
  }
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder().decode(read.buffer));
  } catch {
    return { error: errorResponse(500, "invalid manifest generation pointer") };
  }
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    parsed.schema !== 1 ||
    parsed.channel !== route.manifestChannel ||
    typeof parsed.version !== "string" ||
    !VERSION_RE.test(parsed.version) ||
    parsed.version.includes("..") ||
    typeof parsed.generation !== "string" ||
    !GENERATION_HEX_RE.test(parsed.generation)
  ) {
    return { error: errorResponse(500, "invalid manifest generation pointer") };
  }
  const expectedManifestKey = `manifests/${route.manifestChannel}/generations/${parsed.generation}/manifest.json`;
  const expectedSigKey = `manifests/${route.manifestChannel}/generations/${parsed.generation}/manifest.json.minisig`;
  if (parsed.manifest_key !== expectedManifestKey || parsed.signature_key !== expectedSigKey) {
    return { error: errorResponse(500, "invalid manifest generation pointer") };
  }
  return {
    key: route.manifestRole === "manifest" ? expectedManifestKey : expectedSigKey,
    cacheControl: route.cacheControl,
    generation: parsed.generation,
  };
}

async function resolveLatestReleaseKey(bucket, route) {
  for (const pointerKey of route.latestPointerCandidates) {
    const pointerObj = await bucket.get(pointerKey);
    if (!pointerObj) {
      continue;
    }
    if (
      (typeof pointerObj.size === "number" && pointerObj.size > MAX_LATEST_POINTER_BYTES) ||
      !("body" in pointerObj) ||
      pointerObj.body === null
    ) {
      await pointerObj.body?.cancel?.().catch(() => {});
      return { error: errorResponse(500, "invalid latest version pointer") };
    }
    const read = await readBoundedStream(pointerObj.body, MAX_LATEST_POINTER_BYTES);
    if (read.tooLarge) {
      return { error: errorResponse(500, "invalid latest version pointer") };
    }
    const version = new TextDecoder().decode(read.buffer).trim();
    if (
      !version ||
      CHANNELS.has(version) ||
      version === "latest" ||
      version.includes("..") ||
      !VERSION_RE.test(version)
    ) {
      return { error: errorResponse(500, "invalid latest version pointer") };
    }
    return {
      key: `releases/${version}/${route.latestFilename}`,
      cacheControl: route.cacheControl,
      generation: null,
      releaseVersion: version,
    };
  }
  return { error: errorResponse(404, "not found") };
}

async function resolveObjectKey(bucket, route, url) {
  if (route.manifestChannel) {
    return resolveActiveManifestKey(bucket, route, url);
  }
  if (route.latestPointerCandidates) {
    return resolveLatestReleaseKey(bucket, route);
  }
  return { key: route.key, cacheControl: route.cacheControl, generation: null, releaseVersion: null };
}

async function handleR2Request(request, env, route, url) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return errorResponse(405, "method not allowed", { allow: "GET, HEAD" });
  }
  const bucket = env?.RELEASES_BUCKET;
  if (!bucket) {
    return errorResponse(500, "R2 bucket binding RELEASES_BUCKET is missing");
  }
  const resolvedKey = await resolveObjectKey(bucket, route, url);
  if (resolvedKey.error) {
    return resolvedKey.error;
  }
  const objectKey = resolvedKey.key;
  const effectiveRoute = { ...route, cacheControl: resolvedKey.cacheControl };
  const genExtra = {};
  if (resolvedKey.generation) {
    genExtra["x-manifest-generation"] = resolvedKey.generation;
  }
  if (resolvedKey.releaseVersion) {
    genExtra["x-release-version"] = resolvedKey.releaseVersion;
  }

  const rangeHeader = request.headers.get("range");
  const ifMatchHeader = request.headers.get("if-match");
  const hasConditionals =
    ifMatchHeader !== null || request.headers.has("if-none-match");
  let expectedHeadEtag = null;

  if (request.method === "HEAD" || rangeHeader !== null || hasConditionals) {
    const head = await bucket.head(objectKey);
    if (!head) {
      return errorResponse(404, "not found");
    }
    if (typeof head.etag === "string" && head.etag.length > 0) {
      expectedHeadEtag = head.etag;
    }
    const strongEtag = formatStrongEtag(head);
    const conditionalResponse = evaluateConditionals(
      request,
      strongEtag,
      effectiveRoute.cacheControl,
      genExtra,
    );
    if (conditionalResponse) {
      return conditionalResponse;
    }
    if (request.method === "HEAD") {
      return new Response(null, {
        status: 200,
        headers: buildObjectHeaders(effectiveRoute, head.size, strongEtag, genExtra),
      });
    }

    if (rangeHeader !== null) {
      const ifRange = request.headers.get("if-range");
      const rangeAllowed =
        ifRange === null || (strongEtag !== null && ifRange.trim() === strongEtag);
      if (rangeAllowed) {
        const parsed = parseSingleByteRange(rangeHeader, head.size);
        if (parsed.kind === "unsatisfiable") {
          const extra = {
            "content-range": `bytes */${head.size}`,
            "accept-ranges": "bytes",
            ...genExtra,
          };
          if (strongEtag) {
            extra.etag = strongEtag;
          }
          return errorResponse(416, "range not satisfiable", extra);
        }
        if (parsed.kind === "ok") {
          const length = parsed.end - parsed.start + 1;
          const getOptions = {
            range: { offset: parsed.start, length },
          };
          if (expectedHeadEtag !== null) {
            getOptions.onlyIf = { etagMatches: expectedHeadEtag };
          }
          const obj = await bucket.get(objectKey, getOptions);
          if (!obj) {
            return errorResponse(404, "not found");
          }
          if (!("body" in obj) || obj.body === null) {
            return errorResponse(412, "precondition failed", genExtra);
          }
          const objEtag = formatStrongEtag(obj) ?? strongEtag;
          return new Response(obj.body, {
            status: 206,
            headers: buildObjectHeaders(effectiveRoute, length, objEtag, {
              "content-range": `bytes ${parsed.start}-${parsed.end}/${head.size}`,
              ...genExtra,
            }),
          });
        }
      }
    }
  }

  const fullGetOptions = {};
  if (ifMatchHeader !== null && ifMatchHeader.trim() !== "*" && expectedHeadEtag !== null) {
    fullGetOptions.onlyIf = { etagMatches: expectedHeadEtag };
  }
  const obj = await bucket.get(objectKey, fullGetOptions);
  if (!obj) {
    return errorResponse(404, "not found");
  }
  if (!("body" in obj) || obj.body === null) {
    return errorResponse(412, "precondition failed", genExtra);
  }
  const strongEtag = formatStrongEtag(obj);
  if (hasConditionals) {
    const conditionalResponse = evaluateConditionals(
      request,
      strongEtag,
      effectiveRoute.cacheControl,
      genExtra,
    );
    if (conditionalResponse) {
      await obj.body.cancel();
      return conditionalResponse;
    }
  }
  return new Response(obj.body, {
    status: 200,
    headers: buildObjectHeaders(effectiveRoute, obj.size, strongEtag, genExtra),
  });
}

async function readBoundedStream(stream, maxBytes) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
      if (bytes.byteLength === 0) {
        continue;
      }
      total += bytes.byteLength;
      if (total > maxBytes) {
        await reader.cancel("payload too large").catch(() => {});
        return { tooLarge: true };
      }
      chunks.push(bytes);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { tooLarge: false, buffer: out.buffer };
}

async function readBoundedBody(request, maxBytes) {
  const declaredLen = request.headers.get("content-length");
  if (declaredLen !== null) {
    const parsedLen = Number(declaredLen);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { tooLarge: true };
    }
  }
  if (!request.body) {
    return { tooLarge: false, buffer: new ArrayBuffer(0) };
  }
  return readBoundedStream(request.body, maxBytes);
}

async function handlePosthogProxy(request, env, route, url, fetchImpl) {
  if (!["GET", "POST", "HEAD", "OPTIONS"].includes(request.method)) {
    return errorResponse(405, "method not allowed", { allow: "GET, POST, HEAD, OPTIONS" });
  }
  const isStatic = route.upstreamPath.startsWith("/static/");
  const targetHost = isStatic
    ? env?.POSTHOG_ASSETS_HOST || DEFAULT_POSTHOG_ASSETS_HOST
    : env?.POSTHOG_HOST || DEFAULT_POSTHOG_HOST;

  const targetUrl = `https://${targetHost}${route.upstreamPath}${url.search}`;
  const headers = new Headers();
  for (const name of PROXY_FORWARDED_HEADERS) {
    const val = request.headers.get(name);
    if (val !== null) {
      headers.set(name, val);
    }
  }
  headers.set("host", targetHost);
  const clientIp = request.headers.get("cf-connecting-ip");
  if (clientIp) {
    headers.set("x-forwarded-for", clientIp);
  }

  let body = null;
  if (request.method === "POST") {
    const read = await readBoundedBody(request, MAX_PROXY_BODY_BYTES);
    if (read.tooLarge) {
      return errorResponse(413, "payload too large");
    }
    body = read.buffer;
  }

  let upstream;
  try {
    upstream = await fetchImpl(targetUrl, {
      method: request.method,
      headers,
      body,
      redirect: "follow",
    });
  } catch {
    return errorResponse(502, "upstream analytics unavailable");
  }

  const responseHeaders = new Headers(upstream.headers);
  responseHeaders.delete("set-cookie");
  responseHeaders.set("x-content-type-options", "nosniff");
  if (!isStatic) {
    responseHeaders.set("cache-control", "no-store");
  }
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

/**
 * Main testable request handler with injectable `fetchImpl` for offline tests.
 */
export async function handleRequest(request, env, { fetchImpl = fetch } = {}) {
  const url = new URL(request.url);
  const validated = decodeAndValidatePath(request.url, url.pathname);
  if (validated.error) {
    return validated.error;
  }
  const route = resolveRoute(validated.pathname, validated.segments);
  if (!route) {
    return errorResponse(404, "not found");
  }
  if (route.kind === "posthog") {
    return handlePosthogProxy(request, env, route, url, fetchImpl);
  }
  return handleR2Request(request, env, route, url);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
