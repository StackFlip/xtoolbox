#!/usr/bin/env node

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

export const SUPPORTED_TARGETS = Object.freeze([
  "linux-x86_64",
  "linux-aarch64",
  "macos-x86_64",
  "macos-aarch64",
]);

const VALID_CHANNELS = new Set(["stable", "nightly"]);
const VALID_ENGINES = new Set(["auto", "podman", "docker"]);
const VALID_RUNTIME_ARCHS = new Set(["auto", "universal", "arm64", "x86_64"]);
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const SHELL_META_RE = /[\0\r\n$`|;&><()"'\\]/;
const DEFAULT_RELEASE_BASE_URL = "https://xtoolbox.dev/releases";

/**
 * Resolves a Node `(platform, arch)` pair or explicit target key into one of
 * the 4 supported `xtoolbox` release targets.
 */
export function resolveTarget({
  platform = process.platform,
  arch = process.arch,
  targetOverride = "",
} = {}) {
  if (targetOverride) {
    switch (targetOverride) {
      case "linux-x86_64":
        return { platform: "linux-x86_64", os: "linux", arch: "x86_64", isMacos: false };
      case "linux-aarch64":
        return { platform: "linux-aarch64", os: "linux", arch: "aarch64", isMacos: false };
      case "macos-x86_64":
        return { platform: "macos-x86_64", os: "macos", arch: "x86_64", isMacos: true };
      case "macos-aarch64":
        return { platform: "macos-aarch64", os: "macos", arch: "aarch64", isMacos: true };
      default:
        throw new Error(`Unsupported target platform override '${targetOverride}'`);
    }
  }

  const osMap = { linux: "linux", darwin: "macos" };
  const archMap = { x64: "x86_64", x86_64: "x86_64", arm64: "aarch64", aarch64: "aarch64" };
  const mappedOs = osMap[platform];
  const mappedArch = archMap[arch];
  if (!mappedOs || !mappedArch) {
    throw new Error(`Unsupported runner host platform '${platform}/${arch}' for setup-xsim`);
  }
  const key = `${mappedOs}-${mappedArch}`;
  if (!SUPPORTED_TARGETS.includes(key)) {
    throw new Error(`Unsupported target platform '${key}'`);
  }
  return {
    platform: key,
    os: mappedOs,
    arch: mappedArch,
    isMacos: mappedOs === "macos",
  };
}

export function parseStrictBool(raw, fieldName, defaultValue) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return defaultValue;
  }
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === "true") {
    return true;
  }
  if (normalized === "false") {
    return false;
  }
  throw new Error(`Invalid boolean for '${fieldName}': expected 'true' or 'false', got '${raw}'`);
}

function validateToken(raw, fieldName, allowEmpty = false) {
  const value = String(raw ?? "").trim();
  if (!value) {
    if (allowEmpty) {
      return "";
    }
    throw new Error(`'${fieldName}' must not be empty`);
  }
  if (value.includes("..") || SHELL_META_RE.test(value) || !VERSION_RE.test(value)) {
    throw new Error(`Unsafe or invalid '${fieldName}' value: '${value}'`);
  }
  return value;
}

function validatePathInput(raw, fieldName) {
  const value = String(raw ?? "").trim();
  if (!value) {
    return "";
  }
  if (value.includes("\0") || /[\r\n]/.test(value)) {
    throw new Error(`Invalid control characters in '${fieldName}'`);
  }
  const normalizedSegments = value.split(/[/\\]+/);
  if (normalizedSegments.includes("..")) {
    throw new Error(`Path traversal ('..') is forbidden in '${fieldName}': '${value}'`);
  }
  return value;
}

/**
 * Validates all action inputs and enforces read-only DMG + zero-Xcode.xip invariants.
 */
export function validateInputs(rawInputs = {}, env = process.env, target = resolveTarget()) {
  const readOnlyDmg = parseStrictBool(rawInputs.readOnlyDmg ?? env.INPUT_READ_ONLY_DMG, "read-only-dmg", true);
  if (!readOnlyDmg) {
    throw new Error(
      "read-only-dmg=false is refused: setup-xsim never unpacks 45 GB simulator DMGs; keep read-only-dmg=true"
    );
  }

  const noXcodeTouch = parseStrictBool(
    rawInputs.noXcodeTouch ?? env.INPUT_NO_XCODE_TOUCH,
    "no-xcode-touch",
    true
  );
  if (!noXcodeTouch) {
    throw new Error(
      "no-xcode-touch=false is refused: setup-xsim requires zero Xcode.xip and zero interactive Apple ID input"
    );
  }

  const version = validateToken(rawInputs.version ?? env.INPUT_VERSION ?? "latest", "version");
  const channel = String(rawInputs.channel ?? env.INPUT_CHANNEL ?? "stable").trim().toLowerCase();
  if (!VALID_CHANNELS.has(channel)) {
    throw new Error(`Invalid channel '${channel}' (expected 'stable' or 'nightly')`);
  }

  const rawEngine = String(rawInputs.engine ?? env.INPUT_ENGINE ?? "auto").trim().toLowerCase();
  if (!VALID_ENGINES.has(rawEngine)) {
    throw new Error(`Invalid engine '${rawEngine}' (expected 'auto', 'podman', or 'docker')`);
  }
  let resolvedEngine;
  if (target.isMacos) {
    if (rawEngine !== "auto") {
      throw new Error(
        `Linux container engine '${rawEngine}' is unsupported on ${target.platform} passthrough (use engine: auto)`
      );
    }
    resolvedEngine = "macos-passthrough";
  } else {
    resolvedEngine = rawEngine === "auto" ? "podman" : rawEngine;
  }

  const iosRuntime = validateToken(rawInputs.iosRuntime ?? env.INPUT_IOS_RUNTIME ?? "", "ios-runtime", true);
  const rawRuntimeArch = String(rawInputs.runtimeArch ?? env.INPUT_RUNTIME_ARCH ?? "auto")
    .trim()
    .toLowerCase();
  if (!VALID_RUNTIME_ARCHS.has(rawRuntimeArch)) {
    throw new Error(
      `Invalid runtime-arch '${rawRuntimeArch}' (expected 'auto', 'universal', 'arm64', or 'x86_64')`
    );
  }
  const runtimeArch =
    rawRuntimeArch === "auto" ? (target.arch === "aarch64" ? "arm64" : "universal") : rawRuntimeArch;

  const runtimeDmgPath = validatePathInput(rawInputs.runtimeDmgPath ?? env.INPUT_RUNTIME_DMG_PATH, "runtime-dmg-path");
  if (runtimeDmgPath) {
    const lower = runtimeDmgPath.toLowerCase();
    if (lower.endsWith(".xip")) {
      throw new Error(
        `Refusing Xcode.xip in runtime-dmg-path ('${runtimeDmgPath}'): zero-Xcode.xip mode accepts only simulator runtime .dmg files`
      );
    }
    if (!lower.endsWith(".dmg")) {
      throw new Error(`runtime-dmg-path must point to a .dmg file, got '${runtimeDmgPath}'`);
    }
  }

  const rawHome = validatePathInput(rawInputs.xtoolboxHome ?? env.INPUT_XTOOLBOX_HOME, "xtoolbox-home");
  const baseTemp = validatePathInput(env.RUNNER_TEMP || os.tmpdir(), "RUNNER_TEMP") || os.tmpdir();
  const xtoolboxHome = rawHome ? path.resolve(rawHome) : path.resolve(baseTemp, "xtoolbox-home");
  const cacheRuntimes = parseStrictBool(
    rawInputs.cacheRuntimes ?? env.INPUT_CACHE_RUNTIMES,
    "cache-runtimes",
    true
  );
  const dryRun = parseStrictBool(rawInputs.dryRun ?? env.INPUT_DRY_RUN, "dry-run", false);

  const releaseBaseUrl = String(env.XTOOLBOX_RELEASE_BASE_URL || DEFAULT_RELEASE_BASE_URL).trim();
  if (!/^https:\/\//i.test(releaseBaseUrl) && !/^http:\/\/(127\.0\.0\.1|localhost):/i.test(releaseBaseUrl)) {
    throw new Error(`Disallowed XTOOLBOX_RELEASE_BASE_URL '${releaseBaseUrl}' (must use https://)`);
  }

  return {
    version,
    channel,
    engine: resolvedEngine,
    iosRuntime,
    runtimeArch,
    runtimeDmgPath: runtimeDmgPath ? path.resolve(runtimeDmgPath) : "",
    readOnlyDmg: true,
    noXcodeTouch: true,
    xtoolboxHome,
    cacheRuntimes,
    dryRun,
    releaseBaseUrl: releaseBaseUrl.replace(/\/+$/, ""),
    target,
  };
}

/**
 * Builds a deterministic, side-effect-free setup plan across all 4 targets.
 */
export function buildSetupPlan(cfg) {
  const dataDir = path.join(cfg.xtoolboxHome, "data");
  const cacheDir = path.join(cfg.xtoolboxHome, "cache");
  const configDir = path.join(cfg.xtoolboxHome, "config");
  const stateDir = path.join(cfg.xtoolboxHome, "state");
  const binDir = path.join(dataDir, "bin");
  const blobsDir = path.join(dataDir, "apple", "blobs", "sha256");
  const runtimesDir = path.join(dataDir, "runtimes");
  const xtoolboxPath = path.join(binDir, "xtoolbox");
  const simctlPath = cfg.target.isMacos ? "/usr/bin/xcrun" : path.join(binDir, "simctl");
  const runtimePath = cfg.iosRuntime ? path.join(runtimesDir, "ios", cfg.iosRuntime) : "";

  const envVars = {
    CI: "true",
    XTOOLBOX_NO_UPDATE_CHECK: "1",
    XTOOLBOX_HOME: cfg.xtoolboxHome,
    XTOOLBOX_CHANNEL: cfg.channel,
    XTOOLBOX_VERSION: cfg.version,
    XTOOLBOX_RELEASE_BASE_URL: cfg.releaseBaseUrl,
  };
  if (!cfg.target.isMacos) {
    envVars.XSIM_APPLE_STORE = path.join(dataDir, "apple");
    envVars.XSIM_RUNTIMES_DIR = runtimesDir;
    envVars.XSIM_STATE_DIR = path.join(stateDir, "xsim");
    envVars.XSIM_CONFIG_DIR = path.join(configDir, "xsim");
    envVars.XSIM_ENGINE = cfg.engine;
  }

  const steps = [
    {
      id: "bootstrap-xtoolbox",
      cmd: "sh",
      args: [
        "-c",
        "curl -fsSL \"${XTOOLBOX_RELEASE_BASE_URL}/install.sh\" | sh",
      ],
      note: "Install verified xtoolbox binary into XTOOLBOX_HOME (skip if already present)",
    },
  ];

  if (cfg.target.isMacos) {
    steps.push({
      id: "verify-macos-passthrough",
      cmd: "/usr/bin/xcrun",
      args: ["simctl", "list", "devices", "--json"],
      note: "macOS passthrough uses native xcrun simctl without Linux OCI containers",
    });
  } else {
    steps.push(
      {
        id: "setup-engine",
        cmd: xtoolboxPath,
        args: ["setup", "--engine", cfg.engine, "--json"],
      },
      {
        id: "enable-simctl-shim",
        cmd: xtoolboxPath,
        args: ["env", "on", "--json"],
      },
      {
        id: "install-xsim",
        cmd: xtoolboxPath,
        args: ["install", "xsim", "--json"],
      }
    );

    if (cfg.runtimeDmgPath) {
      steps.push(
        {
          id: "import-readonly-dmg",
          cmd: xtoolboxPath,
          args: ["apple", "import", cfg.runtimeDmgPath, "--copy", "--yes", "--json"],
          note: "Store DMG read-only in DATA/apple/blobs/sha256 without unpacking 45 GB DMG",
        },
        {
          id: "stage-runtime-ref",
          cmd: xtoolboxPath,
          args: ["apple", "stage-runtime", "<SHA256>", cfg.iosRuntime || "staged", "--json"],
        }
      );
    } else if (cfg.iosRuntime) {
      steps.push(
        {
          id: "download-mobileasset-runtime",
          cmd: xtoolboxPath,
          args: [
            "apple",
            "download",
            cfg.iosRuntime,
            "--kind",
            "simulator",
            "--arch",
            cfg.runtimeArch,
            "--json",
          ],
          note: "Unauthenticated Pallas/MobileAsset CDN download (zero Apple ID / zero Xcode.xip)",
        },
        {
          id: "stage-runtime-ref",
          cmd: xtoolboxPath,
          args: ["apple", "stage-runtime", "<SHA256>", cfg.iosRuntime, "--json"],
        }
      );
    }

    steps.push({
      id: "doctor",
      cmd: xtoolboxPath,
      args: ["doctor", "--json"],
    });
  }

  return {
    ok: true,
    dry_run: cfg.dryRun,
    platform: cfg.target.platform,
    version: cfg.version,
    channel: cfg.channel,
    engine: cfg.engine,
    runtime_arch: cfg.runtimeArch,
    ios_runtime: cfg.iosRuntime,
    cache_runtimes: cfg.cacheRuntimes,
    read_only_dmg_mount: true,
    zero_xcode_input: true,
    xtoolbox_home: cfg.xtoolboxHome,
    data_dir: dataDir,
    cache_dir: cacheDir,
    config_dir: configDir,
    state_dir: stateDir,
    blobs_dir: blobsDir,
    runtimes_dir: runtimesDir,
    xtoolbox_path: xtoolboxPath,
    simctl_path: simctlPath,
    runtime_path: runtimePath,
    env: envVars,
    steps,
  };
}

export function formatGitHubOutput(outputs) {
  const lines = [];
  for (const [key, val] of Object.entries(outputs)) {
    const str = String(val ?? "");
    if (/[\r\n]/.test(str)) {
      throw new Error(`Invalid newline in GitHub output '${key}'`);
    }
    lines.push(`${key}=${str}`);
  }
  return `${lines.join("\n")}\n`;
}

function writeGitHubFiles(plan, env) {
  const outputs = {
    "xtoolbox-path": plan.xtoolbox_path,
    "simctl-path": plan.simctl_path,
    engine: plan.engine,
    "runtime-path": plan.runtime_path,
    platform: plan.platform,
    "read-only-dmg-mount": String(plan.read_only_dmg_mount),
    "zero-xcode-input": String(plan.zero_xcode_input),
    "blobs-dir": plan.blobs_dir,
    "runtimes-dir": plan.runtimes_dir,
  };
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, formatGitHubOutput(outputs), "utf8");
  }
  if (!plan.dry_run && env.GITHUB_PATH) {
    fs.appendFileSync(env.GITHUB_PATH, `${path.dirname(plan.xtoolbox_path)}\n`, "utf8");
  }
  if (!plan.dry_run && env.GITHUB_ENV) {
    fs.appendFileSync(env.GITHUB_ENV, formatGitHubOutput(plan.env), "utf8");
  }
  return outputs;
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
      `Command '${cmd} ${args.join(" ")}' failed (exit ${res.status}): ${(res.stderr || res.stdout || "").trim()}`
    );
  }
  return { stdout: res.stdout || "", stderr: res.stderr || "" };
}

/**
 * Executes a validated setup plan (or emits the dry-run plan without touching
 * network, containers, or GPU).
 */
export function runSetupXsim({
  rawInputs = {},
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  prepOnly = false,
  execFn = defaultExec,
  existsFn = fs.existsSync,
} = {}) {
  const target = resolveTarget({ platform, arch, targetOverride: rawInputs.targetOverride || "" });
  const cfg = validateInputs(rawInputs, env, target);
  const plan = buildSetupPlan(cfg);

  if (prepOnly || cfg.dryRun) {
    const outputs = writeGitHubFiles(plan, env);
    return { plan, outputs };
  }

  let stagedHash = "";
  for (const step of plan.steps) {
    if (step.id === "bootstrap-xtoolbox" && existsFn(plan.xtoolbox_path)) {
      continue;
    }
    const resolvedArgs = step.args.map((arg) => (arg === "<SHA256>" ? stagedHash : arg));
    if ((step.id === "import-readonly-dmg" || step.id === "download-mobileasset-runtime") && cfg.runtimeDmgPath && !existsFn(cfg.runtimeDmgPath)) {
      throw new Error(`Specified runtime-dmg-path does not exist: '${cfg.runtimeDmgPath}'`);
    }
    const result = execFn(step.cmd, resolvedArgs, plan.env);
    if (step.id === "import-readonly-dmg" || step.id === "download-mobileasset-runtime") {
      const parsed = JSON.parse(result.stdout || "{}");
      stagedHash = parsed?.record?.sha256 || parsed?.import?.record?.sha256 || "";
      if (!/^[a-f0-9]{64}$/.test(stagedHash)) {
        throw new Error(`Expected 64-hex sha256 from ${step.id} JSON output`);
      }
    }
  }

  const outputs = writeGitHubFiles(plan, env);
  return { plan, outputs };
}

function isMainEntry() {
  if (!process.argv[1]) {
    return false;
  }
  return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
}

if (isMainEntry()) {
  const prepOnly = process.argv.includes("--prep");
  try {
    const { plan } = runSetupXsim({ prepOnly });
    process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
  } catch (err) {
    process.stderr.write(`setup-xsim error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}
