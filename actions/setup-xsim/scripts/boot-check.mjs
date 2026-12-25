#!/usr/bin/env node
// Start new simulators one after another, open Settings in each, and record how many starts succeed.

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import zlib from "node:zlib";

const MAX_RUNS = 100;
// A runner without a GPU draws on its processor, so the Home screen can take minutes.
const STEP_TIMEOUT_MS = 10 * 60 * 1000;
const APPEAR_TIMEOUT_MS = 3 * 60 * 1000;
const APPEAR_POLL_MS = 2000;
// Settings of a new iPhone is about 95 % light with 1 to 2 % dark text. Home is about 20 % light, and an app that
// has not drawn yet is black or empty. The top of the screen does not count: it shows the clock, not the app.
const MIN_LIGHT_SHARE = 0.6;
const MIN_DARK_SHARE = 0.005;
const TOP_SHARE = 0.1;
const PNG_SIGNATURE = "89504e470d0a1a0a";
const UDID_RE = /^[0-9A-Fa-f-]{36}$/;
const APP = "com.apple.Preferences";

export function parseArgs(argv) {
  const options = { runs: 5, device: "iPhone 17e", runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-5", out: "" };
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i].replace(/^--/, "");
    const value = argv[i + 1];
    if (!argv[i].startsWith("--") || !Object.hasOwn(options, name) || !value) {
      throw new Error(`Unknown option or missing value: '${argv[i]}'`);
    }
    options[name] = name === "runs" ? Number(value) : value;
  }
  if (!Number.isInteger(options.runs) || options.runs < 1 || options.runs > MAX_RUNS) {
    throw new Error(`--runs must be between 1 and ${MAX_RUNS}`);
  }
  if (!options.out) throw new Error("--out is required");
  return options;
}

function simctl(args) {
  const command = process.platform === "darwin" ? ["xcrun", "simctl"] : ["simctl"];
  const result = spawnSync(command[0], [...command.slice(1), ...args], { encoding: "utf8", timeout: STEP_TIMEOUT_MS });
  return { status: result.status ?? 1, stdout: result.stdout ?? "", stderr: result.stderr || String(result.error ?? "") };
}

/** The pixels of an 8-bit RGB or RGBA picture, the only kinds that simctl writes. */
function decodePng(file) {
  if (file.subarray(0, 8).toString("hex") !== PNG_SIGNATURE) throw new Error("the picture is not a PNG file");
  const parts = [];
  let header = null;
  for (let at = 8; at + 8 <= file.length; at += 12 + file.readUInt32BE(at)) {
    const data = file.subarray(at + 8, at + 8 + file.readUInt32BE(at));
    const type = file.toString("latin1", at + 4, at + 8);
    if (type === "IHDR") header = data;
    if (type === "IDAT") parts.push(data);
  }
  const pixel = { 2: 3, 6: 4 }[header?.[9]];
  if (!pixel || header[8] !== 8 || header[12] !== 0) throw new Error("unsupported kind of PNG picture");
  const [width, height] = [header.readUInt32BE(0), header.readUInt32BE(4)];
  return { width, height, pixel, rows: unfilter(zlib.inflateSync(Buffer.concat(parts)), width * pixel, height, pixel) };
}

/** Undo PNG's five row filters: each byte is stored as the difference from its neighbours. */
function unfilter(raw, stride, height, pixel) {
  if (raw.length !== (stride + 1) * height) throw new Error("the picture is incomplete");
  const out = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y += 1) {
    const filter = raw[y * (stride + 1)];
    for (let x = 0; x < stride; x += 1) {
      const at = y * stride + x;
      const left = x >= pixel ? out[at - pixel] : 0;
      const up = y ? out[at - stride] : 0;
      const corner = y && x >= pixel ? out[at - stride - pixel] : 0;
      out[at] = raw[y * (stride + 1) + 1 + x] + predict(filter, left, up, corner);
    }
  }
  return out;
}

function predict(filter, left, up, corner) {
  if (filter < 3) return [0, left, up][filter];
  if (filter === 3) return (left + up) >> 1;
  const guess = left + up - corner;
  const [a, b, c] = [Math.abs(guess - left), Math.abs(guess - up), Math.abs(guess - corner)];
  if (a <= b && a <= c) return left;
  return b <= c ? up : corner;
}

/** Whether a PNG picture of the screen shows Settings: a light page with dark text. */
export function showsSettings(file) {
  const { width, height, pixel, rows } = decodePng(file);
  const first = Math.ceil(height * TOP_SHARE) * width;
  let light = 0;
  let dark = 0;
  for (let i = first; i < width * height; i += 1) {
    const at = i * pixel;
    const grey = 0.299 * rows[at] + 0.587 * rows[at + 1] + 0.114 * rows[at + 2];
    if (grey >= 230) light += 1;
    if (grey < 100) dark += 1;
  }
  const total = width * height - first;
  return light / total >= MIN_LIGHT_SHARE && dark / total >= MIN_DARK_SHARE;
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function checkOnce(run, options, { exec, now, wait }) {
  let step = "";
  const call = (...args) => {
    step = args[0];
    const result = exec(args);
    if (result.status !== 0) throw new Error(result.stderr.trim() || `exit ${result.status}`);
    return result.stdout.trim();
  };
  let udid = "";
  try {
    const created = call("create", `boot-check-${run}`, options.device, options.runtime);
    if (!UDID_RE.test(created)) throw new Error(`unexpected answer: ${created}`);
    udid = created;
    const started = now();
    call("boot", udid);
    call("bootstatus", udid);
    const homeMs = now() - started;
    const photograph = (name) => {
      const file = path.join(options.out, `run-${run}-${name}.png`);
      call("io", udid, "screenshot", file);
      return fs.readFileSync(file);
    };
    decodePng(photograph("home"));
    if (!/: \d+$/.test(call("launch", udid, APP))) throw new Error("no process number");
    const deadline = now() + APPEAR_TIMEOUT_MS;
    while (!showsSettings(photograph("settings"))) {
      if (now() > deadline) throw new Error("Settings did not appear on the screen");
      wait(APPEAR_POLL_MS);
    }
    return { run, ok: true, home_ms: homeMs };
  } catch (err) {
    return { run, ok: false, failed_step: step, error: err.message };
  } finally {
    if (udid) for (const args of [["shutdown", udid], ["delete", udid]]) exec(args);
  }
}

export function runBootCheck(options, { exec = simctl, now = Date.now, wait = sleep } = {}) {
  fs.mkdirSync(options.out, { recursive: true });
  const runs = [];
  for (let run = 1; run <= options.runs; run += 1) runs.push(checkOnce(run, options, { exec, now, wait }));
  const report = { device: options.device, runtime: options.runtime, passed: runs.filter((r) => r.ok).length, runs };
  fs.writeFileSync(path.join(options.out, "results.json"), `${JSON.stringify(report, null, 2)}\n`);
  return report;
}

export function summarize({ passed, runs }) {
  const rows = runs.map((r) => {
    const time = r.ok ? `${(r.home_ms / 1000).toFixed(1)} s` : "";
    const problem = r.ok ? "" : `${r.failed_step}: ${r.error.replace(/[|\s]+/g, " ").slice(0, 300)}`;
    return `| ${r.run} | ${r.ok ? "yes" : "no"} | ${time} | ${problem} |`.replace(/ {2,}/g, " ");
  });
  const head = ["| Start | Worked | Home screen after | Problem |", "| --- | --- | --- | --- |"];
  return [`**${passed} of ${runs.length}** simulator starts worked.`, "", ...head, ...rows, ""].join("\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const report = runBootCheck(parseArgs(process.argv.slice(2)));
    const text = summarize(report);
    process.stdout.write(text);
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text);
    process.exitCode = report.passed === report.runs.length ? 0 : 1;
  } catch (err) {
    process.stderr.write(`boot-check: ${err.message}\n`);
    process.exitCode = 2;
  }
}
