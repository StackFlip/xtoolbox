import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import zlib from "node:zlib";
import { parseArgs, runBootCheck, showsSettings, summarize } from "./boot-check.mjs";

function chunk(type, data) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length);
  head.write(type, 4);
  return Buffer.concat([head, data, Buffer.alloc(4)]); // The reader does not look at the checksum.
}

/** A 40 x 40 picture with the grey level `grey(x, y)`, stored with PNG's row filter `filter`. */
function picture(grey, filter = 0) {
  const [width, height, pixel] = [40, 40, 4];
  const lines = [];
  for (let y = 0; y < height; y += 1) {
    const line = Buffer.alloc(1 + width * pixel);
    line[0] = filter;
    for (let i = 0; i < width * pixel; i += 1) {
      const x = Math.floor(i / pixel);
      const before = [0, x ? grey(x - 1, y) : 0, y ? grey(x, y - 1) : 0][filter];
      line[1 + i] = (grey(x, y) - before + 256) % 256;
    }
    lines.push(line);
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width);
  header.writeUInt32BE(height, 4);
  header.set([8, 6], 8);
  const data = zlib.deflateSync(Buffer.concat(lines));
  const parts = [chunk("IHDR", header), chunk("IDAT", data.subarray(0, 9)), chunk("IDAT", data.subarray(9))];
  return Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), ...parts, chunk("IEND", Buffer.alloc(0))]);
}

// Light with dark text, like Settings; the others are what a simulator showed or may show instead.
const SETTINGS = picture((x, y) => (y % 10 === 5 && x > 4 && x < 12 ? 20 : 245));
const HOME = picture((x, y) => (y < 8 ? 245 : (x * 5) % 200));
const NOT_SETTINGS = {
  "the Home screen": HOME,
  "the Home screen without its wallpaper": picture((x, y) => (y < 8 ? 245 : 0)),
  "a black screen": picture(() => 0),
  "an empty white screen": picture(() => 245),
  "an empty white screen with a dark bar at the top": picture((x, y) => (y < 3 ? 20 : 245)),
};

function fixture(fail = () => null) {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "boot-check-test-"));
  const calls = [];
  let clock = 0;
  let pictures = 0;
  const exec = (args) => {
    calls.push(args);
    clock += 1000;
    const problem = fail(args, calls);
    if (problem) return { status: 1, stdout: "", stderr: problem };
    if (args[0] === "create") pictures = 0;
    if (args[0] === "create") return { status: 0, stdout: "00000000-0000-0000-0000-000000000001\n", stderr: "" };
    if (args[0] === "launch") return { status: 0, stdout: "com.apple.Preferences: 42\n", stderr: "" };
    // Settings needs until the third picture to appear.
    if (args[0] === "io") fs.writeFileSync(args.at(-1), (pictures += 1) < 3 ? HOME : SETTINGS);
    return { status: 0, stdout: "", stderr: "" };
  };
  return { out, calls, exec, now: () => clock, wait: () => { clock += 1000; } };
}

const options = { runs: 2, device: "iPhone 17e", runtime: "com.apple.CoreSimulator.SimRuntime.iOS-26-5" };

test("every run starts a new simulator, opens Settings, takes a picture and cleans up", () => {
  const f = fixture();
  const report = runBootCheck({ ...options, out: f.out }, f);
  assert.equal(report.passed, 2);
  assert.equal(report.runs.length, 2);
  assert.ok(report.runs.every((run) => run.ok && run.home_ms > 0));
  assert.deepEqual(
    f.calls.slice(0, 9).map((args) => args[0]),
    ["create", "boot", "bootstatus", "io", "launch", "io", "io", "shutdown", "delete"]
  );
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(f.out, "results.json"), "utf8")), report);
  fs.rmSync(f.out, { recursive: true });
});

test("a failed step fails the run, names the step and still removes the simulator", () => {
  for (const step of ["boot", "bootstatus", "launch", "io"]) {
    const f = fixture((args, calls) => (args[0] === step && calls.filter((c) => c[0] === step).length === 1 ? "no" : null));
    const report = runBootCheck({ ...options, out: f.out }, f);
    assert.equal(report.passed, 1, step);
    assert.equal(report.runs[0].failed_step, step);
    assert.equal(f.calls.filter((args) => args[0] === "delete").length, 2, step);
    fs.rmSync(f.out, { recursive: true });
  }
});

test("a simulator that cannot be created is not deleted", () => {
  const f = fixture((args) => (args[0] === "create" ? "no runtime" : null));
  const report = runBootCheck({ ...options, runs: 1, out: f.out }, f);
  assert.equal(report.runs[0].failed_step, "create");
  assert.deepEqual(f.calls.map((args) => args[0]), ["create"]);
  fs.rmSync(f.out, { recursive: true });
});

test("an answer without a process number or an empty picture does not count as success", () => {
  for (const [step, answer] of [["launch", "com.apple.Preferences:"], ["io", ""]]) {
    const f = fixture();
    const exec = (args) => {
      const result = f.exec(args);
      if (args[0] === step && step === "io") fs.writeFileSync(args.at(-1), "");
      return args[0] === step ? { ...result, stdout: answer } : result;
    };
    const report = runBootCheck({ ...options, runs: 1, out: f.out }, { ...f, exec });
    assert.equal(report.passed, 0, step);
    assert.equal(report.runs[0].failed_step, step);
    fs.rmSync(f.out, { recursive: true });
  }
});

test("a start fails while the screen shows anything but Settings", () => {
  for (const [name, shown] of Object.entries(NOT_SETTINGS)) {
    const f = fixture();
    const exec = (args) => {
      const result = f.exec(args);
      if (args[0] === "io") fs.writeFileSync(args.at(-1), shown);
      return result;
    };
    const report = runBootCheck({ ...options, runs: 1, out: f.out }, { ...f, exec });
    assert.equal(report.passed, 0, name);
    assert.match(report.runs[0].error, /did not appear/, name);
    fs.rmSync(f.out, { recursive: true });
  }
});

test("Settings is recognised whichever row filter the picture uses", () => {
  for (const filter of [0, 1, 2]) {
    assert.equal(showsSettings(picture((x, y) => (y % 10 === 5 && x > 4 && x < 12 ? 20 : 245), filter)), true);
    assert.equal(showsSettings(picture((x, y) => (y < 8 ? 245 : (x * 5) % 200), filter)), false);
  }
  assert.throws(() => showsSettings(Buffer.from("no picture")), /not a PNG/);
});

test("arguments are checked", () => {
  assert.deepEqual(parseArgs(["--runs", "3", "--out", "/tmp/x"]), { ...options, runs: 3, out: "/tmp/x" });
  for (const bad of [["--runs", "0"], ["--runs", "101"], ["--runs", "two"], ["--runs"], ["--other", "1"]]) {
    assert.throws(() => parseArgs(["--out", "/tmp/x", ...bad]));
  }
  assert.throws(() => parseArgs([]), /--out/);
});

test("the summary shows the pass rate and the failed step", () => {
  const text = summarize({ passed: 1, runs: [
    { run: 1, ok: true, home_ms: 21500 },
    { run: 2, ok: false, failed_step: "launch", error: "a | b\nc" },
  ] });
  assert.match(text, /1 of 2/);
  assert.match(text, /\| 1 \| yes \| 21\.5 s \| \|/);
  assert.match(text, /\| 2 \| no \| \| launch: a b c \|/);
});
