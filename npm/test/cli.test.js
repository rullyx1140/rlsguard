"use strict";
const { test } = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const { main, parseArgs, UsageError } = require("../lib/cli");

const root = path.join(__dirname, "..");
const vuln = fs.readFileSync(path.join(root, "examples/vulnerable.sql"), "utf8");
const secure = fs.readFileSync(path.join(root, "examples/secure.sql"), "utf8");

function harness(files = {}) {
  const out = [];
  const err = [];
  return {
    out,
    err,
    io: {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      readFile: (name) => {
        if (!(name in files)) throw new Error(`ENOENT: no such file: ${name}`);
        return files[name];
      },
      readStdin: async () => files["<stdin>"] || "",
    },
  };
}

test("scan vulnerable file: exit 1 at default --fail-on high, text report", async () => {
  const h = harness({ "v.sql": vuln });
  const code = await main(["scan", "v.sql"], h.io);
  assert.strictEqual(code, 1);
  assert.match(h.out.join(""), /RLSGuard scan — score \d+\/100 \(grade F\)/);
  assert.match(h.out.join(""), /v\.sql:\d+/);
  assert.match(h.out.join(""), /rlsguard\.pages\.dev/);
});

test("scan secure file: exit 0", async () => {
  const h = harness({ "s.sql": secure });
  assert.strictEqual(await main(["scan", "s.sql"], h.io), 0);
});

test("--fail-on never always exits 0; --fail-on info catches info findings", async () => {
  const h1 = harness({ "v.sql": vuln });
  assert.strictEqual(await main(["scan", "v.sql", "--fail-on", "never"], h1.io), 0);
  const h2 = harness({ "<stdin>": "create table public.posts (id int);" });
  assert.strictEqual(await main(["scan", "--stdin", "--fail-on=critical"], h2.io), 0);
  const h3 = harness({ "<stdin>": "create table public.posts (id int);" });
  assert.strictEqual(await main(["scan", "--stdin", "--fail-on=high"], h3.io), 1);
});

test("stdin + json format parses and carries findings", async () => {
  const h = harness({ "<stdin>": vuln });
  const code = await main(["scan", "--stdin", "--format", "json"], h.io);
  assert.strictEqual(code, 1);
  const parsed = JSON.parse(h.out.join(""));
  assert.strictEqual(parsed.grade, "F");
  assert.strictEqual(parsed.filesScanned, 1);
  assert.ok(parsed.findings[0].source === "<stdin>");
});

test("markdown format includes project name and audit link", async () => {
  const h = harness({ "v.sql": vuln });
  await main(["scan", "v.sql", "--format=markdown", "--project", "My App"], h.io);
  const md = h.out.join("");
  assert.match(md, /# RLSGuard security scan — My App/);
  assert.match(md, /https:\/\/rlsguard\.pages\.dev/);
});

test("usage/IO errors exit 2", async () => {
  const h = harness({});
  assert.strictEqual(await main(["scan", "missing.sql"], h.io), 2);
  assert.match(h.err.join(""), /cannot read missing\.sql/);
  assert.strictEqual(await main(["scan"], harness({}).io), 2);
  assert.strictEqual(await main(["bogus"], harness({}).io), 2);
  assert.strictEqual(await main(["scan", "x.sql", "--format", "yaml"], harness({}).io), 2);
  assert.strictEqual(await main([], harness({}).io), 2);
});

test("help and version exit 0", async () => {
  const h = harness({});
  assert.strictEqual(await main(["--help"], h.io), 0);
  assert.match(h.out.join(""), /Usage:/);
  const h2 = harness({});
  assert.strictEqual(await main(["--version"], h2.io), 0);
  assert.match(h2.out.join(""), /^\d+\.\d+\.\d+\n$/);
});

test("parseArgs rejects unknown options", () => {
  assert.throws(() => parseArgs(["scan", "--nope"]), UsageError);
});

test("bin runs end-to-end via node (exit code + output)", () => {
  const bin = path.join(root, "bin", "rlsguard-scanner.js");
  const bad = spawnSync(process.execPath, [bin, "scan", path.join(root, "examples/vulnerable.sql")], {
    encoding: "utf8",
  });
  assert.strictEqual(bad.status, 1, bad.stderr);
  assert.match(bad.stdout, /grade F/);
  const good = spawnSync(process.execPath, [bin, "scan", path.join(root, "examples/secure.sql")], {
    encoding: "utf8",
  });
  assert.strictEqual(good.status, 0, good.stderr);
  const piped = spawnSync(process.execPath, [bin, "scan", "--stdin", "--format", "json"], {
    input: "create table public.users (id int);",
    encoding: "utf8",
  });
  assert.strictEqual(piped.status, 1);
  assert.strictEqual(JSON.parse(piped.stdout).findings[0].rule_id, "table-without-rls");
});
