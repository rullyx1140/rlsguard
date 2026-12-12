"use strict";
const { test } = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { scan, scanMany } = require("../index");

const root = path.join(__dirname, "..");
const vuln = fs.readFileSync(path.join(root, "examples/vulnerable.sql"), "utf8");
const env = fs.readFileSync(path.join(root, "examples/vulnerable-frontend.env"), "utf8");
const secure = fs.readFileSync(path.join(root, "examples/secure.sql"), "utf8");

test("vulnerable example grades F with >=3 critical, secrets redacted", () => {
  const r = scan(vuln + "\n" + env);
  assert.strictEqual(r.grade, "F", JSON.stringify(r.counts));
  assert.ok(r.counts.critical >= 3, "expected >=3 critical");
  assert.ok(!JSON.stringify(r).includes("fakesignaturepart"), "secret leaked in report");
});

test("secure example has no critical/high and scores >=90", () => {
  const r = scan(secure);
  assert.strictEqual(r.counts.critical + r.counts.high, 0, JSON.stringify(r.findings));
  assert.ok(r.score >= 90);
});

test("sensitive table without RLS is critical", () => {
  const r = scan("create table public.users (id int);");
  assert.strictEqual(r.findings[0].rule_id, "table-without-rls");
  assert.strictEqual(r.findings[0].severity, "critical");
});

test("empty input scores 100 with no findings", () => {
  const r = scan("");
  assert.strictEqual(r.score, 100);
  assert.strictEqual(r.findings.length, 0);
});

test("vendored scanner matches site scanner (parity guard)", () => {
  const siteScanner = path.join(root, "..", "site", "scanner.js");
  if (!fs.existsSync(siteScanner)) return; // standalone package checkout
  const Site = require(siteScanner);
  for (const text of [vuln, secure, env, "create table public.users (id int);"]) {
    assert.deepStrictEqual(scan(text), Site.scan(text));
  }
});

test("scanMany tags sources, merges counts and recomputes score", () => {
  const r = scanMany([
    { source: "a.sql", text: "create table public.users (id int);" },
    { source: "b.sql", text: secure },
  ]);
  assert.strictEqual(r.filesScanned, 2);
  assert.ok(r.findings.length >= 1);
  assert.ok(r.findings.every((f) => typeof f.source === "string"));
  assert.strictEqual(r.findings[0].source, "a.sql");
  assert.ok(r.tables.includes("users") && r.tables.includes("profiles"));
  assert.ok(r.score < 100 && r.score >= 0);
  const total = Object.values(r.counts).reduce((a, v) => a + v, 0);
  assert.strictEqual(total, r.findings.length);
});
