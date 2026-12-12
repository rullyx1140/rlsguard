"use strict";
/* RLSGuard GitHub Action runner. Scans files in the checked-out repo only.
   No network, no credentials, no live probing. */
const fs = require("fs");
const path = require("path");
const { scan } = require("../npm/lib/scanner");
const { SEVERITIES, mergeResults, renderText, renderMarkdown } = require("../npm/lib/report");

function collect(paths) {
  const files = [];
  for (const p of paths) {
    if (!fs.existsSync(p)) { console.error(`::warning::RLSGuard: path not found: ${p}`); continue; }
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      for (const e of fs.readdirSync(p, { withFileTypes: true })) {
        const full = path.join(p, e.name);
        if (e.isDirectory()) files.push(...collect([full]));
        else if (/\.(sql|env)$/i.test(e.name) || e.name.startsWith(".env")) files.push(full);
      }
    } else files.push(p);
  }
  return files.sort();
}

function main(env = process.env) {
  const paths = (env.RLSGUARD_PATHS || "supabase/migrations").split(/\s+/).filter(Boolean);
  const failOn = env.RLSGUARD_FAIL_ON || "high";
  const format = env.RLSGUARD_FORMAT || "text";
  if (![...SEVERITIES, "never"].includes(failOn)) { console.error(`Invalid fail-on: ${failOn}`); return 2; }
  const files = collect(paths);
  if (!files.length) { console.error("::error::RLSGuard: no .sql/.env files found to scan"); return 2; }
  const merged = mergeResults(files.map(f => ({ source: f, result: scan(fs.readFileSync(f, "utf8")) })));
  const md = renderMarkdown(merged, "RLSGuard scan");
  console.log(format === "json" ? JSON.stringify(merged, null, 2)
    : format === "markdown" ? md : renderText(merged));
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, md + "\n\nFree scanner + $149 fixed-price audit: https://rlsguard.pages.dev/?utm_source=github-action\n");
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT,
    `score=${merged.score}\ngrade=${merged.grade}\nfindings-count=${merged.findings.length}\n`);
  for (const f of merged.findings) {
    if (["critical", "high"].includes(f.severity))
      console.log(`::${f.severity === "critical" ? "error" : "warning"} file=${f.source || ""},line=${f.line || 1}::[${f.severity}] ${f.title}`);
  }
  if (failOn === "never") return 0;
  const threshold = SEVERITIES.indexOf(failOn);
  return merged.findings.some(f => SEVERITIES.indexOf(f.severity) <= threshold) ? 1 : 0;
}
if (require.main === module) process.exit(main());
module.exports = { collect, main };
