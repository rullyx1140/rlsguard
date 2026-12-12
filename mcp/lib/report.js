"use strict";
/* Merge per-file scan results and render text / Markdown reports.
   Mirrors src/rlsguard/report.py (Python) so CLI output matches. */

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const ICON = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" };
// Same weights/caps as lib/scanner.js — keep in sync.
const WEIGHT = { critical: 30, high: 18, medium: 8, low: 3, info: 0 };
const CAP = { critical: 60, high: 54, medium: 32, low: 12, info: 0 };

function gradeFor(score) {
  return score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
}

/** inputs: [{ source, result }] where result is scanner.scan(text). */
function mergeResults(inputs) {
  const findings = [];
  const tables = new Set();
  const tablesWithRls = new Set();
  let policies = 0;
  for (const { source, result } of inputs) {
    for (const f of result.findings) findings.push({ ...f, source });
    for (const t of result.tables) tables.add(t);
    for (const t of result.tablesWithRls) tablesWithRls.add(t);
    policies += result.policies;
  }
  const order = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
  findings.sort(
    (a, b) =>
      order[a.severity] - order[b.severity] ||
      String(a.source).localeCompare(String(b.source)) ||
      a.line - b.line
  );
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const spent = {};
  for (const f of findings) {
    counts[f.severity]++;
    spent[f.severity] = Math.min(CAP[f.severity], (spent[f.severity] || 0) + WEIGHT[f.severity]);
  }
  const score = Math.max(0, 100 - Object.values(spent).reduce((a, v) => a + v, 0));
  return {
    score,
    grade: gradeFor(score),
    counts,
    findings,
    tables: [...tables].sort(),
    tablesWithRls: [...tablesWithRls].sort(),
    policies,
    filesScanned: inputs.length,
  };
}

function renderText(r) {
  const lines = [
    `RLSGuard scan — score ${r.score}/100 (grade ${r.grade})`,
    `Files: ${r.filesScanned}  Tables: ${r.tables.length} (RLS on ${r.tablesWithRls.length})  Policies: ${r.policies}`,
    "Counts: " + SEVERITIES.map((s) => `${s}=${r.counts[s]}`).join("  "),
    "",
  ];
  if (!r.findings.length) {
    lines.push(
      "No findings. That is not a guarantee — static heuristics cannot see " +
        "runtime config, Auth settings, or Edge Functions."
    );
  }
  for (const f of r.findings) {
    lines.push(
      `${ICON[f.severity]} [${f.severity.toUpperCase()}] ${f.title}`,
      `   ${f.source}:${f.line}  (${f.rule_id})`,
      `   ${f.detail}`,
      `   Fix: ${f.remediation}`
    );
    if (f.evidence) lines.push(`   Evidence: ${f.evidence}`);
    lines.push("");
  }
  lines.push("Static analysis of user-supplied text only; no project was contacted.");
  lines.push("Free browser scanner + fixed-price audit: https://rlsguard.pages.dev");
  return lines.join("\n");
}

function renderMarkdown(r, project = "Your Supabase project") {
  const lines = [
    `# RLSGuard security scan — ${project}`,
    "",
    `**Score: ${r.score}/100 (grade ${r.grade})** · ` +
      SEVERITIES.map((s) => `${s}: ${r.counts[s]}`).join(" · "),
    "",
    `Tables seen: ${r.tables.length} · with RLS: ${r.tablesWithRls.length} · ` +
      `policies: ${r.policies} · files: ${r.filesScanned}`,
    "",
    "> Static analysis of text you supplied. Heuristic leads for human review — " +
      "not proof of exploitability and not a security guarantee. No live project " +
      "was contacted or probed.",
    "",
  ];
  if (!r.findings.length) {
    lines.push(
      "No findings from the automated checks. A manual audit still covers " +
        "Auth settings, Edge Functions, storage, and business logic."
    );
  }
  for (const sev of SEVERITIES) {
    const group = r.findings.filter((f) => f.severity === sev);
    if (!group.length) continue;
    lines.push(`## ${ICON[sev]} ${sev[0].toUpperCase() + sev.slice(1)} (${group.length})`, "");
    for (const f of group) {
      lines.push(
        `### ${f.title}`,
        "",
        `- Location: \`${f.source}:${f.line}\` · rule \`${f.rule_id}\``,
        `- Why it matters: ${f.detail}`,
        `- Fix: ${f.remediation}`
      );
      if (f.evidence) lines.push(`- Evidence (redacted): \`${f.evidence}\``);
      lines.push("");
    }
  }
  lines.push(
    "## Next step",
    "",
    "Want these verified against your live project settings, fixed with " +
      "ready-to-run SQL, and re-tested? That is the paid RLSGuard audit " +
      "($149 fixed price): https://rlsguard.pages.dev",
    ""
  );
  return lines.join("\n");
}

module.exports = { SEVERITIES, mergeResults, renderText, renderMarkdown, gradeFor };
