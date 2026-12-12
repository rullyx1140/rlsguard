#!/usr/bin/env node
"use strict";
/* RLSGuard MCP server (stdio, JSON-RPC 2.0, zero dependencies).
   Paste-only static analysis: never asks for credentials, never touches
   the network, never probes a live Supabase project. */
const readline = require("readline");
const { scan } = require("./lib/scanner");
const { mergeResults, renderMarkdown } = require("./lib/report");

const TOOLS = [
  { name: "scan_sql",
    description: "Scan Supabase SQL migrations / RLS policies / frontend .env text for security flaws (tables without RLS, USING(true), anon writes, exposed service_role keys, public buckets). Returns score, grade and findings with fix guidance. Static only; input is never uploaded.",
    inputSchema: { type: "object", properties: {
      sql: { type: "string", description: "SQL or config text to scan" },
      project: { type: "string", description: "Optional project name for the report" } },
      required: ["sql"] } },
  { name: "scan_many",
    description: "Scan several named SQL/config inputs (e.g. multiple migration files) and merge into one report.",
    inputSchema: { type: "object", properties: {
      files: { type: "array", items: { type: "object", properties: {
        name: { type: "string" }, text: { type: "string" } }, required: ["name", "text"] } } },
      required: ["files"] } },
];

function callTool(name, args = {}) {
  if (name === "scan_sql") {
    if (typeof args.sql !== "string" || !args.sql.trim()) throw new Error("sql (non-empty string) is required");
    const merged = mergeResults([{ source: args.project || "input.sql", result: scan(args.sql) }]);
    return renderMarkdown(merged, args.project || "Your Supabase project") +
      "\n\nFree browser scanner + $149 fixed-price human audit with ready-to-run fix SQL: https://rlsguard.pages.dev/?utm_source=mcp\n";
  }
  if (name === "scan_many") {
    if (!Array.isArray(args.files) || !args.files.length) throw new Error("files (non-empty array) is required");
    const merged = mergeResults(args.files.map(f => ({ source: f.name, result: scan(String(f.text || "")) })));
    return renderMarkdown(merged, "Your Supabase project") +
      "\n\nFree browser scanner + $149 fixed-price human audit: https://rlsguard.pages.dev/?utm_source=mcp\n";
  }
  throw new Error(`unknown tool: ${name}`);
}

function handle(msg) {
  const { id, method, params } = msg;
  if (id === undefined || id === null) return null; // notification
  try {
    let result;
    if (method === "initialize") result = {
      protocolVersion: (params && params.protocolVersion) || "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: "rlsguard", version: "1.0.0" } };
    else if (method === "ping") result = {};
    else if (method === "tools/list") result = { tools: TOOLS };
    else if (method === "tools/call") result = {
      content: [{ type: "text", text: callTool(params.name, params.arguments) }] };
    else return { jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } };
    return { jsonrpc: "2.0", id, result };
  } catch (e) {
    return { jsonrpc: "2.0", id, result: { isError: true,
      content: [{ type: "text", text: String(e.message || e) }] } };
  }
}

if (require.main === module) {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    let msg; try { msg = JSON.parse(line); } catch { return; }
    const res = handle(msg);
    if (res) process.stdout.write(JSON.stringify(res) + "\n");
  });
}
module.exports = { handle, callTool, TOOLS };
