"use strict";
/* CLI: rlsguard-scanner scan <files...> | --stdin
        [--format text|json|markdown] [--fail-on <severity>|never]
        [--project <name>]
   Reads only files you name (or stdin). No network access, ever.
   Exit codes: 0 = below --fail-on threshold, 1 = threshold met,
   2 = usage/IO error. Mirrors the Python CLI (src/rlsguard/cli.py). */

const fs = require("fs");
const { scan } = require("./scanner");
const { SEVERITIES, mergeResults, renderText, renderMarkdown } = require("./report");
const pkg = require("../package.json");

const HELP = `rlsguard-scanner ${pkg.version} — static Supabase RLS scanner

Usage:
  rlsguard-scanner scan <files...> [options]
  rlsguard-scanner scan --stdin [options]
  cat schema.sql | rlsguard-scanner scan --stdin --format json

Options:
  --format <text|json|markdown>   Report format (default: text)
  --fail-on <severity|never>      Exit 1 when a finding at/above this
                                  severity exists (default: high).
                                  Severities: ${SEVERITIES.join(", ")}
  --project <name>                Project name in the Markdown report
  --stdin                         Read input from stdin instead of files
  -h, --help                      Show this help
  -v, --version                   Show version

Scans SQL / config / frontend files you own. 100% local: nothing is
uploaded and no project is contacted. Evidence is redacted.

Free browser scanner + fixed-price audit: https://rlsguard.pages.dev
`;

class UsageError extends Error {}

function parseArgs(argv) {
  const args = {
    cmd: null,
    files: [],
    stdin: false,
    format: "text",
    failOn: "high",
    project: "Your Supabase project",
  };
  const rest = [...argv];
  if (!rest.length) throw new UsageError("missing command (try: scan, --help)");
  const first = rest.shift();
  if (first === "-h" || first === "--help" || first === "help") return { ...args, cmd: "help" };
  if (first === "-v" || first === "--version" || first === "version")
    return { ...args, cmd: "version" };
  if (first !== "scan") throw new UsageError(`unknown command: ${first} (try: scan, --help)`);
  args.cmd = "scan";

  while (rest.length) {
    const a = rest.shift();
    const takeValue = (flag) => {
      const eq = a.indexOf("=");
      if (eq !== -1) return a.slice(eq + 1);
      if (!rest.length) throw new UsageError(`${flag} needs a value`);
      return rest.shift();
    };
    if (a === "--stdin") args.stdin = true;
    else if (a === "-h" || a === "--help") return { ...args, cmd: "help" };
    else if (a === "--format" || a.startsWith("--format=")) {
      args.format = takeValue("--format");
      if (!["text", "json", "markdown"].includes(args.format))
        throw new UsageError(`--format must be text|json|markdown, got: ${args.format}`);
    } else if (a === "--fail-on" || a.startsWith("--fail-on=")) {
      args.failOn = takeValue("--fail-on");
      if (![...SEVERITIES, "never"].includes(args.failOn))
        throw new UsageError(`--fail-on must be ${SEVERITIES.join("|")}|never, got: ${args.failOn}`);
    } else if (a === "--project" || a.startsWith("--project=")) {
      args.project = takeValue("--project");
    } else if (a === "--") {
      args.files.push(...rest);
      rest.length = 0;
    } else if (a.startsWith("-") && a !== "-") {
      throw new UsageError(`unknown option: ${a}`);
    } else {
      args.files.push(a);
    }
  }
  return args;
}

/**
 * @param {string[]} argv
 * @param {{stdout?:Function, stderr?:Function, readStdin?:Function,
 *          readFile?:Function}} [io] injectable for tests
 * @returns {Promise<number>} exit code
 */
async function main(argv, io = {}) {
  const out = io.stdout || ((s) => process.stdout.write(s));
  const err = io.stderr || ((s) => process.stderr.write(s));
  const readFile = io.readFile || ((name) => fs.readFileSync(name, "utf8"));
  const readStdin =
    io.readStdin ||
    (() =>
      new Promise((resolve, reject) => {
        let data = "";
        process.stdin.setEncoding("utf8");
        process.stdin.on("data", (chunk) => (data += chunk));
        process.stdin.on("end", () => resolve(data));
        process.stdin.on("error", reject);
      }));

  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    if (e instanceof UsageError) {
      err(`rlsguard-scanner: ${e.message}\n\n${HELP}`);
      return 2;
    }
    throw e;
  }
  if (args.cmd === "help") {
    out(HELP);
    return 0;
  }
  if (args.cmd === "version") {
    out(`${pkg.version}\n`);
    return 0;
  }

  const inputs = [];
  if (args.stdin) inputs.push({ source: "<stdin>", text: await readStdin() });
  for (const name of args.files) {
    try {
      inputs.push({ source: name, text: readFile(name) });
    } catch (e) {
      err(`rlsguard-scanner: cannot read ${name}: ${e.message}\n`);
      return 2;
    }
  }
  if (!inputs.length) {
    err("rlsguard-scanner: give at least one file or --stdin\n");
    return 2;
  }

  const result = mergeResults(inputs.map(({ source, text }) => ({ source, result: scan(text) })));
  if (args.format === "json") out(JSON.stringify(result, null, 2) + "\n");
  else if (args.format === "markdown") out(renderMarkdown(result, args.project) + "\n");
  else out(renderText(result) + "\n");

  if (args.failOn === "never") return 0;
  const threshold = SEVERITIES.indexOf(args.failOn);
  return result.findings.some((f) => SEVERITIES.indexOf(f.severity) <= threshold) ? 1 : 0;
}

module.exports = { main, parseArgs, HELP, UsageError };
