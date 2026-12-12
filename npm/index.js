"use strict";
/* RLSGuard scanner — programmatic API.
   const { scan, scanMany } = require("rlsguard-scanner");
   Static analysis of text you supply. No network access, ever. */

const { scan, redact } = require("./lib/scanner");
const { SEVERITIES, mergeResults, renderText, renderMarkdown } = require("./lib/report");

/** Scan several named inputs: [{ source, text }] -> merged result. */
function scanMany(inputs) {
  return mergeResults(inputs.map(({ source, text }) => ({ source, result: scan(text) })));
}

module.exports = { scan, scanMany, redact, SEVERITIES, renderText, renderMarkdown };
