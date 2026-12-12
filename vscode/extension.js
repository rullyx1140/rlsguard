"use strict";
/* RLSGuard VS Code extension skeleton: diagnostics on .sql save/open.
   Local static analysis only — no network, no credentials. */
const vscode = require("vscode");
const { scan } = require("./lib/scanner");

const SEV = { critical: 0, high: 0, medium: 1, low: 2, info: 3 }; // Error/Warning/Info/Hint

function scanDocument(doc, collection) {
  if (!doc || !/\.sql$/i.test(doc.fileName)) return;
  const result = scan(doc.getText());
  const diags = result.findings.map(f => {
    const line = Math.max(0, (f.line || 1) - 1);
    const range = new vscode.Range(line, 0, line, doc.lineAt(Math.min(line, doc.lineCount - 1)).text.length);
    const d = new vscode.Diagnostic(range, `[${f.severity}] ${f.title} — ${f.fix || ""}`,
      SEV[f.severity] ?? 1);
    d.source = "RLSGuard"; d.code = f.rule || f.id;
    return d;
  });
  collection.set(doc.uri, diags);
  return result;
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection("rlsguard");
  context.subscriptions.push(collection);
  context.subscriptions.push(vscode.commands.registerCommand("rlsguard.scanFile", () => {
    const ed = vscode.window.activeTextEditor;
    if (!ed) return;
    const r = scanDocument(ed.document, collection);
    if (r) vscode.window.showInformationMessage(
      `RLSGuard: score ${r.score}/100 (grade ${r.grade}), ${r.findings.length} finding(s). ` +
      `Free audit info: https://rlsguard.pages.dev/?utm_source=vscode`);
  }));
  context.subscriptions.push(vscode.workspace.onDidSaveTextDocument(doc => {
    if (vscode.workspace.getConfiguration("rlsguard").get("scanOnSave", true))
      scanDocument(doc, collection);
  }));
  context.subscriptions.push(vscode.workspace.onDidOpenTextDocument(
    doc => scanDocument(doc, collection)));
  if (vscode.window.activeTextEditor)
    scanDocument(vscode.window.activeTextEditor.document, collection);
}
function deactivate() {}
module.exports = { activate, deactivate, scanDocument };
