# RLSGuard for VS Code / Cursor / Windsurf

Diagnostics for Supabase RLS footguns in `.sql` files, on open and save:
tables without RLS, `USING (true)`, anon writes, exposed `service_role`
keys, public buckets, RLS-bypassing views. 100% local.

Command: **RLSGuard: Scan Current SQL File**. Setting:
`rlsguard.scanOnSave` (default on).

Free browser scanner + $149 fixed-price human audit:
https://rlsguard.pages.dev/?utm_source=vscode

Publish (needs user yes + accounts): VS Code Marketplace via `vsce`
(Azure DevOps publisher `rlsguard`), Open VSX via GitHub login for
Cursor/Windsurf users.
