# RLSGuard MCP server

Ask your AI assistant "is my Supabase schema safe?" — this local MCP
server scans SQL you paste/file contents your agent reads, and returns
RLS findings with fix guidance. **No credentials, no network, no live
probing.** Static analysis only; a clean scan is not a guarantee.

## Install (after npm publish)

Claude Code:
```bash
claude mcp add rlsguard -- npx -y rlsguard-mcp
```
Cursor / Claude Desktop (`mcp.json`):
```json
{ "mcpServers": { "rlsguard": { "command": "npx", "args": ["-y", "rlsguard-mcp"] } } }
```

Tools: `scan_sql {sql, project?}`, `scan_many {files:[{name,text}]}`.

Free browser scanner + $149 fixed-price human audit with ready-to-run
fix SQL: https://rlsguard.pages.dev/?utm_source=mcp
