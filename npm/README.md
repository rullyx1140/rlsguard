# rlsguard-scanner

Static security scanner for **Supabase / vibe-coded apps** (Lovable, Bolt,
v0, …). It reads SQL migrations and config files **you own** and flags the
mistakes that leave databases readable by anyone holding the public anon
key: tables without Row Level Security, `USING (true)` write policies,
anonymous INSERT, public SELECT on sensitive tables, “any logged-in user”
policies that ignore ownership, write GRANTs to `anon`, `SECURITY DEFINER`
functions without a pinned `search_path`, views that bypass RLS, public
storage buckets, plaintext secret columns, exposed `service_role` keys,
and secrets in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` variables.

**100% local.** No network access, nothing uploaded, no live project is
contacted or probed. Evidence in reports is redacted. Findings are
heuristic leads for human review — not proof of exploitability and not a
security guarantee.

> Prefer not to install anything? The same scanner runs in your browser,
> and fixed-price human audits ($149) are available, at
> **[rlsguard.pages.dev](https://rlsguard.pages.dev)**.

## Install

```bash
npm install -g rlsguard-scanner
# or run once without installing:
npx rlsguard-scanner scan supabase/migrations/*.sql
```

Requires Node.js ≥ 18. Zero dependencies.

## Usage

```bash
# scan your migrations + frontend env
rlsguard-scanner scan supabase/migrations/*.sql .env.local

# stdin, JSON for tooling
cat schema.sql | rlsguard-scanner scan --stdin --format json

# Markdown report you can paste into an issue / PR
rlsguard-scanner scan schema.sql --format markdown --project "My App" > report.md
```

Options:

| Flag | Meaning |
|---|---|
| `--format text\|json\|markdown` | Report format (default `text`) |
| `--fail-on critical\|high\|medium\|low\|info\|never` | Exit `1` when a finding at/above this severity exists (default `high`) — CI-friendly |
| `--project <name>` | Project name used in the Markdown report |
| `--stdin` | Read input from stdin instead of files |
| `-h, --help` / `-v, --version` | Help / version |

Exit codes: `0` below the `--fail-on` threshold · `1` threshold met ·
`2` usage/IO error.

### CI example (GitHub Actions)

```yaml
- uses: actions/setup-node@v4
  with: { node-version: 20 }
- run: npx rlsguard-scanner scan supabase/migrations/*.sql --fail-on high
```

### Programmatic API

```js
const { scan, scanMany } = require("rlsguard-scanner");

const result = scan(sqlText);
// { score, grade, counts, findings: [{ rule_id, severity, title, detail,
//   remediation, line, evidence }], tables, tablesWithRls, policies }

const merged = scanMany([
  { source: "schema.sql", text: sqlText },
  { source: ".env.local", text: envText },
]);
```

## What it cannot see

Static analysis of the text you give it only. It cannot check your live
project's Auth settings, Edge Functions, storage contents, or business
logic, and a clean scan is **not** a guarantee. Never paste a real
`service_role` key into shared reports — if one ever shipped to clients,
rotate it.

## RLSGuard audit

Want findings verified against your live project settings, fixed with
ready-to-run SQL, and re-tested? The fixed-price audit ($149) is at
**[https://rlsguard.pages.dev](https://rlsguard.pages.dev)**.
