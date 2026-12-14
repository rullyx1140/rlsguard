# RLSGuard — Supabase / vibe-app security audit business

**Status: published.** The scanner is available on npm as [`rlsguard-scanner`](https://www.npmjs.com/package/rlsguard-scanner) (`npx rlsguard-scanner scan <file>`), and the MCP server is listed on [Glama](https://glama.ai/mcp/servers/@rullyx1140/rlsguard). See also [rlsguard.pages.dev](https://rlsguard.pages.dev).

Productized offer, based on Dec 2026 market research: fixing vibe-coded app
security (16,326 readable Supabase databases found by UpGuard; competitors
list $99–$750+). Distribution = free scanner → paid audit.

## Offer

| Tier | Price | Scope |
|---|---|---|
| Free scanner | $0 | Paste SQL/config, instant local report |
| Audit | **$149** one-time | 1 project: RLS, keys, storage, auth; ranked report + fix SQL; 1 re-test; 3 business days |
| Agency | **$499** one-time | Up to 5 client projects, white-label report |
| Monitoring | **$29/month** | Monthly re-scan, new-table-without-RLS alerts, quarterly summary |

## What's here

```
src/rlsguard/     Python scanner (stdlib only, zero dependencies, no network)
site/              Landing page + in-browser scanner (runs locally, no upload)
examples/          vulnerable.sql / secure.sql / fake frontend env (demo keys only)
tests/             25 Python tests + JS parity tests
docs/              Pricing, delivery playbook, ethics, launch checklist
```

## Scanner rules (static analysis of user-supplied text only)

Tables without RLS (critical if the name suggests sensitive data) ·
`USING/WITH CHECK (true)` write policies · anonymous INSERT · public SELECT
on sensitive tables · “any logged-in user” ≠ ownership policies · RLS
explicitly disabled · write GRANTs to anon · SECURITY DEFINER without pinned
`search_path` / executable by anon · views without `security_invoker` ·
public storage buckets · permissive `storage.objects` policies · plaintext
secret columns · `service_role` JWTs (role decoded, value redacted) ·
secrets in `NEXT_PUBLIC_/VITE_/REACT_APP_` vars · Postgres URLs in client
config · JWT secret in client code. Anon keys are reported as info only —
they are public by design.

**Hard safety rules:** never cold-scan or probe third-party projects; never
accept a client's `service_role` key; evidence is always redacted; findings
are heuristic leads, never a security guarantee.

## Run it

```bash
cd ~/workspace/supabase-audit
PYTHONPATH=src python3 -m rlsguard.cli scan examples/vulnerable.sql examples/vulnerable-frontend.env
PYTHONPATH=src python3 -m rlsguard.cli scan examples/secure.sql --format markdown
cat examples/vulnerable.sql | PYTHONPATH=src python3 -m rlsguard.cli scan --stdin --format json

# landing page (local preview only)
python3 -m http.server 8766 --directory site   # http://127.0.0.1:8766
```

Exit codes: `0` below `--fail-on` threshold (default `high`), `1` threshold
met, `2` usage/IO error — CI-friendly.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v   # 25 tests
node tests/test_scanner_js.js                              # browser-scanner parity
```

## Honest expectations (from research)

90 days: $0–750 total is realistic; first sale plausibly in 30–90 days if the
scanner gets distribution (SEO, directories, Product Hunt, GitHub). 12 months:
$1–5k/mo only if the scanner ranks / gets shared. No revenue is promised.

## MCP server

[![rullyx1140/rlsguard MCP server](https://glama.ai/mcp/servers/@rullyx1140/rlsguard/badges/score.svg)](https://glama.ai/mcp/servers/@rullyx1140/rlsguard)

RLSGuard is also an MCP server (see [`mcp/`](mcp/)): a static Supabase Row Level Security scanner for pasted SQL and RLS policy code, with `scan_sql` and `scan_many` tools. No credentials, no database connection, and no network calls. Run it from a clone with `node mcp/server.js`, or see the [Glama listing](https://glama.ai/mcp/servers/@rullyx1140/rlsguard) and [rlsguard.pages.dev](https://rlsguard.pages.dev).


[![RLSGuard — Supabase RLS Scanner — listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/io-github-rullyx1140-rlsguard?utm_source=badge)
