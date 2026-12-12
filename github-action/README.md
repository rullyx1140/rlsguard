# RLSGuard GitHub Action

Fail CI when a Supabase migration ships a table without RLS, a
`USING (true)` policy, anonymous writes, an exposed `service_role` key,
a public storage bucket, or 12+ other RLS footguns. Static analysis of
files in your repo only — no network, no keys, no live probing.

```yaml
name: RLS scan
on: [push, pull_request]
jobs:
  rlsguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: rullyx1140/rlsguard@v1   # after Marketplace publish
        with:
          paths: supabase/migrations
          fail-on: high
```

Outputs: `score`, `grade`, `findings-count`. A Markdown report is added
to the job summary. Free browser scanner + $149 fixed-price human audit:
https://rlsguard.pages.dev/?utm_source=github-action
