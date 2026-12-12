/* RLSGuard scanner core — vendored copy of ../../site/scanner.js so this
   npm package is self-contained. Keep the two in sync when rules change.
   Runs 100% locally: input text is never uploaded, stored, or sent anywhere.
   Mirrors the core rules of the Python scanner (src/rlsguard/scanner.py). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.RLSGuard = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var SENSITIVE = ["user","profile","account","customer","payment","billing","invoice",
    "order","subscription","token","secret","password","credential","message","chat",
    "email","phone","address","medical","health","salary","bank","wallet","private",
    "admin","session","otp"];
  var WEIGHT = { critical: 30, high: 18, medium: 8, low: 3, info: 0 };
  var CAP = { critical: 60, high: 54, medium: 32, low: 12, info: 0 };

  function redact(s) {
    return String(s)
      .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, "<redacted-jwt>")
      .replace(/(postgres(?:ql)?:\/\/[^:/@\s]+:)[^@\s]+@/g, "$1<redacted>@")
      .trim().slice(0, 220);
  }
  function jwtRole(token) {
    try {
      var p = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
      while (p.length % 4) p += "=";
      var data = JSON.parse(atob(p));
      return typeof data.role === "string" ? data.role : null;
    } catch (e) { return null; }
  }
  function tableKey(raw) {
    var parts = raw.replace(/"/g, "").toLowerCase().split(".");
    if (parts.length >= 2 && parts[parts.length - 2] !== "public" && parts[parts.length - 2] !== "")
      return parts.slice(-2).join(".");
    return parts[parts.length - 1];
  }
  function isSensitive(name) {
    var base = name.split(".").pop();
    return SENSITIVE.some(function (h) { return base.indexOf(h) !== -1; });
  }
  function lineOf(text, pos) { return text.slice(0, pos).split("\n").length; }

  function scan(text) {
    var findings = [];
    function add(rule, severity, title, detail, fix, pos, evidence) {
      findings.push({ rule_id: rule, severity: severity, title: title, detail: detail,
        remediation: fix, line: lineOf(text, pos || 0), evidence: redact(evidence || "") });
    }
    var clean = text.replace(/--[^\n]*/g, " ").replace(/\/\*[\s\S]*?\*\//g, " ");
    var stmts = [], re = /[^;]+;/g, m;
    while ((m = re.exec(clean)) !== null) stmts.push({ s: m[0], at: m.index });
    var tail = clean.slice(re.lastIndex);
    if (tail.trim()) stmts.push({ s: tail, at: re.lastIndex });

    var tables = {}, rls = {}, policies = {}, policyCount = 0;
    stmts.forEach(function (st) {
      var low = st.s.toLowerCase(), mm;
      if ((mm = low.match(/create\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)/)))
        if (!tables[tableKey(mm[1])]) tables[tableKey(mm[1])] = st;
      if ((mm = low.match(/alter\s+table\s+(?:only\s+)?([\w."]+)\s+(enable|disable)\s+row\s+level\s+security/))) {
        if (mm[2] === "enable") rls[tableKey(mm[1])] = true;
        else add("rls-disabled", "critical", "Row Level Security explicitly disabled",
          "A migration turns RLS off, reopening the table to the anon key.",
          "Re-enable RLS and use scoped policies.", st.at, st.s);
      }
      if ((mm = low.match(/create\s+policy\s+.+?\s+on\s+([\w."]+)/))) {
        policies[tableKey(mm[1])] = (policies[tableKey(mm[1])] || 0) + 1;
        policyCount++;
      }
    });

    Object.keys(tables).sort().forEach(function (key) {
      if (rls[key] || /^(auth|storage|realtime)\./.test(key)) return;
      var sensitive = isSensitive(key);
      add("table-without-rls", sensitive ? "critical" : "high",
        "Table `" + key + "` has no Row Level Security enabled",
        "No ENABLE ROW LEVEL SECURITY found in the pasted SQL. With the public anon key, PostgREST may expose every row." +
          (sensitive ? " The name suggests sensitive data." : ""),
        "ALTER TABLE public." + key.split(".").pop() + " ENABLE ROW LEVEL SECURITY; then add least-privilege policies.",
        tables[key].at, tables[key].s);
    });
    Object.keys(rls).forEach(function (key) {
      if (tables[key] && !policies[key])
        add("rls-without-policy", "low", "Table `" + key + "` has RLS enabled but no policy",
          "Deny-all by default; usually means the app only works via service_role, which bypasses RLS.",
          "Add explicit per-operation policies scoped with auth.uid().", tables[key].at, tables[key].s);
    });

    stmts.forEach(function (st) {
      var low = st.s.toLowerCase().replace(/\s+/g, " "), mm;
      if ((mm = low.match(/create\s+policy\s+(.+?)\s+on\s+([\w."]+)(.*)/))) {
        var table = tableKey(mm[2]), rest = mm[3];
        var cmdM = rest.match(/for\s+(all|select|insert|update|delete)/);
        var cmd = cmdM ? cmdM[1] : "all";
        var rolesM = rest.match(/to\s+([\w,\s"]+?)(?:\s+using|\s+with\s+check|$)/);
        var roles = rolesM ? rolesM[1] : "public";
        var pub = /\b(anon|public)\b/.test(roles);
        var permissive = /(using|with\s+check)\s*\(\s*true\s*\)/.test(rest);
        var anyAuth = /auth\.uid\(\)\s+is\s+not\s+null|auth\.role\(\)\s*=\s*'authenticated'/.test(rest);
        if (permissive && (cmd === "all" || cmd === "update" || cmd === "delete"))
          add("permissive-write-policy", pub ? "critical" : "high",
            "Policy on `" + table + "` allows " + cmd.toUpperCase() + " with USING/WITH CHECK (true)",
            "Every row is writable/deletable by " + (pub ? "unauthenticated callers holding the anon key." : "any caller in the granted role."),
            "Scope with auth.uid() = owner column; split policies per operation.", st.at, st.s);
        else if (permissive && cmd === "insert" && pub)
          add("anon-insert-policy", "high", "Anonymous INSERT allowed on `" + table + "`",
            "Anyone with the anon key can insert rows unless another layer validates.",
            "Require authentication or validate + rate-limit via an Edge Function.", st.at, st.s);
        else if (permissive && cmd === "select" && pub && isSensitive(table))
          add("public-select-sensitive", "high", "Sensitive table `" + table + "` is publicly readable",
            "USING (true) for anon/public on a table whose name suggests personal or financial data.",
            "Restrict SELECT to the row owner, or expose a redacted view.", st.at, st.s);
        else if (anyAuth && cmd !== "insert")
          add("any-authenticated-access", isSensitive(table) ? "high" : "medium",
            "Policy on `" + table + "` grants every signed-in user access to all rows",
            "Checking login is not checking ownership. Any account can reach other users' rows.",
            "Compare auth.uid() to the row's owner column.", st.at, st.s);
      }
      if ((mm = low.match(/grant\s+(.+?)\s+on\s+(?:table\s+)?([\w."]+)\s+to\s+([\w,\s"]+)/)) &&
          /\b(anon|public)\b/.test(mm[3]) &&
          (mm[1].indexOf("all") !== -1 || /\b(insert|update|delete|truncate)\b/.test(mm[1])))
        add("grant-write-to-anon", "high",
          "GRANT gives anon/public write privileges on `" + tableKey(mm[2]) + "`",
          "Table-level grants plus permissive/absent RLS are a common vibe-code exposure path.",
          "REVOKE write grants from anon; grant the minimum to authenticated.", st.at, st.s);
      if (low.indexOf("security definer") !== -1 && /create/.test(low) && /function/.test(low) &&
          low.indexOf("set search_path") === -1)
        add("security-definer-no-search-path", "high",
          "SECURITY DEFINER function without pinned search_path",
          "Runs with the owner's rights; an attacker-controlled search_path can hijack object references.",
          "Add SET search_path = '' and fully qualify every object.", st.at, st.s);
      if ((mm = low.match(/create\s+(?:or\s+replace\s+)?view\s+([\w."]+)/)) &&
          low.indexOf("security_invoker") === -1)
        add("view-without-security-invoker", "medium",
          "View `" + tableKey(mm[1]) + "` may bypass RLS",
          "Views run with the owner's rights by default and can leak rows past RLS.",
          "Recreate WITH (security_invoker = true) or restrict grants.", st.at, st.s);
      if (low.indexOf("storage.buckets") !== -1 && /public\s*[,=]\s*true|,\s*true\s*\)/.test(low))
        add("public-storage-bucket", "medium", "Storage bucket created as public",
          "Every object is downloadable by URL. Fine for avatars, dangerous for documents/receipts/IDs.",
          "Keep buckets private; serve signed URLs.", st.at, st.s);
      if ((mm = low.match(/create\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)\s*\((.*)\)/)) &&
          /\b(password|passwd|secret|token|api_key|private_key|credit_card|cvv)\b\s+(text|varchar|character)/.test(mm[2]))
        add("plaintext-secret-column", "high",
          "Plaintext secret column on `" + tableKey(mm[1]) + "`",
          "Passwords/tokens must never sit in readable columns; Supabase Auth hashes credentials.",
          "Remove the column; use Supabase Auth / a secrets manager.", st.at, st.s);
    });

    text.split("\n").forEach(function (raw, i) {
      var low = raw.toLowerCase(), pos = 0, j;
      for (j = 0; j < i; j++) pos += text.split("\n")[j].length + 1;
      var jwts = raw.match(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g) || [];
      jwts.forEach(function (tok) {
        var role = jwtRole(tok);
        if (role === "service_role") {
          var pub = /(next_public_|vite_|react_app_|expo_public_)/.test(low);
          add("service-role-key-exposed", pub ? "critical" : "high",
            "service_role key found" + (pub ? " in public env config" : " — verify it is server-only"),
            "service_role bypasses RLS completely. In a browser bundle it hands every visitor full database access.",
            "Rotate the key if it ever shipped to clients; keep it only in server-side secrets.", pos, raw);
        } else if (role === "anon") {
          add("anon-key-present", "info", "Anon key present (expected in clients)",
            "The anon key is designed to be public; safety depends entirely on RLS policies.",
            "No action for the key itself — audit the policies.", pos, raw);
        }
      });
      if (/(next_public_|vite_|react_app_|expo_public_)[\w]*(service|secret|jwt|private|database|postgres)/.test(low))
        add("secret-in-public-env", "critical", "Secret-looking variable uses a public env prefix",
          "NEXT_PUBLIC_/VITE_/REACT_APP_ variables are inlined into the browser bundle.",
          "Rename without the public prefix, read only on the server, rotate the value.", pos, raw);
      if (/postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@/.test(raw) &&
          /(next_public_|vite_|react_app_|expo_public_)/.test(low))
        add("database-url-in-client", "critical", "Direct Postgres connection string in public config",
          "A database URL with password bypasses PostgREST and RLS entirely.",
          "Rotate the DB password; connect only from server-side code.", pos, raw);
    });

    var order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    findings.sort(function (a, b) {
      return order[a.severity] - order[b.severity] || a.line - b.line;
    });
    var seen = {}, unique = [];
    findings.forEach(function (f) {
      var k = f.rule_id + "@" + f.line;
      if (!seen[k]) { seen[k] = 1; unique.push(f); }
    });
    var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, spent = {};
    unique.forEach(function (f) {
      counts[f.severity]++;
      spent[f.severity] = Math.min(CAP[f.severity], (spent[f.severity] || 0) + WEIGHT[f.severity]);
    });
    var score = Math.max(0, 100 - Object.keys(spent).reduce(function (a, k) { return a + spent[k]; }, 0));
    return {
      score: score,
      grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F",
      counts: counts, findings: unique,
      tables: Object.keys(tables).sort(),
      tablesWithRls: Object.keys(tables).filter(function (t) { return rls[t]; }).sort(),
      policies: policyCount
    };
  }
  return { scan: scan, redact: redact };
});
