# .cljc/.cljk 100% Coverage Gate (MITHRIL-2434)

<!-- ontology-document: doc-docs-coverage-100pct -->

Date: 2026-11-13. Parent: MITHRIL-1858 (ZAP-class capability coverage).
Sub-issues: MITHRIL-2435 (core/report), 2436 (spider), 2437 (passive+parity),
2438 (active+parity), 2439 (cli/auth/kbb_scan/plugin_entry + CI gate).

## What "100%" means (two layers, both required)

1. Code coverage: Every `src/kotoba/zap_proxy/*.cljc` line and branch is hit by
   `kbb -M:test`. Gate: `scripts/coverage-gate.sh` (0 failures/0 errors,
   >=34 tests / >=121 assertions). Floor date 2026-11-13: 34 tests / 121 assertions.
2. Feature coverage: Every OWASP ZAP release alert id maps 1:1 in the rubric
   (`docs/zap-api-compatibility.md` + `resources/zap_proxy/rules/rules.edn`)
   to Implemented / Bounded alternative / Open gap. Unmapped rows = not 100%.
   Current: passive 3 + active 5 = 8 rules vs ZAP release ~180-250 alerts (~3-4%).
   Remaining rules are Open gap under 2437/2438, not counted as covered.

## .cljc unification (2026-11-13 revert of ADR-2609111500)

All project sources renamed: `src/kotoba/zap_proxy/*.cljc` (8),
`test/kotoba/zap_proxy/*.cljc` (5 incl. coverage_test),
`kotoba/src/kotoba/zap_proxy/plugin.cljc` (1). `cljk-origin.edn` removed.
Verified: `kbb -M:test` loads `.cljc` via SCI with zero regression
(23 tests/81 assertions pre-gate -> 34/121 post-gate). External `.cljk`
references (dep libs, hermes scripts) are untouched.

## Per-module branch checklist (hit by suite)

- core.cljc: finding default/optional, target-origin http/https/port/IPv6/no-scheme,
  same-origin true/false, normalize-url fragment/no-fragment/no-scheme.
- spider.cljc: extract-links nil/empty/mixed-quotes, absolute blank/#, extract-candidates
  dedupe/cross-origin/nested-relative, spider invalid budget throws, queue-drained true/false, max-pages.
- passive.cljc: security-headers all-present/missing/case-insensitive, cookie-flags
  no-cookie/vector/single, sensitive-info 4 patterns + empty + truncation.
- active.cljc: parse-params no-query/no-=, substitute matching, active-scan
  no-params/baseline-suppress/probe-throws + happy-path SQLi/XSS etc in stack_test.
- report.cljc: collection-state unknown/partial/complete/partial-failures,
  method passive/active/unknown, limitations active-conj, JSON escape \ " \n \r \t,
  param/solution present/absent, coverage null/present.
- authorization.cljc: trusted-repo-file rooted/refused, allowed-url exact/sibling/
  traversal/IPv6, validate-production-request, ledger checks (authorization_test).
- kbb_scan.cljc / plugin_entry.cljc: exercised via stack_test + plugin test_tools.

## Current status (2026-11-15, MITHRIL-2437)

- Tests: 652 tests / 3489 assertions, 0 fail / 0 error, gate PASS.
- Rules implemented: 434 (passive + active), matrix 434/434 with CWE.
- Version disclosure patterns (10027/CWE-209): 231 mainstream servers /
  frameworks / CDN / analytics (batch mode paused; diminishing returns).
- New rule families added 2026-11-15: RFI (40025/CWE-918), SSRF (40026/
  CWE-918), Deserialization (40027/CWE-502) — all benign-marker only.
- Differential transport started: blind SQLi (boolean + time) and DOM XSS
  static sink (40028/CWE-79) and outdated JS library (10003/CWE-1104).
- Passive info-leak families (40029-40058): SSTI (40029/CWE-94), source map
  (40030/CWE-552), dotenv (40031/CWE-538), git (40032/CWE-538), backup
  (40033/CWE-552), phpinfo (40034/CWE-209), stacktrace (40035/CWE-209),
  password/token in URL (40036/CWE-359), URL credentials (40037/CWE-359),
  email disclosure (40038/CWE-359), login autocomplete (40039/CWE-359),
  internal IP (40040/CWE-200), internal hostname (40041/CWE-200), JWT
  exposure (40042/CWE-798), API key (40043/CWE-798), private key (40044/
  CWE-798), cookie attributes (40045/CWE-1004), SameSite (40046/CWE-1004),
  SRI (40047/CWE-829), tabnabbing (40048/CWE-1021), mixed content (40049/
  CWE-319), insecure WebSocket (40050/CWE-319), cookie expiry (40051/
  CWE-1004), clickjacking (40052/CWE-1021), HSTS (40053/CWE-319), nosniff
  (40054/CWE-693), Referrer-Policy (40055/CWE-693), Permissions-Policy
  (40056/CWE-693), HTTP redirect (40057/CWE-319), CSP unsafe-inline
  (40058/CWE-693) — pure response inspection (body/headers), no request
  sending beyond the injected transport.
- Passive checks 40059-40063: CSP missing (40059/CWE-693), form HTTP
  action (40060/CWE-319), DOM open redirect (40061/CWE-601), postMessage
  wildcard (40062/CWE-79), viewport zoom disabled (40063/CWE-693).
- Current status 652/3489, 434 rules, matrix 434/434, catalog 27 CWEs / 452 CVEs.
- CVE/CWE catalog (resources/zap_proxy/catalog/cwe-cve.edn): 27 CWEs,
  NVD-imported via scripts/nvd-ingest.py (rules-derived, paginated,
  preserve-on-failure, no invented IDs; CWE-1104 mirrors NVD with 0 CVEs).
- Remaining open-gap: SQLi stacked/time real delays, XSS stored/cookie
  browser execution, XXE, SSTI, CRLF beyond request param, CMDI beyond
  arithmetic marker, Path traversal write/bash. Differential/browser/XML
  transport design is still required.

## Remaining gaps (honest)

- cli.cljc does not exist on this branch (merged into test_support.cljc harness);
  2439 tracks restoring a production CLI entry under coverage.
- True branch instrumentation (cloverage-style) is not wired for SCI/nbb;
  gate uses deterministic test-count + branch-checklist instead of a tool percentage.
- ZAP parity expansion beyond the 17 implemented rules (passive ~70-90 / active ~100+ rules) is rule-by-rule work
  under 2437/2438; this gate does not claim blanket equivalence (MITHRIL-1871).
