# sting — agent notes

**sting is an independent project** in the `mithril-lang` organization, scheduled to rename from `mithril-lang/mithril-scanner-oss` to `mithril-lang/sting` after the mith-only port merges. Do not rename or change visibility from a worker task unless the coordinator explicitly sequences it.

## Canonical language

- Hand-written canonical source is `.mith` only: `src/mith/`, `test/mith/`, and `sting.pkg.mith`.
- Compiled `.mjs` artifacts are generated to a temporary directory with the pinned upstream compiler (`mithril-lang/mithril-lang` at `7dd0db2e7dbf6b3e97c493d387c97a47cf068509`) and must never be committed. The only tracked `.mjs` is `test/mith/run_tests.mjs`, a loader with a regeneration header.
- Do not add handwritten Python, JavaScript, or TypeScript implementation.

## Ontology as code

The scanner domain (Target, Authorization, ScanRun, Finding, Rule, CweEntry, CVE, ApprovalLedger) is defined as checked-in `.mith` ontology records in `src/mith/ontology.mith`. The rule registry, CWE matrix, and catalog data are derived artifacts checked in as `.mith` data records. The checked-in `.mith` ontology is canonical; generated artifacts are derived. CI fails when the generated registry or README capability numbers drift from the ontology records.

## Authorization invariant

Explicit authorization recorded in the approval ledger is required before any active probe. Active scanning is opt-in and defaults to off. A missing, malformed, or out-of-scope approval fails closed with `authorization-required` and sends no probe. See [docs/authorization.md](docs/authorization.md) and [docs/public-scope.md](docs/public-scope.md).

## Budgets

- Package total source: at most 1,048,576 characters.
- Package modules: at most 64. Public exports: at most 128.
- Functions per module: at most 128.

## Running checks

Regenerate the temporary build with the commands in [docs/usage.md](docs/usage.md), then run the loader. Run only the changed-file mith tests plus one end-to-end synthetic scan and the coverage gate locally. Never run the full upstream mithril-lang suite locally.

OWASP ZAP is a comparison rubric only. No ZAP code, rules, policies, payloads, or runtime are included or invoked.
