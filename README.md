# Sting

The open-source AI pentesting tool in mith. Autonomous agents that find and fix your app vulnerabilities, with every rule defined as ontology as code.

[![Docs](https://img.shields.io/badge/docs-in%20repo-blue)](docs/usage.md)
[![Website](https://img.shields.io/badge/website-mithril.fund-blue)](https://mithril.fund)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/mithril-lang/sting?style=flat)](https://github.com/mithril-lang/sting)
[![Release](https://img.shields.io/github/v/release/mithril-lang/sting)](https://github.com/mithril-lang/sting/releases)
[![CI](https://img.shields.io/badge/CI-mith%20tests-green)](https://github.com/mithril-lang/sting/actions/workflows/ci.yml)
[![Follow on X](https://img.shields.io/badge/Follow%20on%20X-%40fund__mithril-black)](https://x.com/fund_mithril)

The release badge above shows the latest GitHub release tarball version. There is no PyPI package for Sting, so the GitHub release badge is used in place of a package-version badge.

Sting is an authorized web vulnerability scanner written only in mith. Every rule, catalog entry, and domain type is defined as a checked-in `.mith` ontology record. Generated artifacts are derived from those records and are never the source of truth.

![Synthetic Sting run](docs/assets/screenshot.png)

*Terminal transcript from a real synthetic fixture run (loopback transport, seeded findings). The screenshot was captured from an actual `runMain` wizard run against the test fixture target.*

> **Tip — GitHub Actions or CI integration.** Run Sting non-interactively with `--yes --approval-id <id>` and an approval ledger file so the same run reproduces in CI. The wizard path and the flag path record the same approval shape. See [docs/usage.md](docs/usage.md). Discord information is not recorded in this repository, so no Discord badge is shown.

## Capabilities

| Capability | Detail |
|---|---|
| Spider | Bounded same-origin crawl with link/form extraction, page caps, and collection-state reporting |
| Passive checks | 427 rules (377 data-driven plus 50 hand-written) over fetched responses |
| Active checks (opt-in) | 13 families, 106 payloads, only after explicit approval is recorded |
| Rule registry | 434 rules in `src/mith/rules.mith` |
| CWE matrix | 434 matrix rows in `src/mith/matrix.mith` |
| CWE/CVE catalog | 27 catalog entries in `src/mith/catalogdata.mith` |
| Ontology | 9 canonical types in `src/mith/ontology.mith` (Target, Authorization, ScanRun, Finding, Rule, CweEntry, CVE, ApprovalLedger, BatchRun) |
| Multiple targets | Repeated `--target`/`--url` flags scan several authorized targets sequentially in one invocation, each with its own report and per-target approval check, plus a `batch-summary.json` (see [docs/usage.md](docs/usage.md#multiple-targets)) |
| Reports | Terminal summary, JSON report, and standalone HTML report with inline CSS and no JavaScript required to read it |
| Local viewer | Loopback-only viewer over past runs, served through a mith host-function boundary |
| LLM summary (optional, BYOK) | Your own provider key via `STING_LLM_*` variables; OpenRouter requests are attributed as Mithril Agent - Sting. See [docs/usage.md](docs/usage.md) |

The checked-in `.mith` ontology is canonical. The rule registry, CWE matrix, and catalog data are derived artifacts converted once from the previous EDN sources and checked in as `.mith` data records. A CI drift check fails when the generated registry or the capability numbers in this README drift from the ontology records.

## Use cases

- Pre-release checks of staging applications you own or are explicitly authorized to test.
- Recurring authorized scans in CI with the approval ledger recorded per run.
- Learning and fixture-based verification with synthetic targets and no network exposure.

## Quick Start

Three steps from a clean clone to a readable report.

**1. Install.** Run the bootstrapper, which downloads the latest release tarball and puts `sting` on your PATH. The bootstrapper contains no scan logic and only execs the mith binary.

```sh
curl -fsSL https://raw.githubusercontent.com/mithril-lang/sting/main/install.sh | bash
```

Until the first GitHub release is published, build from source with the pinned upstream compiler (see [docs/usage.md](docs/usage.md) for the exact compile commands).

**2. First run.** Point Sting at a target you own or are explicitly authorized to test. The wizard asks for the target, an authorization confirmation recorded in the approval ledger, an active-scan opt-in that defaults to off, and a max-pages default.

```text
$ sting --target https://example.test/app/
Target URL: https://example.test/app/
Type yes to confirm you are authorized to scan this target: yes
Enable active probes? [y/N]:
Max pages [50]:
[sting] spider queue=2 visited=1
[sting] passive checks running findings=3
Run complete. Report written to runs/run-<id>/report.html
```

**3. Open the report.** Each run writes `runs/<run-id>/report.json`, `runs/<run-id>/report.html`, and `runs/<run-id>/scan.json`. Open the HTML report in any browser. Findings are grouped by severity with CWE references, evidence excerpts, reproduction steps, and remediation.

Troubleshooting. An `authorization-required` result means no valid approval record covers the target, mode, and page cap. Record approval first (wizard confirmation or `--yes --approval-id` with a ledger file) and retry. A transport-unreachable result means the embedder-supplied host transport could not reach the target. Check the target URL, the transport endpoint environment variable, and loopback or network reachability, then retry.

## Ways to Run

| Tier | Surface | Notes |
|---|---|---|
| OSS local | This repository, mith-only | Local authorized scans, loopback viewer, fixture transport for tests |
| Mithril CS managed | Mithril CS managed execution on [app.mithril.fund](https://app.mithril.fund) | Managed product surface for hosted runs and reporting |
| Enterprise | Enterprise deployment via [mithril.fund](https://mithril.fund) contact | SSO, compliance-ready reports, and self-hosted deployment |

## Security limitations

Sting is a defensive scanner for explicitly authorized assets only. It requires a current approval-ledger record before any active probe. A clean report is not a scan certificate and does not prove complete coverage or absence of vulnerabilities. The public tree contains no customer data, credentials, operator profiles, or hosted configuration, and no OWASP ZAP code or payloads. The loopback viewer is loopback-only and in-memory and makes no remote authentication claim. See [docs/public-scope.md](docs/public-scope.md) for the full public-scope guarantees and limitations.

## Development

The canonical implementation is `.mith` in `src/mith/` and `test/mith/`. Compiled `.mjs` artifacts are generated to a temporary directory with the pinned upstream compilers and are never committed. The only tracked `.mjs` file is `test/mith/run_tests.mjs`, a generated-artifact loader with a regeneration header and no scan logic. See [docs/usage.md](docs/usage.md) for regeneration commands and [CONTRIBUTING.md](CONTRIBUTING.md) for the test commands.

License: Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
