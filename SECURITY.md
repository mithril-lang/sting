# Security policy

<!-- ontology-document: doc-security -->

## Supported versions

Security fixes are developed on `main` and backported only when a supported
release note explicitly says so. Install from a reviewed, pinned commit.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use GitHub Private
Vulnerability Reporting for `mithril-lang/mithril-scanner` when it is enabled.
If that route is unavailable, contact the maintainers through the security
contact published by Kotoba Labs, Inc. and include the affected revision,
impact, reproducer, and any proposed embargo.

Do not test third-party systems. Reports may only exercise the scanner against
systems you own or are explicitly authorized to test. Do not include customer
data, live credentials, or third-party personal information in a report.

The maintainers will acknowledge the report, triage impact, coordinate a fix
and disclosure date, and credit reporters who request attribution.

## Scanner safety boundary

mithril-scanner is a defensive DAST tool for explicitly authorized assets. It
requires a current approval-ledger record and matching `approval_id` before a
scan. `zap_proxy_targets` and `allow_active` are inventory data only. They are
not authorization and do not enable active scans.

The current product is a bounded passive/active scanner, not OWASP ZAP and not
a certification service. See [the public scope](docs/public-scope.md) for the
supported surface and known limitations.
