# Security policy

## Supported versions

Security fixes are developed on `main` and backported only when a supported release note explicitly says so. Install from a reviewed, pinned commit or a numbered GitHub release tarball.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use GitHub Private Vulnerability Reporting for this repository at https://github.com/mithril-lang/mithril-scanner-oss/security/advisories/new (the repository is scheduled to be renamed to `mithril-lang/sting` after this port merges, and the private reporting route moves with it). If that route is unavailable, contact the maintainers through the security contact published at https://mithril.fund and include the affected revision, impact, reproducer, and any proposed embargo.

Do not test third-party systems. Reports may only exercise the scanner against systems you own or are explicitly authorized to test. Do not include customer data, live credentials, or third-party personal information in a report.

The maintainers will acknowledge the report, triage impact, coordinate a fix and disclosure date, and credit reporters who request attribution.

## Scanner safety boundary

sting is a defensive DAST tool for explicitly authorized assets. It requires a current approval-ledger record before a scan and before any active probe. Inventory data is never authorization.

The current product is a bounded passive/active scanner, not OWASP ZAP and not a certification service. See [docs/public-scope.md](docs/public-scope.md) for the supported surface and known limitations.
