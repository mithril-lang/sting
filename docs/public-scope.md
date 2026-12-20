# Public scope and security limitations

## Included in the open-source artifact

- the bounded spider, passive checks, separately authorized active probes, report model, and rule registry, all implemented in `.mith`;
- the CWE/CVE catalog and matrix as checked-in `.mith` data records;
- the explicit approval ledger and authorization checks;
- the loopback-only local viewer over past runs, served through a mith host-function boundary;
- tests, public build provenance, and synthetic scanner fixtures.

The canonical implementation is `.mith` in `src/mith/` and `test/mith/`. Compiled `.mjs` artifacts are generated to a temporary directory and are never committed. The only tracked `.mjs` file is `test/mith/run_tests.mjs`, a generated-artifact loader with a regeneration header and no scan logic.

## Not included

The public artifact does not include customer records, tenant payloads, operator profiles, internal service configuration, credentials, keychain entries, signing seeds, hosted-service infrastructure, outbound sales copy, or any handwritten Python, JavaScript, or TypeScript implementation. The Hermes/Python plugin and the previous JavaScript fetch helper stay out of the public tree. HTTP transport is a mith host-function boundary declared in `.mith`, with a loopback fixture transport for tests. The commercial Mithril CS product may provide managed execution, broader rule coverage, evidence retention, reporting, and support outside this repository.

## Security limitations

- Explicit authorization recorded in the approval ledger is required before any active probe. Active scanning is opt-in and defaults to off.
- This project does not include OWASP ZAP code, rules, policies, payloads, or a ZAP runtime. Numeric rule IDs follow a compatibility convention and their definitions are canonical only in `src/mith/rules.mith`.
- The current crawler makes bounded HTML GET requests. It is not a browser and does not prove client-side execution behavior.
- A clean report does not prove complete application coverage, absence of vulnerabilities, or equivalence to OWASP ZAP. It is not a scan certificate.
- The local viewer is loopback-only, keeps runs in the local runs directory, and is not an authentication service for remote tenants.
- The approval ledger records a human decision. It does not establish that the request is lawful or safe against a third party.

The authoritative behavior is the checked-in `.mith` implementation and tests. Any publication, visibility change, or hosted-service deployment is a separate Mithril CS decision.
