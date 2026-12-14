# Public scope and security limitations

<!-- ontology-document: doc-docs-public-scope -->

## Included in the open-source artifact

- the bounded spider, passive checks, separately authorized active probes,
  report model, production transport boundaries, and rule registry;
- the loopback ZAP-compatible API subset documented in
  [`zap-api-compatibility.md`](zap-api-compatibility.md);
- the Hermes plugin adapter and explicit approval-ledger enforcement;
- tests, public build provenance, and synthetic scanner fixtures.

## Not included

The public artifact does not include customer records, tenant payloads,
operator profiles, internal service configuration, credentials, keychain
entries, signing seeds, hosted-service infrastructure, or outbound sales copy.
The commercial Mithril CS product may provide managed execution, broader rule
coverage, evidence retention, reporting, and support outside this repository.

## Security limitations

- This project does not include OWASP ZAP code, rules, policies, payloads, or a
  ZAP runtime. Numeric rule IDs follow a compatibility convention and their
  definitions are canonical only in `resources/zap_proxy/rules/rules.edn`.
- The current crawler makes bounded HTML GET requests. It is not a browser and
  does not prove client-side execution behavior.
- A clean report does not prove complete application coverage, absence of
  vulnerabilities, or equivalence to OWASP ZAP. It is not a scan certificate.
- The API facade is loopback-only, keeps runs in memory, and is not an
  authentication service for remote tenants.
- The approval ledger records a human decision. It does not establish that the
  request is lawful or safe against a third party.

The authoritative behavior is the checked-in implementation and tests. Any
publication, visibility change, or hosted-service deployment is a separate
Mithril CS decision.
