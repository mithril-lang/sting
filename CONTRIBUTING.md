# Contributing

<!-- ontology-document: doc-contributing -->

Contributions are accepted through pull requests against `main`. By
contributing, you agree that your contribution is licensed under the MIT
license in [LICENSE](LICENSE) and that you have the right to submit it.

## Before opening a pull request

1. Open or link an issue for behavior changes and security-sensitive work.
2. Keep synthetic credentials and scanner payloads clearly non-functional.
3. Add test coverage for changed decision paths and authorization behavior.
4. Run the same checks as CI from a clean checkout:

```sh
python3 -m unittest plugin.test_tools plugin.test_zap_api
python3 scripts/check-cwe-matrix.py
python3 scripts/verify-kotoba-build.py
kbb -M:test
./scripts/coverage-gate.sh
python3 scripts/summarize-trufflehog.py trufflehog-current.jsonl
python3 scripts/summarize-trufflehog.py trufflehog-history.jsonl --reject-unverified
```

5. Run `./scripts/public-export-check.sh` and the configured secret scans.
6. Do not commit customer records, tenant identifiers, credentials, internal
   hostnames, operator profiles, generated dependency caches, binary third-party
   code, or sales material.

The `kbb` runner is required for the canonical Clojure suite. A plain
`clojure -M:test` invocation is not a substitute when the pinned kotoba test
component cannot resolve its manifest.

## Review

Pull requests must use a private branch until the Mithril CS publication
decision is recorded. The scope, approval-ledger semantics, generated
artifacts, and public-export policy are security-sensitive review areas.
