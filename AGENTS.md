# mithril-scanner — agent notes

<!-- ontology-document: doc-agents -->

**Mithril Scanner is an independent project.** It does not depend on
kotoba-lang, cloud-kotoba, cloud-itonami, or itonami applications,
and it is a separate project from those.

- Repo identity: `mithril-lang/mithril-scanner`
  (https://github.com/mithril-lang/mithril-scanner)
- Display name: **mithril-scanner** (formerly `zap-proxy` /
  `app-itonami-zap-proxy`, transferred 2026-11-15 with history preserved).
- No kotoba/itonami runtime, compiler, package registry, or service
  dependency. Do not introduce one.

Implementation language is `.cljc` (Kotlin Multiplatform Common).
Internal namespaces `kotoba.zap-proxy.*` and resource paths
`resources/zap_proxy/…` are retained for backward compatibility only
(ADR-2609251800: identity is not rewritten). Do not rename namespaces
or resource paths without a reviewed migration.

OWASP ZAP is a comparison rubric only: no ZAP code, rules,
policies, payloads, or runtime are included or invoked. Rule IDs and
definitions in `resources/zap_proxy/rules/rules.edn` are canonical
for this repo.

## Running checks

```sh
kbb -M:test
./scripts/coverage-gate.sh
python3 -m unittest plugin.test_tools plugin.test_zap_api
```

Tests must stay green and the coverage gate must PASS before a PR
is opened.
