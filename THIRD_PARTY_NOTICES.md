# Third-party notices

<!-- ontology-document: doc-third-party-notices -->

mithril-scanner is distributed under the MIT license. This file preserves the
attribution and license notice for pinned Apache-2.0 components from
[`kotoba-lang/kotoba`](https://github.com/kotoba-lang/kotoba). No kotoba
runtime, compiler, package registry, or hosted service is bundled or required
at scanner runtime.

Source repository: <https://github.com/kotoba-lang/kotoba>

Source commit: `4bf68e1a1b205674c70f386d59e430801fae3572`

The `deps.edn` JVM test graph pins the bytes, test, edn, and text components at
the source commit below. `nbb.edn`, used by the canonical `kbb -M:test` suite,
pins those four plus the test-only `kotoba.fs` component at the same commit:

| Component | Source path | License |
|---|---|---|
| kotoba bytes | `lib/kotoba.bytes` | Apache-2.0 |
| kotoba test | `lib/kotoba.test` | Apache-2.0 |
| kotoba edn | `lib/kotoba.edn` | Apache-2.0 |
| kotoba text | `lib/kotoba.text` | Apache-2.0 |
| kotoba fs | `lib/kotoba.fs` | Apache-2.0 |

The upstream repository notice states:

```text
kotoba
Copyright 2026 Jun Kawasaki

This product includes software developed as part of the kotoba-lang project
(https://github.com/kotoba-lang).
```

Each component contains the Apache License, Version 2.0. The checked files have
these SHA-256 values:

```text
lib/kotoba.bytes/LICENSE  cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30
lib/kotoba.test/LICENSE   c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4
lib/kotoba.edn/LICENSE    c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4
lib/kotoba.text/LICENSE   c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4
lib/kotoba.fs/LICENSE     c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4
```

The Apache License 2.0 is reproduced in [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt).

## Kotoba test toolchain

CI runs the scanner tests with a Kotoba runtime built from two additional
upstream commits. They are test toolchain inputs and are not bundled in the
scanner runtime or the generated artifacts.

| Purpose | Repository | Commit | License |
|---|---|---|---|
| `kbb` launcher and dependency resolver | <https://github.com/kotoba-lang/kotoba.git> | `079843227f637edf295c1a52d66788840363e59c` | Apache-2.0 |
| SCI-on-Node test engine | <https://github.com/kotoba-lang/org-babashka-nbb.git> | `1675e6aab65d5a99e37840cc5012bc2eca6f4a07` | EPL-1.0 |

The later Kotoba checkout supplies only `bin/kbb`, `bin/kbb_deps.cljk`, the
runner scripts they load, and dependencies of those runner scripts. The engine
checkout supplies `cli.js` and `lib/`. The scanner's test namespaces still
resolve `kotoba.test`, `kotoba.lang.text`, `kotoba.lang.edn`,
`kotoba.lang.fs`, and `kotoba.lang.fs-host` from the five components pinned at
`4bf68e1a1b205674c70f386d59e430801fae3572` in `deps.edn` and `nbb.edn`.
`scripts/verify-toolchain-provenance.py` checks the CI checkout constants, both
dependency manifests, the test namespace requirements, component license
hashes at `4bf68e…`, the two toolchain checkout revisions, and the roots of the
executed `kbb -Spath` classpath.

The toolchain license files at the pinned revisions have these SHA-256 values:

```text
kotoba/LICENSE                c95bae1d1ce0235ecccd3560b772ec1efb97f348a79f0fbe0a634f0c2ccefe2c
org-babashka-nbb/LICENSE      cc07bd2bd6ba843a9a2865ed891d5a3b5835a64bab6fa90945403ee53965d46f
```

The EPL-1.0 license text is reproduced in
[`LICENSES/EPL-1.0.txt`](LICENSES/EPL-1.0.txt).

The generated Kotoba artifacts in `kotoba/build/` are project-owned outputs of
`kotoba/src/kotoba/zap_proxy/plugin.cljc`, not bundled kotoba runtime code.
Their producer, source digest, and verification procedure are documented in
[`docs/generated-artifacts.md`](docs/generated-artifacts.md).
