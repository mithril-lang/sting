# Third-party notices

sting is distributed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

No third-party runtime components are bundled in this tree. The scanner implementation, rule registry, CWE matrix, and catalog data in `src/mith/` were written for this repository and converted once from the previous EDN data records, which are no longer shipped.

The pinned upstream `mithril-lang/mithril-lang` compiler revision `7dd0db2e7dbf6b3e97c493d387c97a47cf068509` is a build-time toolchain reference only. It is fetched by CI into a temporary directory and is not vendored, bundled, or required at scan time. The Apache License, Version 2.0 text is preserved in `LICENSES/Apache-2.0.txt`.
