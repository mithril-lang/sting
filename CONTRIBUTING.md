# Contributing

Contributions are accepted through pull requests against `main`. By contributing, you agree that your contribution is licensed under the Apache License, Version 2.0 in [LICENSE](LICENSE) and that you have the right to submit it.

## Language policy

The canonical, hand-written source is `.mith` only, in `src/mith/` and `test/mith/`, plus the package manifest `sting.pkg.mith`. Compiled `.mjs` artifacts are generated with the pinned upstream mithril-lang compiler into a temporary directory and must never be committed. The only tracked `.mjs` file is `test/mith/run_tests.mjs`, a generated-artifact loader with a regeneration header and no scan logic. Do not add handwritten Python, JavaScript, or TypeScript implementation to the shipped tree. Thin shell bootstrap (`install.sh`, `scripts/public-export-check.sh`) contains no scan logic.

## Before opening a pull request

1. Open or link an issue for behavior changes and security-sensitive work.
2. Keep synthetic credentials and scanner payloads clearly non-functional.
3. Add test coverage for changed decision paths and authorization behavior in `test/mith/`.
4. Regenerate the temporary build and run the mith tests plus the CWE coverage gate (the gate runs inside `coverage_test`):

```sh
PKG=$(mktemp -d)
TESTS=$(mktemp -d)
cp src/mith/*.mith "$PKG"/
cp sting.pkg.mith "$PKG/pkg.mith"
(cd "$PKG" && node <mithril-lang>/bin/compiler/mithril-native-package.mjs pkg.mith --target js --output lib.mjs)
for f in test/mith/*_test.mith; do b=$(basename "$f" .mith); node <mithril-lang>/bin/compiler/mithril-native-js.mjs "$f" --target js --output "$TESTS/$b.mjs"; done
STING_LIB="$PKG/lib.mjs" STING_TEST_DIR="$TESTS" node test/mith/run_tests.mjs
```

Replace `<mithril-lang>` with a checkout of `mithril-lang/mithril-lang` at the pinned compiler revision recorded in [docs/usage.md](docs/usage.md). Expect 139 passed and 0 failed on the committed tree.

5. Run `./scripts/public-export-check.sh` and the configured secret scans.
6. Do not commit customer records, tenant identifiers, credentials, internal hostnames, operator profiles, generated dependency caches, compiled artifacts, binary third-party code, or sales material.

## Review

The scope, approval-ledger semantics, generated artifacts, and public-export policy are security-sensitive review areas. A clean local run is not a scan certificate for any real target.
