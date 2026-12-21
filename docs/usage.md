# Usage

sting is a mith-only authorized web vulnerability scanner. The canonical implementation is `.mith` in `src/mith/` and `test/mith/`. Compiled `.mjs` artifacts are generated to a temporary directory with the pinned upstream compiler and are never committed. The only tracked `.mjs` file is `test/mith/run_tests.mjs`, a generated-artifact loader with a regeneration header and no scan logic.

## Install

Run the bootstrapper. It downloads the latest GitHub release tarball for `mithril-lang/sting`, extracts it under the sting data directory, and puts a `sting` launcher on your PATH. The bootstrapper contains no scan logic and only execs the mith binary.

```sh
curl -fsSL https://raw.githubusercontent.com/mithril-lang/mithril-scanner-oss/main/install.sh | bash
sting --help
```

Until the first GitHub release is published, build from source with the pinned upstream compiler. The pinned compiler revision is `7dd0db2e7dbf6b3e97c493d387c97a47cf068509` from `mithril-lang/mithril-lang`.

```sh
git clone https://github.com/mithril-lang/mithril-lang.git /tmp/mithril-lang
git -C /tmp/mithril-lang fetch origin 7dd0db2e7dbf6b3e97c493d387c97a47cf068509
git -C /tmp/mithril-lang checkout 7dd0db2e7dbf6b3e97c493d387c97a47cf068509
PKG=$(mktemp -d)
cp src/mith/*.mith "$PKG"/
cp sting.pkg.mith "$PKG/pkg.mith"
(cd "$PKG" && node /tmp/mithril-lang/bin/compiler/mithril-native-package.mjs pkg.mith --target js --output lib.mjs)
```

HTTP transport is a mith host-function boundary declared in `src/mith/transport.mith`. The embedder supplies the transport functions. Tests use a loopback fixture transport defined in `test/mith/fixture_test.mith`. Set the `STING_TRANSPORT` environment variable to the embedder transport endpoint when your host requires one.

## First run (wizard)

```sh
sting --target https://example.test/app/
```

The wizard asks, in order:

1. Target URL, only when no target was given by flag or config.
2. Authorization confirmation. Type `yes` to confirm you are authorized to scan this target. Any other answer returns `authorization-required` and runs nothing.
3. Active-scan opt-in. The prompt defaults to off. Active probes run only when the operator opts in and the approval record covers `active` mode.
4. Max pages. The default is 50. Valid values are 1 to 500.

The confirmation records an approval through `appendApproval` in `src/mith/authorization.mith` before any probe runs. The run then shows live progress lines for the spider queue depth, checks running, findings as they appear, elapsed time, and remaining page budget. Use `--no-color` with plain-text output for pipes and logs.

Outputs are written to the runs directory:

- `runs/<run-id>/report.json` — JSON report.
- `runs/<run-id>/report.html` — standalone HTML report with inline CSS and no JavaScript required to read it. Findings are grouped by severity with CWE references, evidence excerpts, reproduction steps, and remediation.
- `runs/<run-id>/scan.json` — the recorded request shape for the run.

## Non-interactive runs (CI)

```sh
sting --target https://example.test/app/ --yes --approval-id appr-1 --config ./sting.mith --no-color
```

`--yes` requires `--approval-id`. Without it the run returns `authorization-required` with the message that `--yes` requires `--approval-id` recorded in the approval ledger. Command-line values win over config file values.

## Flags

| Flag | Effect |
|---|---|
| `--target <url>` | Authorized target URL. The wizard asks when omitted. |
| `--yes` | Non-interactive mode. Requires `--approval-id`. |
| `--approval-id <id>` | Approval ledger record covering target, mode, and page cap. |
| `--config <path>` | Load a sting config file in mith data form. |
| `--active` | Opt in to active probes, only with a recorded `active` approval. |
| `--max-pages <n>` | Page cap, 1 to 500. Default 50. |
| `--runs-dir <path>` | Runs directory. Default `runs`. |
| `--serve [--port <n>]` | Start the loopback-only local viewer over past runs. |
| `--no-color` | Plain-text output without color codes, for pipes and logs. |

## Config

User config lives at `~/.config/sting/config.mith`. It holds defaults for `target`, `max-pages`, and `active-allowed` in mith data form. Command-line flags win over config values. The transport endpoint is supplied by the embedder through the `STING_TRANSPORT` environment variable.

Example config:

```text
{ :target "https://example.test/app/" :max-pages 50 :active-allowed false }
```

## Local viewer

```sh
sting --serve --port 4317
```

The viewer lists past runs from the runs directory and opens finding detail pages. It binds to loopback only, serves through a mith host-function boundary declared in `src/mith/viewer.mith`, and makes no remote authentication claim. Routes are `/` for the run list, `/runs/<id>` for a run, and `/runs/<id>/findings/<index>` for a finding. Unknown runs and out-of-range findings return 404.

## Regenerating artifacts and running tests

Canonical source is `.mith` only. Regenerate the package and test artifacts to a temporary directory, then run the loader:

```sh
PKG=$(mktemp -d)
TESTS=$(mktemp -d)
cp src/mith/*.mith "$PKG"/
cp sting.pkg.mith "$PKG/pkg.mith"
(cd "$PKG" && node /tmp/mithril-lang/bin/compiler/mithril-native-package.mjs pkg.mith --target js --output lib.mjs | tr -d '\000-\010\013-\037\177')
for f in test/mith/*_test.mith; do b=$(basename "$f" .mith); node /tmp/mithril-lang/bin/compiler/mithril-native-js.mjs "$f" --target js --output "$TESTS/$b.mjs" | tr -d '\000-\010\013-\037\177'; done
CI=true NO_COLOR=1 STING_LIB="$PKG/lib.mjs" STING_TEST_DIR="$TESTS" node test/mith/run_tests.mjs | tr -d '\000-\010\013-\037\177'
```

Expect nine test files and a final `TOTAL passed=… failed=0` line. The CWE coverage gate runs inside `coverage_test` over the converted catalog with synthetic fixtures. Compiled `.mjs` artifacts must never be committed. The drift check fails when the generated registry or the README capability numbers drift from the ontology records in `src/mith/ontology.mith`.

## Troubleshooting

- `authorization-required` — no valid approval record covers the target, mode, and page cap, or `--yes` was given without `--approval-id`. Record approval through the wizard confirmation or an approval ledger file, then retry.
- Transport unreachable — the embedder-supplied host transport could not reach the target. Check the target URL, the `STING_TRANSPORT` endpoint, and loopback or network reachability, then retry.
- Page cap reached — the run reports `collection-state` as capped rather than complete. Raise `--max-pages` only under the same recorded approval.
