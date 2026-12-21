# Usage

Sting is a mith-only authorized web vulnerability scanner. The canonical implementation is `.mith` in `src/mith/` and `test/mith/`. Compiled `.mjs` artifacts are generated to a temporary directory with the pinned upstream compiler and are never committed. The only tracked `.mjs` file is `test/mith/run_tests.mjs`, a generated-artifact loader with a regeneration header and no scan logic.

## Install

The first release asset is `sting-release.tar.gz`. It contains `sting` (the executable launcher), `lib.mjs` (the compiled scanner), `main.mjs` (the generated host launcher), `LICENSE`, and `SHA256SUMS` at the archive root. The bootstrapper downloads it from the latest GitHub release for `mithril-lang/sting`, extracts it under the Sting data directory, and puts a `sting` launcher on your PATH. The launcher runs `node main.mjs` from the extracted directory. Node 22 and `curl` must be on PATH.

```sh
curl -fsSL https://raw.githubusercontent.com/mithril-lang/sting/main/install.sh | bash
sting --help
```

Build from source with the pinned upstream compiler when you prefer to compile locally. The pinned compiler revision is `7dd0db2e7dbf6b3e97c493d387c97a47cf068509` from `mithril-lang/mithril-lang`.

```sh
git clone https://github.com/mithril-lang/mithril-lang.git /tmp/mithril-lang
git -C /tmp/mithril-lang fetch origin 7dd0db2e7dbf6b3e97c493d387c97a47cf068509
git -C /tmp/mithril-lang checkout 7dd0db2e7dbf6b3e97c493d387c97a47cf068509
bash scripts/build-release.sh
mkdir -p /tmp/sting-installed && tar -xzf sting-release.tar.gz -C /tmp/sting-installed
/tmp/sting-installed/sting --target https://example.test/app/
```

`scripts/build-release.sh` compiles the package with the pinned compiler, stages `lib.mjs` with the host launcher template in `scripts/main.template.mjs`, writes `SHA256SUMS`, and packs `sting-release.tar.gz` reproducibly. Set `STING_COMPILER` to the path of `mithril-native-package.mjs` when the compiler lives outside the default locations.

## Shipped transport

The release artifact ships its own transport. Normal users need no embedder transport and no `STING_TRANSPORT` variable. `main.mjs` supplies the host and transport functions declared in `src/mith/transport.mith` and `src/mith/cli.mith`: synchronous GET requests through `curl`, approval-ledger reads and writes, config reads, report file writes, and the loopback viewer server.

Transport behavior:

- Only GET requests run. Any other method is refused before a network call.
- Redirects are returned as-is. `curl` runs without `-L`, so a 3xx response reaches the scanner unchanged and a redirect never widens the approved scope. Cross-origin redirects are recorded, not fetched.
- Each request times out after 15 seconds. Bodies are capped at 2 MiB. A failed request returns a synthetic 599 response with an empty body and a `sting-transport-error` header, so one bad page does not stop the crawl.
- Approval resolution checks the ledger file on disk. Unknown approval ids never resolve, and a stored approval resolves only for its recorded mode, a page cap that fits the stored cap, and URLs inside the stored target.

Tests use the loopback fixture transport defined in `test/mith/fixture_test.mith`. The wire behavior above is covered end to end by `scripts/wire-e2e.sh` against a real loopback HTTP server.

## First run (wizard)

```sh
sting --target https://example.test/app/
```

The wizard asks, in order:

1. Target URL, only when no target was given by flag or config.
2. Authorization confirmation. Type `yes` to confirm you are authorized to scan this target. Any other answer returns `authorization-required` and runs nothing.
3. Active-scan opt-in. The prompt defaults to off. Active probes run only when the operator opts in and the approval record covers `active` mode.
4. Max pages. The default is 50. Valid values are 1 to 500.

The confirmation appends one JSON line to the approval ledger before any probe runs. The ledger path defaults to `~/.config/sting/approvals.jsonl`. Set `STING_APPROVALS_FILE` to use a different file. Each line records `id`, `target`, `mode`, and `max-pages`. The run then shows live progress lines for the spider queue depth, checks running, findings as they appear, elapsed time, and remaining page budget. Use `--no-color` with plain-text output for pipes and logs.

Outputs are written to the runs directory:

- `runs/<run-id>/report.json` — JSON report.
- `runs/<run-id>/report.html` — standalone HTML report with inline CSS and no JavaScript required to read it. Findings are grouped by severity with CWE references, evidence excerpts, reproduction steps, and remediation.
- `runs/<run-id>/scan.json` — the recorded request shape for the run.

## Non-interactive runs (CI)

```sh
printf '{"id":"appr-1","target":"https://example.test/app/","mode":"passive","max-pages":50}\n' >> ~/.config/sting/approvals.jsonl
sting --target https://example.test/app/ --yes --approval-id appr-1 --config ./sting.mith --no-color
```

`--yes` requires `--approval-id`. Without it the run returns `authorization-required` and makes no network calls. The approval id must exist in the ledger file with a matching mode, a cap that covers `--max-pages`, and a target that covers `--target`. Wizard-created approvals already sit in the same file, so an id recorded by an interactive run resolves for a later `--yes` run against the same target. Command-line values win over config file values. When `--config` points at a missing file, the run continues with command-line and wizard values only.

## Flags

| Flag | Effect |
|---|---|
| `--target <url>` | Authorized target URL. The wizard asks when omitted. |
| `--yes` | Non-interactive mode. Requires `--approval-id`. |
| `--approval-id <id>` | Approval ledger record covering target, mode, and page cap. |
| `--config <path>` | Load a Sting config file in mith data form. |
| `--active` | Opt in to active probes, only with a recorded `active` approval. |
| `--max-pages <n>` | Page cap, 1 to 500. Default 50. |
| `--runs-dir <path>` | Runs directory. Default `runs`. |
| `--serve [--port <n>]` | Start the loopback-only local viewer over past runs. |
| `--no-color` | Plain-text output without color codes, for pipes and logs. |

## Config

User config lives at `~/.config/sting/config.mith`. It holds defaults for `target`, `max-pages`, and `active-allowed` in mith data form. Command-line flags win over config values. Pass `--config <path>` to load a file for one run; a missing file reads as empty config.

Example config:

```text
{ :target "https://example.test/app/" :max-pages 50 :active-allowed false }
```

## Local viewer

```sh
sting --serve --port 4317
```

`--serve` returns the run directory and port to the launcher, which binds `127.0.0.1` and serves past runs through `handleViewerRequest` in `src/mith/viewer.mith`. Omit `--port` to let the operating system pick a free port; the launcher prints the loopback URL. Query strings are not part of the route, so `/runs/<id>?x=1` does not match. The viewer makes no remote authentication claim. Routes are `/` for the run list, `/runs/<id>` for a run, and `/runs/<id>/findings/<index>` for a finding. Unknown runs and out-of-range findings return 404.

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
bash scripts/check-release-drift.sh
bash scripts/public-export-check.sh
bash scripts/wire-e2e.sh
```

Expect nine test files and a final `TOTAL passed=… failed=0` line. The CWE coverage gate runs inside `coverage_test` over the converted catalog with synthetic fixtures. `scripts/check-release-drift.sh` rebuilds `lib.mjs` through the release path and fails on byte drift, missing required imports, or missing public exports. `scripts/wire-e2e.sh` runs the built launcher against a real loopback server. Compiled `.mjs` artifacts must never be committed; the only tracked `.mjs` files are the test loader and the host launcher template.

## Troubleshooting

- `authorization-required` — no valid approval record covers the target, mode, and page cap, or `--yes` was given without `--approval-id`. Record approval through the wizard confirmation or an approval ledger file, then retry.
- Transport unreachable — check the target URL and loopback or network reachability, then retry. Failed requests record a 599 response for that page and the crawl continues with other queued pages.
- Page cap reached — the run reports `collection-state` as capped rather than complete. Raise `--max-pages` only under the same recorded approval.
