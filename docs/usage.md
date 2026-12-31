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

`--yes` requires `--approval-id`. Without it the run returns `authorization-required` and makes no network calls. Repeat `--target` (or `--url`) and `--approval-id` to scan several targets in one invocation; see [Multiple targets](#multiple-targets). The approval id must exist in the ledger file with a matching mode, a cap that covers `--max-pages`, and a target that covers `--target`. Wizard-created approvals already sit in the same file, so an id recorded by an interactive run resolves for a later `--yes` run against the same target. Command-line values win over config file values. When `--config` points at a missing file, the run continues with command-line and wizard values only.

## Multiple targets

```sh
sting --target https://a.example.test/ --target https://b.example.test/ --yes --approval-id appr-a --approval-id appr-b --no-color
```

Repeat `--target` or `--url` (both forms, space or `=`) to collect an ordered target list. A single target behaves exactly as before. More than one target, or more than one `--approval-id`, selects batch mode. Batch mode is non-interactive: each target runs through the same single-target scan path with `--yes` semantics, so the wizard is not used for batch runs. Other flags (`--max-pages`, `--config`, `--active`, `--runs-dir`, `--llm-*`) apply to every target in the batch. Target auth is one credential, so it is sent to one origin only: when a bearer or cookie variable is configured (by flag, environment or config file) and the targets are on more than one origin, the invocation fails closed with `target-auth-invalid` before any probe. Scan those origins in separate runs. The plaintext-http target-auth check still applies per target; secret values are never logged.

Approval alignment rule. The approval ids must align with the targets in one of these ways:

- No `--approval-id`: every target fails with `authorization-required` and sends no probe.
- One `--approval-id`: shared approval. It is checked against each target individually; a target it does not cover fails with `authorization-required` and sends no probe, while covered targets still scan.
- One `--approval-id` per target, in order: target *i* uses approval *i* and must be covered by it.

Any other count (for example two ids for three targets) is ambiguous: the invocation fails closed with `authorization-required` before any probe. One target's approval failure never approves another target and never aborts the remaining targets.

Duplicate rule. The same target twice in one invocation (compared after trimming surrounding whitespace) is rejected before any probe with the error `duplicate-target` and a non-zero exit.

Outputs. Targets run sequentially in the given order. Each target writes its own `report.json`, `report.html`, and `scan.json` in its own run directory under the runs directory (`runs/<run-id>-t0/`, `runs/<run-id>-t1/`, … in scan order, keeps batch run directories distinct even when runs start in the same millisecond). After all targets finish, one batch summary is written to `<runs-dir>/batch-summary.json`:

```json
{"status":"ok","targets":[{"target":"https://a.example.test/","status":"ok","report":"runs/run-1-t0/report.json","finding-count":3},{"target":"https://b.example.test/","status":"authorization-required","report":"","finding-count":0}]}
```

Per target, `status` is `ok`, `authorization-required`, or `error`; `report` is the path of that target's `report.json` (empty when no report was produced); `finding-count` is the number of findings in that report. The batch `status` is `ok` only when every target is `ok`, otherwise `failure`. The process exit code is `0` only when every target completed, and non-zero otherwise. `ok` means the scan finished, as for a single target. It does not mean the target answered: an unreachable page is recorded as a synthetic 599 response, so its report can still list missing-header findings. Duplicate and ambiguous-approval rejections happen before any probe and write no batch summary. `--serve` is unchanged and applies to single-target invocations.

## Flags

| Flag | Effect |
|---|---|
| `--target <url>` | Authorized target URL. Repeatable: each occurrence adds one target in order. The wizard asks when omitted (single-target runs only). |
| `--yes` | Non-interactive mode. Requires `--approval-id`. |
| `--approval-id <id>` | Approval ledger record covering target, mode, and page cap. Repeatable; see the alignment rule under [Multiple targets](#multiple-targets). |
| `--config <path>` | Load a Sting config file in mith data form. |
| `--active` | Opt in to active probes, only with a recorded `active` approval. |
| `--max-pages <n>` | Page cap, 1 to 500. Default 50. |
| `--runs-dir <path>` | Runs directory. Default `runs`. |
| `--serve [--port <n>]` | Start the loopback-only local viewer over past runs. |
| `--no-color` | Plain-text output without color codes, for pipes and logs. |
| `--llm-provider <name>` | LLM provider for the optional findings summary. One of `openrouter`, `openai`, or `custom`. |
| `--llm-model <id>` | LLM model identifier sent to the provider. |
| `--llm-base-url <url>` | LLM OpenAI-compatible base URL. Required for `custom`. |
| `--llm-api-key-env <name>` | Name of the environment variable holding your API key. Never pass a raw key on the command line. |
| `--target-auth-bearer-env <name>` | Name of the environment variable holding the bearer token for the target. Never pass a raw token on the command line. |
| `--target-auth-cookie-env <name>` | Name of the environment variable holding the cookie header value for the target. Never pass a raw cookie on the command line. |

## Config

User config lives at `~/.config/sting/config.mith`. It holds defaults for `target`, `max-pages`, `active-allowed`, and the LLM keys `llm-provider`, `llm-model`, `llm-base-url`, `llm-api-key-env`, and `llm-app-visibility` in mith data form. Command-line flags win over config values. Pass `--config <path>` to load a file for one run; a missing file reads as empty config.

Example config:

```text
{ :target "https://example.test/app/" :max-pages 50 :active-allowed false }
```

## LLM summary (bring your own key)

Sting can optionally send the finished scan findings to an LLM you configure yourself and record the summary text in the run result, `report.json` as `llm_summary`, the HTML report, and stdout. The summary steps are recorded in the run result as `llm/summary` on success. When the provider returns a non-2xx response, the run records a status-only `llm/error` such as `provider HTTP 400 (body omitted)`, leaves `llm_summary` empty, and never stores the provider error body in `report.json`, the HTML report, stdout, or stderr, because provider error bodies can echo request details. The scan itself is unchanged when no LLM is configured. There is no Mithril-provided key and no silent fallback to one.

Precedence is flag, then environment, then config, then built-in default. The environment variables are `STING_LLM_PROVIDER`, `STING_LLM_MODEL`, `STING_LLM_BASE_URL`, `STING_LLM_API_KEY_ENV`, and `STING_LLM_APP_VISIBILITY`. The matching config keys are `llm-provider`, `llm-model`, `llm-base-url`, `llm-api-key-env`, and `llm-app-visibility`. Configuration stores only the name of the variable that holds your key, never a key value. Set one of these variables in your shell before running Sting.

| Provider | Default base URL | Key variable used when no explicit name is set |
|---|---|---|
| `openrouter` | `https://openrouter.ai/api/v1` | `STING_LLM_API_KEY`, else `OPENROUTER_API_KEY` |
| `openai` | `https://api.openai.com/v1` | `STING_LLM_API_KEY` |
| `custom` | none, `--llm-base-url` is required | `STING_LLM_API_KEY` |

Only the OpenAI-compatible `{base}/chat/completions` shape is supported. Anthropic native request shapes are out of scope.

Key rules. Never put a raw key on the command line, in a config file, or in a report. `--llm-api-key-env` and the `llm-api-key-env` config key name the variable to read. The host reads that variable, writes the key only to a temporary `0600` header file for the curl call, and removes the file after the call. The key never appears in curl arguments, stdout, stderr, `report.json`, or `scan.json`.

Fail-closed rules. When an LLM is configured but the named key variable is unset or empty, the run stops before any network call with `llm-key-missing`. When the provider, model, or base URL is invalid, it stops with `llm-config-invalid`. A plain `http://` base URL is accepted only for loopback hosts (`127.0.0.1`, `localhost`, `::1`); a non-loopback `http://` base for `openrouter`, `openai`, or `custom` is `llm-config-invalid`, so a provider key is never sent over plaintext to a remote host. Use `https://` for remote endpoints. Sting never falls back to a Mithril key.

OpenRouter attribution applies only when the provider is `openrouter`. Sting sends `HTTP-Referer: https://mithril.fund`, `X-OpenRouter-Title: Mithril Agent - Sting`, and `X-OpenRouter-Categories: cli-agent,security`. Per the OpenRouter app-attribution docs, a new Referer creates a public app by default. Set `STING_LLM_APP_VISIBILITY=hidden` (or config `llm-app-visibility=hidden`) to also send `X-OpenRouter-App-Visibility: hidden`. Only the exact value `hidden` is forwarded; any other value is ignored, and CR or LF in the value can never inject a header line. The visibility header is sent only when you set it explicitly. No attribution headers are sent for other providers.

## Authenticated targets (grey-box)

When the target requires authentication, name the environment variables that hold the credentials instead of passing credential values. Sting attaches the credentials only to requests inside the approved scope, and the secret values never enter the .mith layer, config files, reports, or curl arguments.

```sh
export MY_APP_BEARER="..."
export MY_APP_COOKIE="..."
sting --target https://app.example.test/ --yes --approval-id appr-1 --target-auth-bearer-env MY_APP_BEARER --target-auth-cookie-env MY_APP_COOKIE
```

Precedence is flag, then environment, then config, then none. The environment variables are `STING_TARGET_AUTH_BEARER_ENV` and `STING_TARGET_AUTH_COOKIE_ENV`. The matching config keys are `target-auth-bearer-env` and `target-auth-cookie-env`. Config files use line-based `key=value` lines for these keys. When neither name is set anywhere, the run carries no target auth and behaves exactly as before.

```text
target-auth-bearer-env=MY_APP_BEARER
target-auth-cookie-env=MY_APP_COOKIE
```

Each name must match `^[A-Za-z_][A-Za-z0-9_]*$`. The scanner core validates the names and checks presence by name only. The host reads the values from the named variables, requires each value to be non-empty with no CR or LF, writes the Authorization and Cookie header lines only into a temporary 0600 header file for the curl call, and removes the file after the call. Values stay in environment variables read by the host. The .mith layer, config files, report.json, report.html, scan.json, stdout, and stderr carry names only, never values.

Fail-closed rules. When a name is invalid, the run stops before any network call with `target-auth-invalid`. When a configured variable is unset, empty, or CR/LF-bearing, the run stops before any network call with `target-auth-missing`. These codes are distinct from `authorization-required`, which still covers missing approval records. A plaintext rule applies as well. When any target auth is configured and the target URL is plain http to a non-loopback host, the run stops before any network call with `target-auth-invalid`. Loopback hosts are 127.0.0.1, localhost, and ::1. Remote https targets and loopback http targets are allowed.

Scope rule. The auth descriptor carrying env names only attaches to a request only after the approval scope check and URL validation succeed for that URL. Out-of-scope or unapproved URLs never receive auth, and spider URL skipping is unchanged.

Troubleshooting:

- `target-auth-invalid` — an auth env name is malformed, or the target is plaintext http to a non-loopback host with auth configured. Fix the name or use https with a loopback exception for http. No network call was made.
- `target-auth-missing` — a configured auth variable is unset, empty, or CR/LF-bearing. Set the named variable in the environment and retry. No network call was made.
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

Expect twelve test files and a final `TOTAL passed=… failed=0` line. The CWE coverage gate runs inside `coverage_test` over the converted catalog with synthetic fixtures. `scripts/check-release-drift.sh` rebuilds `lib.mjs` through the release path and fails on byte drift, missing required imports, or missing public exports. `scripts/wire-e2e.sh` runs the built launcher against a real loopback server, and `scripts/llm-stub-e2e.sh` exercises the LLM summary against a loopback stub, and `scripts/target-auth-e2e.sh` exercises grey-box target auth against a loopback server. Compiled `.mjs` artifacts must never be committed; the only tracked `.mjs` files are the test loader and the host launcher template.

## Troubleshooting

- `authorization-required` — no valid approval record covers the target, mode, and page cap, or `--yes` was given without `--approval-id`. Record approval through the wizard confirmation or an approval ledger file, then retry.
- `duplicate-target` — the same target appeared twice in one multi-target invocation. Remove the duplicate and retry; no probe was sent and no batch summary was written.
- Batch exit non-zero — at least one target in a multi-target run ended `authorization-required` or `error`. Read `<runs-dir>/batch-summary.json` for the per-target status; other targets still completed their scans.
- Transport unreachable — check the target URL and loopback or network reachability, then retry. Failed requests record a 599 response for that page and the crawl continues with other queued pages.
- Page cap reached — the run reports `collection-state` as capped rather than complete. Raise `--max-pages` only under the same recorded approval.
- `llm-key-missing` — an LLM provider is configured but the named key variable is unset or empty. Set `STING_LLM_API_KEY`, or pass `--llm-api-key-env <name>` naming a variable you have set. No network call was made.
- `llm-config-invalid` — the LLM provider, model, or base URL is invalid, or `custom` was given without a base URL. Fix the `--llm-*` flags or the matching `STING_LLM_*` variables and retry. No network call was made.
