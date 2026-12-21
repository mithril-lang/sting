#!/usr/bin/env bash
# Public-export cleanliness check for the mith-only tree.
# Canonical implementation is .mith in src/mith/ and test/mith/.
# Generated .mjs artifacts are never shipped; this check rejects them.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0

# 1. Forbidden implementation languages in the shipped tree.
#    Allowed shell: install.sh, scripts/public-export-check.sh,
#    scripts/build-release.sh, scripts/check-release-drift.sh,
#    scripts/wire-e2e.sh. The generated host launcher template
#    scripts/main.template.mjs is host glue with no scan logic; the scanner
#    stays in .mith and the template is exempted by basename below.
#    The test loader test/mith/run_tests.mjs is a generated-artifact loader
#    (header states regeneration); it contains no scan logic.
forbidden=$(find . -path './.git' -prune -o -type f \( -name '*.py' -o -name '*.js' -o -name '*.ts' -o -name '*.mts' -o -name '*.cljc' -o -name '*.clj' -o -name '*.edn' -o -name '*.jar' -o -name '*.class' -o -name '*.wasm' -o -name '*.so' -o -name '*.dylib' -o -name '*.exe' \) -print | grep -v '^./test/mith/run_tests.mjs$' | grep -v '^./scripts/main.template.mjs$' || true)
if [ -n "$forbidden" ]; then
  echo "FAIL: forbidden implementation or binary file in tree" >&2
  printf '%s\n' "$forbidden" >&2
  fail=1
fi

# 2. Compiled .mjs artifacts must not be committed (except the loader).
#    The host launcher template is not a compiled artifact; it is tracked
#    source glue and is exempted here by exact path.
if git ls-files '*.mjs' | grep -vx 'test/mith/run_tests.mjs' | grep -vx 'scripts/main.template.mjs' | grep -q .; then
  echo "FAIL: compiled .mjs artifact tracked" >&2
  git ls-files '*.mjs' >&2
  fail=1
fi

# 3. Secret-shaped content (patterns only; values never printed beyond file:line).
if rg -n -i 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{10,}' . --hidden --glob '!.git/**' --glob '!scripts/public-export-check.sh' --glob '!docs/assets/*' 2>/dev/null; then
  echo "FAIL: secret-shaped content found" >&2
  fail=1
fi

# 4. Internal operator paths must not ship.
if rg -n '/Users/junkawasaki|j@kotobalabs\.com|jun784@gmail\.com|api\.murakumo\.cloud|api\.kotoba\.cloud' . --hidden --glob '!.git/**' --glob '!scripts/public-export-check.sh' 2>/dev/null; then
  echo "FAIL: internal operator content remains" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then exit 1; fi
echo "public export cleanliness: PASS"
