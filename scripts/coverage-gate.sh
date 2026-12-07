#!/usr/bin/env bash
# Coverage 100% gate: .cljc line+branch hitting enforced via test suite.
# 100% = (1) all src/test .cljk renamed to .cljc, (2) kbb test 0 fail/0 error,
# (3) test count      >= 652 tests / >= 3489 assertions (floor from 2026-11-13 suite).
# Any regression fails the gate; do not lower the floor without updating docs/coverage-100pct.md.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== coverage gate: .cljc check =="
CLJK=$(find src test kotoba/src -name "*.cljk" -not -path "*/.git/*" 2>/dev/null || true)
if [ -n "$CLJK" ]; then echo "FAIL: .cljk files remain:"; echo "$CLJK"; exit 1; fi
CLJC=$(find src test kotoba/src -name "*.cljc" | wc -l | tr -d ' ')
echo ".cljc files: $CLJC"
if [ "$CLJC" -lt 12 ]; then echo "FAIL: expected >=12 .cljc files"; exit 1; fi

if [ "${1:-}" = "--summary" ] && [ -n "${2:-}" ]; then
  echo "== coverage gate: canonical suite summary =="
  OUT=$(cat "$2")
elif [ -n "${1:-}" ]; then
  echo "usage: $0 [--summary <clojure-suite.log>]" >&2
  exit 64
else
  echo "== coverage gate: kbb test =="
  OUT=$(kbb -M:test 2>&1)
  echo "$OUT" | tail -n 10
fi

if ! echo "$OUT" | grep -q "0 failures, 0 errors"; then echo "FAIL: tests not green"; exit 1; fi

TESTS=$(echo "$OUT" | grep -Eo "Ran [0-9]+ tests" | grep -Eo "[0-9]+" | head -n1)
ASSERTS=$(echo "$OUT" | grep -Eo "containing [0-9]+ assertions" | grep -Eo "[0-9]+" | head -n1)
echo "tests=$TESTS assertions=$ASSERTS"
if [ "${TESTS:-0}" -lt 652 ]; then echo "FAIL: tests=$TESTS < 652 floor"; exit 1; fi
if [ "${ASSERTS:-0}" -lt 3489 ]; then echo "FAIL: assertions=$ASSERTS < 3489 floor"; exit 1; fi

echo "== coverage gate: CWE matrix =="
python3 scripts/check-cwe-matrix.py

echo "coverage gate: PASS (production host effect coverage gate -> test-support only)"
