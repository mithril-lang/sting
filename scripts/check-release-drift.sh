#!/usr/bin/env bash
# Release drift check. Regenerates lib.mjs with the pinned compiler twice
# (plain compile and release staging) and fails when the bytes, the required
# imports line, or the public exports drift.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

COMPILER=${STING_COMPILER:-}
if [ -z "$COMPILER" ]; then
  if [ -n "${RUNNER_TEMP:-}" ] && [ -f "$RUNNER_TEMP/mithril-lang/bin/compiler/mithril-native-package.mjs" ]; then
    COMPILER="$RUNNER_TEMP/mithril-lang/bin/compiler/mithril-native-package.mjs"
  elif [ -f "/Volumes/Extreme SSD/worktrees/mithril-lang-upstream/bin/compiler/mithril-native-package.mjs" ]; then
    COMPILER="/Volumes/Extreme SSD/worktrees/mithril-lang-upstream/bin/compiler/mithril-native-package.mjs"
  else
    echo "pinned mithril compiler not found; set STING_COMPILER" >&2
    exit 1
  fi
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
build_lib() {
  local dest="$1"
  mkdir -p "$dest"
  cp src/mith/*.mith "$dest"/
  cp sting.pkg.mith "$dest/pkg.mith"
  (cd "$dest" && node "$COMPILER" pkg.mith --target js --output lib.mjs > gen.log 2>&1)
}

build_lib "$WORK/plain"
STING_RELEASE_OUT="$WORK/sting-release.tar.gz" STING_COMPILER="$COMPILER" bash scripts/build-release.sh > "$WORK/build.log" 2>&1
mkdir -p "$WORK/staging"
tar -xzf "$WORK/sting-release.tar.gz" -C "$WORK/staging"

plain_sum=$(sha256sum "$WORK/plain/lib.mjs" | cut -d' ' -f1)
staging_sum=$(sha256sum "$WORK/staging/lib.mjs" | cut -d' ' -f1)
if [ "$plain_sum" != "$staging_sum" ]; then
  echo "FAIL: release lib.mjs drifted from plain compile" >&2
  exit 1
fi
grants_line=$(grep '__mithril_package_public=instantiateMithrilNativePackage' "$WORK/plain/lib.mjs" | head -1)
if [ -z "$grants_line" ]; then
  echo "FAIL: required-imports grants line not found in lib.mjs" >&2
  exit 1
fi
for name in Array Error JSON Number Object RegExp String URL decodeURIComponent; do
  needle="get [\"$name\"]"
  if ! printf '%s' "$grants_line" | grep -qF "$needle"; then
    echo "FAIL: required import $name missing from grants line in lib.mjs" >&2
    exit 1
  fi
done

fail=0
for exported in runMain scan spider activeScan route catalogData handleViewerRequest; do
  if ! grep -q "as \"$exported\"" "$WORK/plain/lib.mjs"; then
    echo "FAIL: public export $exported missing" >&2
    fail=1
  fi
done
if [ "$fail" -ne 0 ]; then exit 1; fi

echo "release drift check: PASS (lib sha256 $plain_sum)"
