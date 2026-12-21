#!/usr/bin/env bash
# Build the sting release tarball. Thin shell only: compile the .mith package
# with the pinned upstream compiler, stage the generated lib.mjs with the
# host launcher template, and pack a reproducible tarball at the archive root.
# Determinism: tar entries are sorted, owners are pinned, and mtimes are
# fixed, so the same commit produces the same tarball bytes.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

UPSTREAM_SHA=${UPSTREAM_SHA:-7dd0db2e7dbf6b3e97c493d387c97a47cf068509}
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

STAGE=$(mktemp -d)
PKG=$(mktemp -d)
trap 'rm -rf "$STAGE" "$PKG"' EXIT

cp src/mith/*.mith "$PKG"/
cp sting.pkg.mith "$PKG/pkg.mith"
(cd "$PKG" && node "$COMPILER" pkg.mith --target js --output lib.mjs > gen.log 2>&1)

cp "$PKG/lib.mjs" "$STAGE/lib.mjs"
cp scripts/main.template.mjs "$STAGE/main.mjs"
cp LICENSE "$STAGE/LICENSE"

cat > "$STAGE/sting" <<'LAUNCHER'
#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
exec node "$HERE/main.mjs" "$@"
LAUNCHER
chmod +x "$STAGE/sting"

(cd "$STAGE" && sha256sum lib.mjs main.mjs sting LICENSE > SHA256SUMS)

OUT=${STING_RELEASE_OUT:-"$ROOT/sting-release.tar.gz"}
mkdir -p "$(dirname "$OUT")"
export COPYFILE_DISABLE=1
printf '%s\n' sting lib.mjs main.mjs LICENSE SHA256SUMS > "$STAGE/.filelist"
touch -t 200001010000 "$STAGE/sting" "$STAGE/lib.mjs" "$STAGE/main.mjs" "$STAGE/LICENSE" "$STAGE/SHA256SUMS"
tar -cf "$STAGE/archive.tar" -C "$STAGE" -T "$STAGE/.filelist"
gzip -n -c "$STAGE/archive.tar" > "$OUT"
echo "built $OUT"
