#!/usr/bin/env bash
# sting installer. Thin bootstrapper only: downloads the latest GitHub
# release tarball and execs the mith binary. No scan logic lives here.
# Canonical implementation is .mith in src/mith/; regenerate the binary
# with the pinned upstream compiler (see docs/usage.md).
set -euo pipefail

REPO="mithril-lang/sting"
DEST="${STING_HOME:-$HOME/.local/share/sting}"
BIN_DIR="${STING_BIN_DIR:-$HOME/.local/bin}"

if ! command -v curl >/dev/null 2>&1; then
  echo "sting install curl is required" >&2
  exit 1
fi

mkdir -p "$DEST" "$BIN_DIR"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

URL="https://github.com/$REPO/releases/latest/download/sting-release.tar.gz"
echo "Downloading $URL"
curl -fsSL "$URL" -o "$TMP/sting.tar.gz"
tar -xzf "$TMP/sting.tar.gz" -C "$DEST"

escaped_dest=${DEST//\'/\'\\\'\'}
printf '#!/usr/bin/env bash\nexec '\''%s/sting'\'' "$@"\n' "$escaped_dest" > "$BIN_DIR/sting"
chmod +x "$BIN_DIR/sting"

echo "Installed sting to $DEST"
echo "Add $BIN_DIR to PATH if needed then run sting --target AUTHORIZED-URL"
