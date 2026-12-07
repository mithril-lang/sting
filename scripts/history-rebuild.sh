#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <reviewed-source-commit> <new-orphan-branch>" >&2
  exit 2
fi
source_commit=$1
new_branch=$2

cd "$(git rev-parse --show-toplevel)"
git cat-file -e "${source_commit}^{commit}"
if git show-ref --verify --quiet "refs/heads/${new_branch}"; then
  echo "refusing to replace existing branch ${new_branch}" >&2
  exit 1
fi

export_root=$(mktemp -d "${TMPDIR:-/tmp}/mithril-scanner-export.XXXXXX")
git archive "$source_commit" | tar -x -C "$export_root"

(
  cd "$export_root"
  git init -q
  git config user.name "mithril-scanner export"
  git config user.email "noreply@kotobalabs.com"
  ./scripts/public-export-check.sh
  git checkout -q -b "$new_branch"
  git add -A
  git commit -q -m "Public export from ${source_commit}"
  ./scripts/public-export-check.sh
  echo "source: ${source_commit}"
  echo "public commit: $(git rev-parse HEAD)"
  echo "review tree retained: ${export_root}"
  trufflehog filesystem . --no-update --exclude-paths .trufflehog-exclude.txt --json > /tmp/mithril-scanner-export-trufflehog.jsonl
  python3 scripts/summarize-trufflehog.py /tmp/mithril-scanner-export-trufflehog.jsonl
)
