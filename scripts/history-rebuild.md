# Clean-history rebuild decision

<!-- ontology-document: doc-scripts-history-rebuild -->

The current private repository has disposable `.cpcache` files, an operator
profile, and synthetic scanner fixtures in history. A public artifact should
use a clean history rather than expose those commits or rely on broad scanner
exceptions.

This worker does not rewrite or force-push history. A maintainer must first
obtain the Mithril CS publication approval, then create a new orphan branch or
new repository from the reviewed export, and publish only that result. Preserve
the private repository and original history for audit and rollback.

## Procedure

1. Pin the reviewed private commit and run all private CI checks.
2. Create a fresh checkout and run `./scripts/public-export-check.sh`. The check
   supports an exported directory before its first commit and rechecks the Git
   tree after the export commit is created.
3. Create an orphan branch from that exact tree. Do not copy refs, reflogs,
   tags, caches, or unrelated remote branches.
4. Commit once with a message stating the source SHA and publication
   remediation. Record the old-to-new SHA mapping in the owning Linear issue.
5. Run current-tree and full-history Gitleaks and TruffleHog against the orphan
   branch/repository. Require zero verified or unexplained findings.
   The ephemeral tree used by the helper is removed when it exits, so preserve
   its printed source and public commit SHAs and rerun the scans against a
   separately retained review checkout before publication.
6. Have a second reviewer compare the exported tree to the private tree and
   approve the clean-history publication. Only then may Mithril CS change
   visibility.

The private history remains the source of record. The public history starts at
the approved export and intentionally has no link to the old commits.

## Reviewed scanner exceptions

`.gitleaks.toml` and `.trufflehog-exclude.txt` allow only the synthetic
fixture file, public SHA coordinates in dependency manifests, and historical
`.cpcache` paths. The `public-export-check.sh` script still scans current files
without those exemptions except for the fixture file. Any additional finding is
unexplained and blocks export.
