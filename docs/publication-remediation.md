# Publication remediation record

<!-- ontology-document: doc-docs-publication-remediation -->

This branch implements the minimum gate from Mithril CS Item 1106 / audit Item
1105 (Item 747 dossier). It does not authorize a visibility change.

## Tree changes

- Removed the Fleet resource-allocation skill, operator Hermes profile, and
  outbound assessment sales copy from the public candidate.
- Reconciled both plugin manifests with the approval-ledger implementation.
  `zap_proxy_targets` and `allow_active` are inventory only.
- Added Apache-2.0 third-party notices, the license text, source commit and
  generated-artifact provenance checks.
- Added security, contribution, conduct, and public scope/limitation documents.
- Added a private-export cleanliness check and a documented reviewed exception
  policy for synthetic scanner fixtures and public dependency SHAs.

## History decision

Use a clean-history export from the reviewed private commit. The local worker
does not rewrite Git history, force-push, change visibility, or deploy. The
operator procedure is in `scripts/history-rebuild.md`, and the helper creates a
fresh Git root only after the reviewed commit is pinned.

## Remaining external gates

- Install the canonical `kbb` runner on private CI and prove the Clojure suite.
  A plain `clojure -M:test` checkout currently fails because the pinned
  `lib/kotoba.test` checkout has no `manifest.edn`.
- Run current-tree and complete-history Gitleaks and TruffleHog after the final
  revision; no unexplained findings may remain.
- Obtain Mithril CS approval for the public/private boundary, clean-history
  publication, and any commercial material left outside the repository.
- Protect `main` with the CI checks and required review after the workflow is
  present on the default branch.
