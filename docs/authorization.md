# Authorization and the approval ledger

Sting is a defensive scanner for explicitly authorized assets only. Every run requires a current approval record that covers the target, mode, and page cap. A missing, malformed, or out-of-scope record fails closed with an `authorization-required` result and sends no probe.

## How approval is recorded

Two paths record the same approval shape.

- **Wizard.** `sting --target <url>` asks for the target, an authorization confirmation (the operator types `yes`), an active-scan opt-in that defaults to off, and a max-pages default. The confirmation calls `appendApproval` in `src/mith/authorization.mith` and returns an approval id recorded in the approval ledger before any probe runs.
- **Non-interactive flags.** `--yes` requires `--approval-id <id>` naming a record already present in the approval ledger. `--yes` without `--approval-id` returns `authorization-required` and runs nothing. This is the CI path.

Before sending each request, the transport boundary resolves the approval with `resolveApproval` and checks the verified scope produced by `verifiedScope`. Active probes additionally require the `active` mode to be recorded. Inventory data never grants authorization.

## Ledger record shape

The ledger holds records with these fields.

- `approval-id` — stable identifier passed as `--approval-id`.
- `target` — the exact authorized target URL.
- `mode` — `passive` or `active`. Active requires explicit opt-in.
- `max-pages` — page cap for the run, from 1 to 500.
- `assets` — authorized URL path prefixes. A prefix covers only its own path segment.
- `ok` — whether the record is currently valid.

The wizard writes these fields from the operator answers. A human reviewer must verify the approver authority against the asset-owner or delegation record before recording a grant outside the wizard. Evidence references are identifiers only. Do not copy message contents, customer data, or secrets into the ledger. Questions, acknowledgments, automatic replies, and delivery notices are not approvals, and Sting has no email-to-approval function.

## Fail-closed cases

- No approval record, or a record that does not cover the target URL path, returns `authorization-required`.
- Active mode without a recorded `active` approval sends no probe.
- A page cap outside 1 to 500, an empty asset list, or an unknown request field is refused before any network call.

## Multiple targets

With repeated `--target`/`--url` flags, approval is still checked per target before any probe to that target. One `--approval-id` is shared and must cover each target it is used for; repeated `--approval-id` values align 1:1 with targets in order. Any other count is ambiguous and fails closed with `authorization-required` before any probe. A target without a covering approval sends no probe and does not affect the other targets. Duplicate targets in one invocation are rejected with `duplicate-target` before any probe. See [Multiple targets](usage.md#multiple-targets) in the usage docs.
