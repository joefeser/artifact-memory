# Draft: local custody retention and alert policy (#174)

For owner review only. This draft does not change retention, configure an
alert recipient, send a message, schedule a job, or authorize any operation.
It applies to Artifact Memory context custody, not application database or
configuration recovery. Use [the local custody check](v0-local-custody-check.md)
for one explicitly selected scope and backup generation.

## Retention: protect recovery first

Keep the approved cadence: after material change and at least weekly for
backup, monthly for integrity, and quarterly for isolated restore. The
existing checker uses inclusive 7-, 30-, and 90-day limits. These are
freshness thresholds, not expiration dates.

- **Backup generations:** Proposed floor: retain at least two distinct
  off-machine generations for the same scope after any proposed removal,
  including the last known-good isolated restore generation even if newer
  backups exist. Require a current, independently checked inventory and
  explicitly identify the last known-good generation. If either is unknown,
  keep the candidate and investigate. A same-stack snapshot or a copy of
  the same generation does not count toward this floor.
- **Receipts and metadata:** Keep the minimum private records needed to
  explain retained generations, verification results, and owner exceptions.
  Keep the receipt for a protected generation as long as it is protected.
  For a superseded receipt, propose a separate retention period for owner
  approval. Expiry of an exception ends its applicability, not its audit
  history. Don't include raw inputs in an alert or transfer audit material
  to a public repository.
- **Raw inputs, derived views, and snapshots:** Do not introduce new expiry
  dates for raw inputs. Follow their existing private lifecycle policy.
  Rebuildable views are not the only durable copy. Filesystem snapshots have
  separate custody and retention from backup generations; neither that
  retention nor backup retention is changed here.
- **Expiry and holds:** A hold, including an unresolved hold status, stops
  removal review. An explicit expiry only makes a generation eligible for
  manual review if the safeguards above are met. If no approved expiry is
  known, keep it. Never forget, prune, delete, overwrite, or claim global
  erasure from this evaluation. Later removal requires separate exact-scope
  authorization and a [scoped deletion receipt](v0-retention-deletion.md).

## Alert preview: tell the operator what needs attention

The preview consumes a result from the local custody checker, not a pasted
summary or an exception receipt. It classifies the selected generation:

| Local evidence | Draft severity | Operator action |
| --- | --- | --- |
| All four checks verified | `clear` | No alert candidate. |
| Same-stack backup, or restored tree mismatches the manifest entries | `urgent` | Inspect recovery before relying on it. |
| Other blocked, stale, missing, mismatched, unsupported, or invalid evidence | `attention` | Check the private inputs and repeat the missing or failed verification. |

Missing integrity or restore evidence for a new weekly backup means that
**this generation** has not been fully verified. It does not establish
that the monthly or quarterly cadence was missed across all generations.
Check historical receipts separately before making that claim. An owner
exception does not turn blocked evidence into clean evidence.

Use a fixed status code and fixed action text only. Never forward raw
stdout, paths, operation or scope IDs, hosts, accounts, manifest or
snapshot identifiers, timestamps, reasons, credentials, or free text.
The preview has no recipient, routing, deduplication state, or side effects.

## Manual dry run and decisions

Run `python -m unittest discover -s tests -p test_custody_operations_policy_draft.py -v`
against synthetic inputs. The test-only preview is not a product command.
For a later owner-approved trial, review the private custody result locally,
classify it, and consult the exact-generation inventory separately before
considering a retention review. Keep the full evidence private.

Before activation, Joe needs to approve backup retention windows and storage
budget, the proposed generation floor, receipt retention and hold ownership,
who receives each severity, acknowledgement and escalation timing, quiet
hours, deduplication, and what counts as resolved. Proposed routing for
discussion: `attention` at the next operator check-in; `urgent` to an approved
custody owner and a named fallback if unacknowledged. No routes or timeouts
are configured. Keep #174 open for those decisions and separate activation
authorization.
