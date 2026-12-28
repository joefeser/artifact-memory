# Provisional local custody retention and alert policy (#174)

Owner-adopted provisional policy; not activated. This document does not
change live retention, configure an alert recipient, send a message,
schedule a job, authorize a live trial, or authorize any operation.
It applies to Artifact Memory context custody, not application database or
configuration recovery. Use [the local custody check](v0-local-custody-check.md)
for one explicitly selected scope and backup generation.

## Retention: protect recovery first

Keep the approved cadence: after material change and at least weekly for
backup, monthly for integrity, and quarterly for isolated restore. The
existing checker uses inclusive 7-, 30-, and 90-day limits. These are
freshness thresholds, not expiration dates.

- **Backup generations:** Target eight weekly and three monthly recovery
  points. A generation may satisfy both targets but counts only once toward
  the floor. Retain at least two distinct off-machine generations for the
  same scope after any proposed removal, including the last independently
  restore-verified generation even if it falls outside those windows.
  Require a current, independently checked inventory and
  explicitly identify the last known-good generation. If either is unknown,
  keep the candidate and investigate. A same-stack snapshot or a copy of
  the same generation does not count toward this floor.
- **Receipts and metadata:** Keep the minimum private records needed to
  explain retained generations, verification results, and owner exceptions.
  Keep the receipt for a protected generation as long as it is protected.
  Use a provisional 12-month retention window for superseded routine
  receipts and exception audit records, subject to holds and applicable
  retention requirements. Expiry of an exception ends its applicability,
  not its audit history. Don't include raw inputs in an alert or transfer
  audit material to a public repository.
- **Capacity:** Measure physical allocation and growth before setting a
  GiB budget. Use 70% allocated as a capacity review threshold and 85% as
  an urgent capacity review threshold. Separately check headroom for the
  next backup and overhead, and budget isolated restore space on its own
  volume. A threshold never triggers pruning.
- **Raw inputs, derived views, and snapshots:** Do not introduce new expiry
  dates for raw inputs. Follow their existing private lifecycle policy.
  Rebuildable views are not the only durable copy. Filesystem snapshots have
  separate custody and retention from backup generations; neither that
  retention nor backup retention is changed here.
- **Expiry and holds:** A hold, including an unresolved hold status, stops
  removal review. An explicit expiry only makes a generation eligible for
  manual review if the safeguards above are met. If no approved expiry is
  known, keep it. Expiry, successful replacement, issue closure, or PR
  merge never authorizes deletion. Joe retains authority to approve
  exact-scope deletion and lift holds. Do not automatically delete, prune,
  overwrite, or remediate. Later removal requires separate authorization
  and a [scoped deletion receipt](v0-retention-deletion.md); it does not
  establish global erasure.

## Alert preview: tell the operator what needs attention

The preview consumes a result from the local custody checker, not a pasted
summary or an exception receipt. It classifies the selected generation:

| Local evidence | Severity | Operator action |
| --- | --- | --- |
| All four checks verified | `clear` | No alert candidate. |
| Same-stack backup, or restored tree mismatches the manifest entries | `urgent` | Inspect recovery before relying on it. |
| Other blocked, stale, missing, mismatched, unsupported, or invalid evidence | `attention` | Check the private inputs and repeat the missing or failed verification. |

Missing integrity or restore evidence for a new weekly backup means that
**this generation** has not been fully verified. It does not establish
that the monthly or quarterly cadence was missed across all generations.
Check historical receipts separately before making that claim. An owner
exception does not turn blocked evidence into clean evidence.

## Notification and resolution rules (inactive)

- **Clean:** Stay quiet. **Attention:** Surface missing or stale evidence
  at the next operator check-in. In a separately authorized notification
  trial, collect unresolved findings in a daily summary, including
  acknowledged findings that have not been resolved.
- **Urgent:** Notify immediately only for a new urgent condition or a
  materially worsening urgent condition, such as a newly verified loss of
  recovery coverage. A repeat check, new generation with the same fault,
  or missed acknowledgement deadline alone is not material worsening.
- **Deduplication:** Keep one private incident per scope, endpoint, check
  family, and failure class. Update it with new observations instead of
  sending duplicate notices. Keep distinct faults distinguishable in the
  daily summary.
- **Acknowledgement and escalation:** Joe is the primary owner. An urgent
  finding has a 24-hour acknowledgement target from its first urgent
  notice. If unacknowledged after 24 hours, flag it for the named fallback
  in the daily summary or manual check-in; that deadline does not generate
  another immediate notice. A fallback and delivery details must be
  confirmed before activation.
- **Resolution:** Acknowledgement is not resolution. Clear a finding only
  after a new exact-scope check verifies the affected condition. A
  restored-tree mismatch requires a fresh isolated restore and independent
  comparison. Retain corrective evidence; do not apply remediation
  automatically.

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

Keep #174 open. Confirm the measured storage budget, fallback recipient,
delivery channel, and summary time and coverage before any live trial.
Provisional policy adoption does not authorize a trial, scheduling, live
notifications, configuration changes, deletion, or remediation. Each remains
separately gated. No routes or timers are configured here.
