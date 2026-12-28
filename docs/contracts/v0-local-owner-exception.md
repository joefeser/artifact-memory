# Local owner exception audit (#174)

Use this command only after the owner personally approves an exception to
the recovery policy through a separate, trusted process. This command
checks the owner-declared record and records the match locally. It does not
authenticate the owner, approve or execute the operation, or turn a failed
recovery preflight into a pass. A context pack, passing check, or conversation
summary cannot supply approval.

```sh
artifact-memory record-local-owner-exception "$EXCEPTION" "$INTENT" \
  "$EXPECTED" "$OPERATION_PLAN" --audit-dir "$PRIVATE_AUDIT_DIR" --json
```

Prepare the current intent and custody expectation independently from the
exception. The exact operation plan is a nonempty local file; it should
describe the actual target and planned change, including pinned revisions
where applicable. No plan text is parsed, executed, or copied. An unchanged
plan cannot stand in for a change made outside the recorded plan.

The versioned exception record contains `owner_ref`, `operation_ref`,
`operation`, `scope_ref`, `intent_digest`, `expectation_digest`,
`operation_plan_digest`, `reason`, `issued_at`, and `expires_at`. The owner
must confirm these bindings before approving. The intent and expectation
digests are SHA-256 of canonical JSON (sorted keys, no extra whitespace,
UTF-8); the plan digest is SHA-256 of its exact file bytes. Use the
`sha-256:` prefix. JSON formatting and key order do not affect binding;
array order and every value do. The intent and expectation must also agree
on scope and recovery endpoint. The reason must be nonblank, single-line,
and no longer than 512 characters. All times use whole-second UTC
(`YYYY-MM-DDTHH:MM:SSZ`); the record matches only while
`issued_at <= now < expires_at`, using the local clock.

Use an existing, owner-controlled directory outside Git, with no group or
other Unix permissions (for example, mode `0700`). The writer requires
POSIX ownership, permissions, and hard links. Use a private local volume;
permissions alone do not imply encryption or exclude administrators,
shared ACLs, backups, or synced storage. Keep inputs and receipts outside
Git, and do not point this command into a shared or synced directory. The
tool rejects Git worktree destinations; it cannot discover every external
replication or export policy.

Exit zero means a matching exception was recorded. The audit receipt
contains the exact exception digest, owner-declared identity, operation,
scope, digests, reason, expiry, and time of evaluation; its digest-derived
ID detects accidental changes, not forgery. The receipt is written with
mode `0600`, without replacing an existing file. Invalid or mismatched
inputs do not write a receipt. Stdout contains only status codes and a fixed
authority disclaimer, never private values or the receipt filename.

This slice does not define revocation, one-time consumption, authoritative
time, or live enforcement. Do not use the receipt as an execution token.
Retention and alert policy, and any activation, remain separate decisions.
