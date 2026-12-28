# Local recovery preflight (#174)

`check-local-recovery-preflight` is a manual, read-only evidence check for
one proposed deployment or teardown affecting one Artifact Memory context
scope. It does not start or authorize that operation, perform a backup or
restore, or verify recovery of an application database or configuration.
It does not accept owner exceptions; an exception is a separate policy and
audit mechanism.

```sh
artifact-memory check-local-recovery-preflight "$INTENT" "$EXPECTED" "$EVIDENCE" \
  --manifest "$SOURCE_MANIFEST" --restored-tree "$ISOLATED_TREE" --json
```

The local intent (`artifact-memory/local-recovery-intent/v1`) names the
proposed `operation_ref`, `operation` (`deploy` or `teardown`), one exact
`scope_ref`, and `affected_boundary_refs`. Include every modeled boundary
within which the operation could remove access to recovery, including shared
parents such as a storage pool when relevant. A boundary reference is an
opaque logical identifier, not a path, address, or hierarchical prefix.

The operator independently checks the location of the recovery snapshot
and supplies it as `recovery_location`: `domain` must be
`artifact-memory-context`, `endpoint_ref` must match the custody expectation,
and `snapshot_id` must match the backup observation. `boundary_refs` lists
every applicable boundary of that copy using the same identifier vocabulary.
Both lists must be nonempty, unique, and complete according to the operator's
assessment; if the mapping is unknown, ambiguous, or incomplete, do not supply
an inventory. Any common boundary blocks the preflight. Distinct endpoint
names or separate guests do not prove different boundaries. The check cannot
discover aliases, dependencies, misclassified scopes, or storage topology.

The scope must exactly match the separate custody expectation. After binding
scope, endpoint, generation, and boundary inventory, the check requires
`check-local-custody`'s verified backup, integrity, isolated restore observation
and actual tree comparison. Its cadence and limits are unchanged. Do not use
this as coverage for multiple scopes, treat a same-stack snapshot or backup
listing as recovery, or substitute application recovery evidence for vault
custody (or vice versa).

Only `recovery-evidence-verified` exits zero; all other outcomes are
`blocked`. Output contains only outcome and check codes and a fixed authority
boundary, not identifiers, filenames, digests, timestamps, or input text. The
result is for this local invocation: it is not a token, a transferable proof
about an operation, or acceptance of a destructive action. Keep input files
and any retained receipts outside Git. Supply the actual current intent and
expectations for each run; do not reuse old stdout as a preflight. The
[local owner exception audit](v0-local-owner-exception.md) is separate
and cannot change this verdict. Retention/alert policy and any separately
authorized activation remain pending.
