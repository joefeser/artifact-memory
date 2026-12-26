# Local custody check (#174, first slice)

This offline check compares explicitly supplied operator evidence for one
scope and generation. It does not contact restic, start a restore, move data,
verify issuer identity, or authorize deployment or teardown. Actual backup,
integrity checks and restoration still use the separately approved procedure
in #21. Use a fresh isolated target for the restore, never a live directory.

```sh
artifact-memory check-local-custody "$EXPECTED" "$EVIDENCE" \
  --manifest "$SOURCE_MANIFEST" --restored-tree "$ISOLATED_TREE" --json
```

All inputs and any retained receipts belong outside Git. The expected file
(schema `artifact-memory/local-custody-expectation/v1`) independently names
`scope_ref`, `endpoint_ref`, the current `source_manifest_digest` (SHA-256
over canonical manifest JSON), and `material_change_at`. The evidence file
(`artifact-memory/local-custody-evidence/v1`) contains optional `backup`,
`integrity` and `restore` observations. Every observation names the same
scope, endpoint, manifest digest and exact 64-digit `snapshot_id`. A new
snapshot cannot borrow another one's integrity or restore result. Only the
operator supplies these facts, after checking the actual process output.
They are not authenticated by this checker. See the synthetic test data for
the complete input shape. Never use paths or connection details as IDs.
Because this is an exact-generation check, a newer weekly backup alone will
report missing verification until its own evidence is available. The check
does not change the recurring cadence or prescribe restoring every backup.

The check uses the existing cadence, with inclusive limits of seven days
for backup, 30 days for monthly integrity and a conservative 90 days for
quarterly restore. A backup older than the declared material change is
stale even if it falls within seven days. An integrity check must cover the
selected snapshot data, not just a repository listing or metadata check.
Integrity and restore must follow backup; neither may be future-dated.
The endpoint observation must say `off-machine`; same-stack evidence
does not satisfy this check. This is not a claim of geographical diversity.

The restore observation requires reported content verification and an
initially empty isolated target. In addition, the checker must see the
actual restored tree and compare every admitted entry with an independently
pinned, complete manifest using the default ordinary-tree scan profile.
This checker supports no required manifest extensions: such declarations
give an `unsupported` tree status before scanning. Well-formed optional
declarations stay opaque and digest-bound; malformed declarations are invalid.
It checks relative paths, types, lengths, and file digests, not ownership,
ACLs, encryption at rest or application correctness. Keep the private
input files and tree stable during the check. Bounds: 4,096 entries and
64 MiB of file content; each JSON input is limited to 4 MiB.

The output is a code-only result: backup, integrity, restore and tree
status, with no paths, IDs, digests or timestamps. Only all four verified
checks exit zero. Missing, malformed, stale, wrong-scope, same-stack,
backup-only, altered or incomplete observations are nonzero. This is not a
release or portable custody attestation. Existing backup/restore contracts
and receipts are unchanged. No scheduling, alerts, owner exceptions,
deployment enforcement, WITS, HTTP or other integrations are part of this
slice.

For a proposed operation, the separate [local recovery
preflight](v0-local-recovery-preflight.md) adds an operator-supplied
operation boundary. This command alone cannot establish that the recovery
copy remains outside it.
