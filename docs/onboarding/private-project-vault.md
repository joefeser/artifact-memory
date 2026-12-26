# Using Artifact Memory for a private project vault

This guide is the shortest supported path from canonical private records to a
bounded context pack for a human or fresh agent. Artifact Memory remains a
provider-free local CLI. It does not discover private projects, grant access,
or authorize work.

Use owner-signed `v0.1.4` or a later release that retains this guide and the
semantic context-pack validator, and record that exact version in the private
vault README. Published `v0.1.4` is a sufficient release baseline for this
workflow; `v0.1.3` predates the validator and is not. When evaluating behavior
that has not reached an owner-signed release, pin the exact reviewed commit
instead of relying on an unreleased package version.

## Keep the public repository and private vault separate

The public Artifact Memory repository contains schemas, tooling, docs, and
synthetic fixtures. A real project vault belongs outside every Git worktree.
Do not put a vault in a public repository and rely on `.gitignore` as the
security boundary.

A recommended local layout is:

```text
~/.artifact-memory/vaults/<project-name>/
  README.md
  records/
    operations/
      <record>.json
    decisions/
      <record>.json
  generated/
    search-projection/
      records.ndjson
      records.sqlite
      projection-receipt.json
    context-pack-<purpose>/
      context-pack.json
```

`records/` contains canonical, versioned JSON records. `README.md` records
local purpose, readers, sensitivity, source policy, Artifact Memory version,
retention, and backup coverage. Everything under `generated/` is replaceable.
Generated views can still disclose private summaries, so protect them with the
same local access controls as the canonical records.

The directory name does not imply encryption or backup. Configure those
properties separately and record only accurate coverage claims.

## Capture a verification at completion

On a checkout that includes the
[#166 capture slice](https://github.com/joefeser/artifact-memory/issues/166), a
local workflow that already verifies a manifest can opt into capture on the
same command:

```bash
artifact-memory verify "$INPUT_DIR" "$MANIFEST_JSON" --capture-vault "$AM_VAULT_ROOT" --json
```

Use an existing, operator-approved POSIX vault with owner-only mode bits and
no ACL granting other users access. On macOS, use local storage that supports
ACL inspection; capture rejects any extended ACL on the vault directory or
an existing object-storage directory it will traverse, and rejects uncertain
inspection results. Place the vault outside Git worktrees and keep
it separate from the input tree (neither may contain the other). Don't
rearrange its storage layout while capture is running. Keep the command
output private too: the unchanged verification result may contain details
omitted from capture. Use `--policy` as usual for a non-default scan policy.

The hook stores only the expected and observed manifest references, tree and
policy digests, entry count, and successful verification outcome under the
vault's content-addressed `objects/` directory. It never copies the pack,
manifest, file contents, paths, or raw scan receipt, and writes no knowledge
or admission record. Capture records a verified state, not a log of every
attempt: re-verifying the same facts returns `duplicate` without another
object. A different verified state can produce a different object.

With the flag, `capture.outcome` is `captured`, `duplicate`, `failed`, or
`not-attempted` if verification did not succeed. Capture failure exits `2`
even if the main `outcome` is still `verified`. After correcting the local
storage problem, repeat the verification to retry. Without the flag,
verification behaves as before. Capture does not perform backup, sync,
disclosure, or knowledge admission; those remain separate operations. This
slice does not install a shared agent hook or contact a service.

### Opt in once for the maintained manifest check

In a private local shell, point `AM_MANIFEST_CHECK_VAULT` at an existing
approved vault using its absolute path. Then run the same manifest check
used by the platform matrix:

```bash
export AM_MANIFEST_CHECK_VAULT="$AM_VAULT_ROOT"
python3 scripts/run_manifest_conformance.py --check
```

Do not set this variable in shared CI. An unset variable leaves the command
unchanged. Capture is local and requires a clean Git checkout and the
checked-in default fixture; standalone verification and ordinary check runs
without capture do not need that opt-in. Do not edit or switch the checkout
while the check runs.

The usual receipt stays on stdout. A separate JSON line on stderr reports
`manifest_check_capture`. Capture registers the source commit, matched
receipt ID and vector-set digest, not test output, file bytes, paths, claims,
or decisions. A match captured a second time at the same commit is a
duplicate. A failed check does not capture; an invalid capture destination
or a changed source exits nonzero with a separate capture diagnostic.
Repeat the same command after correcting a transient storage failure. Keep
the result private and curate/admit any knowledge separately.

## Create one record outside the repository

Choose a private root and create it with owner-only permissions:

```bash
umask 077
AM_VAULT_ROOT="$HOME/.artifact-memory/vaults/example-project"
mkdir -p "$AM_VAULT_ROOT/records/operations" "$AM_VAULT_ROOT/generated"
chmod 700 \
  "$AM_VAULT_ROOT" \
  "$AM_VAULT_ROOT/records" \
  "$AM_VAULT_ROOT/records/operations" \
  "$AM_VAULT_ROOT/generated"
```

Create `README.md` and record the allowed readers, source scope, lifecycle,
backup status, and exact Artifact Memory release or commit. Never place
credentials in that file.

Then save a record such as the following to
`$AM_VAULT_ROOT/records/operations/relay-connectivity.json`. This example is
synthetic; a real private record must be curated from an authorized source and
must preserve honest provenance.

Keep the shell `umask 077` while generating projections and context packs, and
verify that canonical and generated files are readable only by the intended
local account.

```json
{
  "artifact_refs": [],
  "lifecycle": "accepted",
  "meaning": {
    "labels": ["connectivity", "operations"],
    "summary": "Synthetic relay failures are diagnosed by checking overlay connectivity before service health."
  },
  "provenance": [
    {
      "kind": "author",
      "source_ref": "actor://local-owner/operator"
    }
  ],
  "record_id": "record://example-project/relay-connectivity",
  "record_type": "note",
  "schema_id": "artifact-memory/knowledge-record/v3",
  "sensitivity": "private"
}
```

The record identity is logical. Do not encode a username, hostname, IP
address, mount point, filename, or provider URL into it.

## Validate, project, and search

From a shell with the `artifact-memory` command installed:

```bash
record_paths=("$AM_VAULT_ROOT"/records/*/*.json)

for record_path in "${record_paths[@]}"; do
  artifact-memory validate "$record_path" --json
done

artifact-memory project \
  "${record_paths[@]}" \
  --out "$AM_VAULT_ROOT/generated/search-projection" \
  --json

artifact-memory search \
  "$AM_VAULT_ROOT/generated/search-projection/records.sqlite" \
  "overlay connectivity" \
  --literal \
  --exclude-superseded \
  --json
```

Projection creation and every projection read fail closed when the loaded
SQLite/FTS5 runtime cannot demonstrate the required integrity behavior.
Search helps find candidate records; rank or presence in search results does
not establish truth, freshness, relevance, or authority.

## Export a bounded context pack

Choose records deliberately after checking their lifecycle, sensitivity, and
freshness. The timestamp and freshness basis below are operator assertions,
not facts inferred by Artifact Memory:

```bash
AM_SELECTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

artifact-memory context \
  "$AM_VAULT_ROOT/records/operations/relay-connectivity.json" \
  --allow-sensitivity private \
  --max-bytes 4096 \
  --selected-at "$AM_SELECTED_AT" \
  --freshness-basis "operator-reviewed-at-selection-time" \
  --support-context-schema artifact-memory/context-pack/v4 \
  --out "$AM_VAULT_ROOT/generated/context-pack-operator-startup" \
  --json

artifact-memory validate \
  "$AM_VAULT_ROOT/generated/context-pack-operator-startup/context-pack.json" \
  --json
```

Context-pack v4 records caller selection, lifecycle exclusions, sensitivity
exclusions, freshness assertions, revocation exclusions, and the byte limit.
Excluded protected identities are counted rather than disclosed. Artifact
references remain references; retrieving bytes requires separate authority.

## Fresh agent startup

Give a new agent the project path, the private vault path, the exact bounded
context-pack path, and explicit read authorization. Paste the
[fresh-agent startup template](templates/private-vault-agent-startup.md) into
the new context.

The agent should first read project `AGENTS.md` and project documentation, then
the vault README, then validate and read the bounded pack. It may read only the
specific canonical record paths separately named by the operator and should
confirm that their record IDs and revisions match the pack. It should report
the pack contract, identity, source-record-set
digest, selection time, byte bound, exclusions, freshness basis, and authority
limitations before using the context.

If the pack is missing, stale, invalid, over budget, or requests an unsupported
contract, the agent should stop and request a new bounded export. It must not
silently scan the whole vault or invent a freshness assertion.

## Leakage guardrails

Never put these in the public Artifact Memory repository, public issues, pull
requests, review comments, logs, or synthetic fixtures:

- real customer or project records;
- private hostnames, network addresses, emails, or machine-local paths;
- credentials, private keys, cookies, bearer URLs, or resolver configuration;
- raw conversations, task transcripts, attachments, exports, or artifact
  bytes;
- lightly redacted production or customer data.

Before committing public tooling changes:

```bash
git status --short --untracked-files=all
python3 scripts/public_safety_check.py
python3 scripts/run_private_vault_onboarding_slice.py --check >/dev/null
```

The repository safety scan checks tracked paths, reachable history, current
index/worktree content, and high-confidence secret patterns. The onboarding
slice adds fixture-specific checks for synthetic identity, network addresses,
emails, machine-local paths, credential fields, and raw source files. A clean
scan is a guardrail, not proof that no protected value exists. Human review and
strict physical separation remain required.

Storage does not imply backup. Expiry makes a source eligible for the governed
deletion process; it does not prove deletion from endpoints or backups and
never establishes global erasure.

## Reproduce the public synthetic proof

The checked-in proof uses only invented records and writes all generated files
to a disposable directory:

```bash
python3 scripts/run_private_vault_onboarding_slice.py --check
python3 scripts/run_private_vault_onboarding_slice.py --check --human
```

It validates three records, builds a projection, finds two operational topics,
exports a 4 KiB context-pack v4, verifies it with the independent reader, and
receipts the informational-only boundary.
