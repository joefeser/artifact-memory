"""Synthetic policy rehearsal only. No runtime command, I/O hooks, or activation."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from artifact_memory.canonical import canonical_bytes, sha256_bytes
from artifact_memory.local_custody import assess_local_custody
from artifact_memory.scan import scan_path


NOW = datetime(2026, 2, 8, 12, tzinfo=timezone.utc)
SCOPE = "scope://synthetic/fixture"
ENDPOINT = "endpoint://synthetic/archive"
SNAPSHOT = "a" * 64
EXPIRED = NOW - timedelta(seconds=1)


def preview(result):
    checks = ("backup", "integrity", "restore", "tree")
    if result.get("outcome") == "verified" and all(result.get(check) == "verified" for check in checks):
        return {"severity": "clear", "action": "none"}
    if result.get("backup") == "same-stack" or result.get("tree") == "tree-mismatch":
        return {"severity": "urgent", "action": "inspect-recovery-before-relying-on-it"}
    return {"severity": "attention", "action": "inspect-local-custody-evidence"}


def retention_review(candidate, off_machine, last_good, *, inventory_checked=True,
                     hold=False, approved_expiry=EXPIRED):
    """Exercise proposed rules on a complete same-scope synthetic inventory."""
    if hold is not False:
        return "keep-hold-or-unknown"
    if not inventory_checked or candidate not in off_machine or last_good not in off_machine:
        return "keep-unverified-inventory"
    if candidate == last_good:
        return "keep-last-known-good"
    if len(set(off_machine) - {candidate}) < 2:
        return "keep-generation-floor"
    if approved_expiry is None or NOW < approved_expiry:
        return "keep-no-effective-expiry"
    return "manual-review-only"


class DraftRetentionPolicyTests(unittest.TestCase):
    def test_expiry_allows_only_manual_review_at_the_boundary(self):
        args = ("older", ("older", "restored", "latest"), "restored")
        self.assertEqual(retention_review(*args), "manual-review-only")
        self.assertEqual(retention_review(*args, approved_expiry=NOW), "manual-review-only")
        self.assertEqual(retention_review(*args, approved_expiry=NOW + timedelta(seconds=1)), "keep-no-effective-expiry")
        self.assertEqual(retention_review(*args, approved_expiry=None), "keep-no-effective-expiry")

    def test_last_known_good_stays_protected_even_with_newer_generations(self):
        self.assertEqual(
            retention_review("restored", ("older", "restored", "latest"), "restored"),
            "keep-last-known-good",
        )

    def test_floor_counts_distinct_off_machine_generations(self):
        # A second copy of "restored" is not a second generation. A same-stack
        # copy does not enter the off-machine inventory in the first place.
        for copies in (("older", "restored"), ("older", "restored", "restored")):
            with self.subTest(copies=copies):
                self.assertEqual(retention_review("older", copies, "restored"), "keep-generation-floor")
        self.assertEqual(
            retention_review("older", ("older", "restored", "latest"), "restored"),
            "manual-review-only",
        )

    def test_hold_and_unknown_inventory_keep_the_candidate(self):
        args = ("older", ("older", "restored", "latest"), "restored")
        for hold in (True, None):
            with self.subTest(hold=hold):
                self.assertEqual(retention_review(*args, hold=hold), "keep-hold-or-unknown")
        self.assertEqual(retention_review(*args, inventory_checked=False), "keep-unverified-inventory")
        self.assertEqual(retention_review("older", args[1], None), "keep-unverified-inventory")
        self.assertEqual(retention_review("unlisted", args[1], "restored"), "keep-unverified-inventory")


class DraftAlertPolicyTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.file = self.root / "private-example.txt"
        self.file.write_bytes(b"Synthetic content retained for a test.\n")
        self.manifest, scan = scan_path(self.root)
        self.assertEqual(scan["outcome"], "complete")
        self.identity = dict(
            scope_ref=SCOPE, endpoint_ref=ENDPOINT,
            source_manifest_digest=sha256_bytes(canonical_bytes(self.manifest)),
        )
        self.expected = self.identity | dict(
            schema_id="artifact-memory/local-custody-expectation/v1",
            material_change_at="2026-02-01T12:00:00Z",
        )
        common = self.identity | dict(snapshot_id=SNAPSHOT, observed_at="2026-02-01T12:00:00Z", outcome="verified")
        self.evidence = {
            "schema_id": "artifact-memory/local-custody-evidence/v1",
            "backup": common | {"custody": "off-machine"},
            "integrity": common | {"coverage": "selected-snapshot-data"},
            "restore": common | {"isolated": True, "target_initially_empty": True},
        }

    def classify(self, evidence, *, now=NOW, expected=None):
        result = assess_local_custody(
            self.expected if expected is None else expected, evidence,
            now=now, manifest=self.manifest, restored_tree=self.root,
        )
        # Even if the local result carries extra diagnostic fields, the
        # preview constructs a fixed message without forwarding them.
        details = [SCOPE, ENDPOINT, SNAPSHOT, *self.identity.values(), str(self.file), "synthetic free-form reason",
                   self.expected["material_change_at"]]
        notice = preview(result | {"diagnostic": details})
        self.assertEqual(set(notice), {"severity", "action"})
        for private_value in details:
            self.assertNotIn(private_value, json.dumps(notice))
        return result, notice

    def test_exact_cadence_then_week_expired_or_material_change(self):
        _, clear = self.classify(self.evidence)
        self.assertEqual(clear, {"severity": "clear", "action": "none"})
        for options in (
            {"now": NOW + timedelta(seconds=1)},
            {"expected": self.expected | {"material_change_at": "2026-02-01T12:00:01Z"}},
        ):
            with self.subTest(options=options):
                result, notice = self.classify(self.evidence, **options)
                self.assertEqual(result["backup"], "stale")
                self.assertEqual(notice, {"severity": "attention", "action": "inspect-local-custody-evidence"})

    def test_evidence_gaps_are_not_clean_and_do_not_claim_cadence_violations(self):
        backup_only = {key: self.evidence[key] for key in ("schema_id", "backup")}
        wrong_scope = deepcopy(self.evidence)
        wrong_scope["restore"]["scope_ref"] = "scope://synthetic/other"
        wrong_generation = deepcopy(self.evidence)
        wrong_generation["restore"]["snapshot_id"] = "b" * 64
        for evidence, check, status in (
            (None, "backup", "missing"), (backup_only, "restore", "missing"),
            (wrong_scope, "restore", "wrong-scope"), (wrong_generation, "restore", "wrong-generation"),
        ):
            with self.subTest(check=check, status=status):
                result, notice = self.classify(evidence)
                self.assertEqual(result[check], status)
                self.assertEqual(notice, {"severity": "attention", "action": "inspect-local-custody-evidence"})

    def test_same_stack_and_changed_restored_bytes_are_urgent(self):
        same_stack = deepcopy(self.evidence)
        same_stack["backup"]["custody"] = "same-stack"
        result, notice = self.classify(same_stack)
        self.assertEqual(result["backup"], "same-stack")
        self.assertEqual(notice, {"severity": "urgent", "action": "inspect-recovery-before-relying-on-it"})
        self.file.write_bytes(b"synthetic content retained for a test.\n")
        result, changed_notice = self.classify(self.evidence)
        self.assertEqual(result["tree"], "tree-mismatch")
        self.assertEqual(changed_notice, notice)

    def test_exception_receipt_cannot_substitute_for_verified_custody(self):
        self.assertEqual(
            preview({"schema_id": "artifact-memory/local-owner-exception-audit/v1",
                     "outcome": "matching-declaration-recorded"}),
            {"severity": "attention", "action": "inspect-local-custody-evidence"},
        )
