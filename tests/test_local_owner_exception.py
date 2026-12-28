from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from artifact_memory.local_owner_exception import record_local_owner_exception

ROOT = Path(__file__).resolve().parents[1]


def encode(value):
    # Construct the pins from the contract, independently of the writer.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(value):
    return "sha-256:" + hashlib.sha256(value).hexdigest()


@unittest.skipUnless(os.name == "posix", "private audit writer requires POSIX")
class LocalOwnerExceptionTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.audit = self.root / "private-audit"
        self.audit.mkdir(mode=0o700)
        self.now = datetime(2026, 2, 15, 12, tzinfo=timezone.utc)
        self.intent = {
            "schema_id": "artifact-memory/local-recovery-intent/v1",
            "operation_ref": "operation://synthetic/retire-test-revision",
            "operation": "teardown",
            "scope_ref": "scope://synthetic/example",
            "affected_boundary_refs": ["boundary://synthetic/source"],
            "recovery_location": {
                "domain": "artifact-memory-context",
                "endpoint_ref": "endpoint://synthetic/recovery",
                "snapshot_id": "a" * 64,
                "boundary_refs": ["boundary://synthetic/other"],
            },
        }
        self.expected = {
            "schema_id": "artifact-memory/local-custody-expectation/v1",
            "scope_ref": self.intent["scope_ref"],
            "endpoint_ref": self.intent["recovery_location"]["endpoint_ref"],
            "source_manifest_digest": "sha-256:" + "d" * 64,
            "material_change_at": "2026-02-14T12:00:00Z",
        }
        self.plan = b"Synthetic operation plan: retire fixture revision 2.\n"
        self.exception = {
            "schema_id": "artifact-memory/local-owner-exception/v1",
            "owner_ref": "owner://synthetic/fixture",
            **{key: self.intent[key] for key in ("operation_ref", "operation", "scope_ref")},
            "intent_digest": digest(encode(self.intent)),
            "expectation_digest": digest(encode(self.expected)),
            "operation_plan_digest": digest(self.plan),
            "reason": "Synthetic reason: recovery hardware was unavailable.",
            "issued_at": "2026-02-15T12:00:00Z",
            "expires_at": "2026-02-15T13:00:00Z",
        }
        self.inputs = tuple(self.root / name for name in ("exception.json", "intent.json", "expected.json", "plan"))

    def prepare(self):
        for path, value in zip(self.inputs, (self.exception, self.intent, self.expected, self.plan)):
            path.write_bytes(value if isinstance(value, bytes) else json.dumps(value, indent=2).encode())

    def record(self, *, when=None, directory=None):
        with patch("artifact_memory.local_owner_exception.datetime", wraps=datetime) as clock:
            clock.now.return_value = when if when is not None else self.now
            return record_local_owner_exception(*self.inputs, directory if directory is not None else self.audit)

    def assert_blocked(self, reason, **kwargs):
        result = self.record(**kwargs)
        self.assertEqual((result["outcome"], result["reason"]), ("blocked", reason))
        self.assertEqual(list(self.audit.iterdir()), [])

    def test_valid_at_issue_time_writes_digest_bound_private_receipt(self):
        self.prepare()
        result = self.record()
        self.assertEqual(result["outcome"], "matching-declaration-recorded")
        self.assertIn("issuer-unverified", result["authority_boundary"])
        output, = self.audit.iterdir()
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        receipt = json.loads(output.read_bytes())
        self.assertEqual(receipt.pop("schema_id"), "artifact-memory/local-owner-exception-audit/v1")
        receipt_id = receipt.pop("receipt_id")
        self.assertEqual(receipt_id, "owner-exception-audit://sha-256/" + digest(encode(receipt)).split(":")[1])
        self.assertEqual(receipt["exception_digest"], digest(encode(self.exception)))
        self.assertEqual(receipt["exception"], self.exception)
        self.assertEqual(receipt["evaluated_at"], self.exception["issued_at"])
        self.assertNotIn(self.plan, output.read_bytes())

    def test_exact_expiry_and_future_issue_do_not_write(self):
        self.prepare()
        self.assert_blocked("not-yet-effective", when=self.now - timedelta(seconds=1))
        self.assert_blocked("expired", when=self.now + timedelta(hours=1))
        self.assertEqual(self.record(when=self.now + timedelta(hours=1, microseconds=-1))["outcome"], "matching-declaration-recorded")

    def test_invalid_window_and_blank_reason_do_not_write(self):
        self.exception["expires_at"] = self.exception["issued_at"]
        self.prepare()
        self.assert_blocked("invalid-window")
        self.exception["reason"] = "  "
        self.prepare()
        self.assert_blocked("invalid-exception")
        self.exception["reason"] = "hidden\nline"
        self.prepare()
        self.assert_blocked("input-unavailable-or-invalid")

    def test_binding_changes_are_independently_rejected(self):
        cases = (
            ("exception", "scope_ref", "scope://synthetic/other", "scope-mismatch"),
            ("exception", "operation", "deploy", "operation-mismatch"),
            ("intent", "operation_ref", "operation://synthetic/other-revision", "operation-mismatch"),
            ("intent", "affected_boundary_refs", ["boundary://synthetic/added"], "intent-mismatch"),
            ("expected", "source_manifest_digest", "sha-256:" + "e" * 64, "expectation-mismatch"),
            ("expected", "scope_ref", "scope://synthetic/third", "intent-expectation-mismatch"),
            ("expected", "endpoint_ref", "endpoint://synthetic/third", "intent-expectation-mismatch"),
        )
        for doc, key, value, reason in cases:
            with self.subTest(doc=doc, key=key):
                obj = getattr(self, doc)
                old = deepcopy(obj[key])
                try:
                    obj[key] = value
                    self.prepare()
                    self.assert_blocked(reason)
                finally:
                    obj[key] = old
        self.prepare()
        self.inputs[3].write_bytes(self.plan.replace(b"revision 2", b"revision 3"))
        self.assert_blocked("operation-plan-mismatch")

    def test_repository_permissions_and_symlink_fail_closed(self):
        self.prepare()
        self.audit.chmod(0o755)
        self.assert_blocked("private-audit-write-failed")
        linked_worktree = self.root / "fixture-worktree"
        linked_worktree.mkdir()
        (linked_worktree / ".git").write_text("gitdir: synthetic-metadata\n")
        nested = linked_worktree / "audit"
        nested.mkdir(mode=0o700)
        self.assert_blocked("private-audit-write-failed", directory=nested)
        self.assertEqual(list(nested.iterdir()), [])
        self.audit.chmod(0o700)
        original = self.inputs[3].rename(self.root / "actual-plan")
        self.inputs[3].symlink_to(original)
        self.assert_blocked("input-unavailable-or-invalid")

    def test_existing_receipt_is_not_overwritten(self):
        self.prepare()
        self.assertEqual(self.record()["outcome"], "matching-declaration-recorded")
        output, = self.audit.iterdir()
        original = output.read_bytes()
        self.assertEqual(self.record()["reason"], "audit-receipt-already-exists")
        self.assertEqual(list(self.audit.iterdir()), [output])
        self.assertEqual(output.read_bytes(), original)

    def test_cli_outputs_only_codes_and_does_not_override_recovery_preflight(self):
        issued = datetime.now(timezone.utc) - timedelta(minutes=1)
        for key, value in (("issued_at", issued), ("expires_at", issued + timedelta(hours=1))):
            self.exception[key] = value.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.prepare()
        base = [sys.executable, "-m", "artifact_memory"]
        command = [*base, "record-local-owner-exception", *map(str, self.inputs), "--audit-dir", str(self.audit), "--json"]
        audit = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(audit.returncode, 0, audit.stdout)
        self.assertEqual(audit.stderr, "")
        for value in (*self.exception.values(), str(self.audit)):
            if value not in {"teardown"}:
                self.assertNotIn(value, audit.stdout)
        preflight = subprocess.run(
            [*base, "check-local-recovery-preflight", str(self.inputs[1]), str(self.inputs[2]),
             str(self.root / "missing-evidence"), "--json"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(preflight.returncode, 2)
        self.assertEqual(json.loads(preflight.stdout)["outcome"], "blocked")
