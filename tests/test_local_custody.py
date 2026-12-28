from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import patch
import subprocess
import sys
import tempfile
import unittest

from artifact_memory.canonical import canonical_bytes, sha256_bytes
from artifact_memory.local_custody import assess_local_custody, check_local_recovery_preflight
from artifact_memory.scan import scan_path


ROOT = Path(__file__).resolve().parents[1]


class LocalCustodyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.tree = self.root / "restored"
        self.tree.mkdir()
        (self.tree / "example.txt").write_bytes(b"newly authored synthetic evidence\n")
        self.manifest, scan = scan_path(self.tree)
        self.assertEqual(scan["outcome"], "complete")
        self.now = datetime(2026, 2, 8, 12, tzinfo=timezone.utc)
        identity = {
            "scope_ref": "scope://synthetic/continuity",
            "endpoint_ref": "endpoint://synthetic/custodian",
            "source_manifest_digest": sha256_bytes(canonical_bytes(self.manifest)),
        }
        self.expectation = {
            **identity, "schema_id": "artifact-memory/local-custody-expectation/v1",
            "material_change_at": "2026-02-01T12:00:00Z",
        }
        observed = {**identity, "snapshot_id": "a" * 64, "observed_at": "2026-02-01T12:00:00Z", "outcome": "verified"}
        self.evidence = {
            "schema_id": "artifact-memory/local-custody-evidence/v1",
            "backup": {**observed, "custody": "off-machine"},
            "integrity": {**observed, "coverage": "selected-snapshot-data"},
            "restore": {**observed, "isolated": True, "target_initially_empty": True},
        }

    def assess(self, *, expectation=None, evidence=None, tree=True):
        return assess_local_custody(
            self.expectation if expectation is None else expectation,
            self.evidence if evidence is None else evidence,
            now=self.now, manifest=self.manifest, restored_tree=self.tree if tree else None,
        )

    def test_exact_week_boundary_and_one_second_stale(self):
        self.assertEqual(self.assess()["outcome"], "verified")
        self.now = self.now.replace(second=1)
        self.assertEqual(self.assess()["backup"], "stale")
        self.assertEqual(self.assess()["outcome"], "not-verified")

    def test_material_change_newer_than_backup(self):
        self.assertEqual(self.assess()["backup"], "verified")
        self.expectation["material_change_at"] = "2026-02-01T12:00:01Z"
        self.assertEqual(self.assess()["backup"], "stale")

    def test_scope_endpoint_manifest_and_generation_are_separate_bindings(self):
        for key, bad, status in (
            ("scope_ref", "scope://synthetic/other", "wrong-scope"),
            ("endpoint_ref", "endpoint://synthetic/other", "wrong-scope"),
            ("source_manifest_digest", "sha-256:" + "b" * 64, "wrong-scope"),
            ("snapshot_id", "b" * 64, "wrong-generation"),
        ):
            with self.subTest(key=key):
                evidence = deepcopy(self.evidence)
                evidence["restore"][key] = bad
                self.assertEqual(self.assess(evidence=evidence)["restore"], status)
                self.assertEqual(self.assess(evidence=evidence)["tree"], "not-checked")

    def test_same_stack_backup_only_and_missing(self):
        only = {key: self.evidence[key] for key in ("schema_id", "backup")}
        self.assertEqual(self.assess(evidence=only)["restore"], "missing")
        self.evidence["backup"]["custody"] = "same-stack"
        self.assertEqual(self.assess()["backup"], "same-stack")
        missing = assess_local_custody(self.expectation, None, now=self.now)
        self.assertEqual(missing["backup"], "missing")

    def test_metadata_only_and_non_isolated_are_not_verification(self):
        self.evidence["integrity"]["coverage"] = "metadata-only"
        self.assertEqual(self.assess()["integrity"], "not-verified")
        self.evidence["restore"]["target_initially_empty"] = False
        self.assertEqual(self.assess()["restore"], "not-isolated")

    def test_invalid_chronology_and_timestamp_shape(self):
        for time in ("2026-01-31T12:00:00Z", "2026-02-08T12:00:01Z", "2026-02-01T12:00:00+00:00", []):
            with self.subTest(time=time):
                self.evidence["restore"]["observed_at"] = time
                self.assertEqual(self.assess()["restore"], "invalid")

    def test_integrity_and_restore_report_independent_age(self):
        start = datetime(2026, 2, 1, 12, tzinfo=timezone.utc)
        for kind, days in (("integrity", 30), ("restore", 90)):
            with self.subTest(kind=kind):
                self.now = start + timedelta(days=days)
                self.assertEqual(self.assess()[kind], "verified")
                self.now += timedelta(seconds=1)
                self.assertEqual(self.assess()[kind], "stale")
                self.assertEqual(self.assess()["outcome"], "not-verified")

    def test_tree_is_required_and_rejects_altered_bytes_and_extra_entries(self):
        self.assertEqual(self.assess(tree=False)["tree"], "missing")
        target = self.tree / "example.txt"
        original = target.read_bytes()
        target.write_bytes(b"X" + original[1:])
        self.assertEqual(self.assess()["tree"], "tree-mismatch")
        target.write_bytes(original)
        (self.tree / "unlisted-empty").mkdir()
        self.assertEqual(self.assess()["tree"], "tree-mismatch")

    def test_changed_manifest_is_detected_before_reading_tree(self):
        (self.tree / "extra").mkdir()
        self.manifest, scan = scan_path(self.tree)
        self.assertEqual(scan["outcome"], "complete")
        self.assertEqual(self.assess()["tree"], "manifest-mismatch")

    def pin_extended_manifest(self, declaration):
        payload = {key: value for key, value in self.manifest.items() if key not in {"manifest_id", "tree_digest"}}
        payload["extensions"] = {"https://synthetic.example/restore-proof": declaration}
        self.manifest.update(
            extensions=payload["extensions"],
            manifest_id="manifest://" + sha256_bytes(canonical_bytes(payload)).removeprefix("sha-256:"),
        )
        digest = sha256_bytes(canonical_bytes(self.manifest))
        self.expectation["source_manifest_digest"] = digest
        for kind in ("backup", "integrity", "restore"):
            self.evidence[kind]["source_manifest_digest"] = digest

    def test_unknown_required_manifest_extension_blocks_before_reading_tree(self):
        self.pin_extended_manifest({"version": "v1", "required": True, "value": {}})
        with patch("artifact_memory.local_custody.scan_path", wraps=scan_path) as scan:
            result = self.assess()
        self.assertEqual(result["restore"], "verified")
        self.assertEqual(result["tree"], "unsupported")
        self.assertEqual(result["outcome"], "not-verified")
        scan.assert_not_called()

    def test_unknown_optional_manifest_extension_stays_opaque(self):
        self.pin_extended_manifest({"version": "v1", "required": False, "value": {}})
        source = deepcopy(self.manifest)
        self.assertEqual(self.assess()["outcome"], "verified")
        self.assertEqual(self.manifest, source)

    def test_malformed_manifest_extension_is_invalid(self):
        self.pin_extended_manifest({"version": "v1", "required": True})
        self.assertEqual(self.assess()["tree"], "invalid")
        self.assertEqual(self.assess()["outcome"], "not-verified")

    def test_tree_containing_unexpected_link_is_incomplete(self):
        try:
            (self.tree / "alias").symlink_to("example.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links unavailable")
        self.assertEqual(self.assess()["tree"], "incomplete")

    def test_cli_missing_evidence_and_malformed_input_never_echo_private_fields(self):
        expected = self.root / "do-not-echo-expectation.json"
        evidence = self.root / "do-not-echo-evidence.json"
        expected.write_bytes(canonical_bytes(self.expectation))
        command = [sys.executable, "-m", "artifact_memory", "check-local-custody", str(expected), str(evidence), "--json"]
        absent = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)
        self.assertEqual(absent.returncode, 2)
        self.assertEqual(json.loads(absent.stdout)["backup"], "missing")
        evidence.write_text('{"unexpected-private-field": 1, "unexpected-private-field": 2}', encoding="utf-8")
        malformed = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)
        self.assertEqual(malformed.returncode, 2)
        self.assertEqual(json.loads(malformed.stdout)["reason"], "input-unavailable-or-invalid")
        for result in (absent, malformed):
            self.assertNotIn("do-not-echo", result.stdout + result.stderr)
            self.assertNotIn("unexpected-private-field", result.stdout + result.stderr)

    def preflight_fixture(self):
        stamp = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        expected, evidence = deepcopy(self.expectation), deepcopy(self.evidence)
        expected["material_change_at"] = stamp
        for kind in ("backup", "integrity", "restore"):
            evidence[kind]["observed_at"] = stamp
        intent = {
            "schema_id": "artifact-memory/local-recovery-intent/v1",
            "operation_ref": "operation://synthetic/retire-test-scope",
            "operation": "teardown",
            "scope_ref": expected["scope_ref"],
            "affected_boundary_refs": ["boundary://synthetic/affected-guest", "boundary://synthetic/shared-pool"],
            "recovery_location": {
                "domain": "artifact-memory-context",
                "endpoint_ref": expected["endpoint_ref"],
                "snapshot_id": evidence["backup"]["snapshot_id"],
                "boundary_refs": ["boundary://synthetic/recovery-guest", "boundary://synthetic/recovery-pool"],
            },
        }
        return intent, expected, evidence

    def write_preflight(self, intent, expected, evidence):
        paths = tuple(self.root / name for name in ("private-intent", "private-expectation", "private-evidence", "private-manifest"))
        for path, data in zip(paths, (intent, expected, evidence, self.manifest)):
            path.write_bytes(canonical_bytes(data))
        return paths

    def test_preflight_cli_distinguishes_external_recovery_and_shared_parent(self):
        intent, expected, evidence = self.preflight_fixture()
        paths = self.write_preflight(intent, expected, evidence)
        command = [
            sys.executable, "-m", "artifact_memory", "check-local-recovery-preflight",
            *map(str, paths[:3]), "--manifest", str(paths[3]), "--restored-tree", str(self.tree), "--json",
        ]
        expected_codes = [
            (["boundary://synthetic/recovery-guest", "boundary://synthetic/recovery-pool"], 0, "recovery-evidence-verified", None),
            (["boundary://synthetic/recovery-guest", "boundary://synthetic/shared-pool"], 2, "blocked", "recovery-inside-operation-boundary"),
        ]
        for boundaries, exit_code, outcome, reason in expected_codes:
            with self.subTest(outcome=outcome):
                intent["recovery_location"]["boundary_refs"] = boundaries
                self.write_preflight(intent, expected, evidence)
                cli = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)
                self.assertEqual(cli.returncode, exit_code, cli.stderr)
                receipt = json.loads(cli.stdout)
                self.assertEqual(receipt["outcome"], outcome)
                self.assertEqual(receipt.get("reason"), reason)
                self.assertIn("not approval", receipt["authority_boundary"])
                if exit_code == 0:
                    self.assertEqual(receipt["tree"], "verified")
                self.assertEqual(cli.stderr, "")
                for private_value in ("synthetic", "private-", str(self.tree), "a" * 64, expected["source_manifest_digest"], expected["material_change_at"]):
                    self.assertNotIn(private_value, cli.stdout)

    def test_preflight_rejects_mismatched_bindings_and_application_recovery(self):
        for container, field, value, reason in (
            (None, "scope_ref", "scope://synthetic/other", "wrong-operation-scope"),
            ("recovery_location", "endpoint_ref", "endpoint://synthetic/other", "wrong-recovery-endpoint"),
            ("recovery_location", "snapshot_id", "b" * 64, "wrong-recovery-generation"),
            ("recovery_location", "domain", "application-database", "intent-unavailable-or-invalid"),
            ("recovery_location", "boundary_refs", [], "intent-unavailable-or-invalid"),
            (None, "affected_boundary_refs", ["boundary://synthetic/shared-pool"] * 2, "intent-unavailable-or-invalid"),
            (None, "owner_exception", {"reason": "fixture only"}, "intent-unavailable-or-invalid"),
        ):
            with self.subTest(field=field, value=value):
                intent, expected, evidence = self.preflight_fixture()
                target = intent if container is None else intent[container]
                target[field] = value
                paths = self.write_preflight(intent, expected, evidence)
                with patch("artifact_memory.local_custody.scan_path", wraps=scan_path) as scan:
                    result = check_local_recovery_preflight(*paths, self.tree)
                self.assertEqual(result["outcome"], "blocked")
                self.assertEqual(result["reason"], reason)
                scan.assert_not_called()

    def test_preflight_never_substitutes_custody_observation_for_recovery(self):
        for case, field, status in (
            ("missing", "backup", "missing"),
            ("backup-only", "restore", "missing"),
            ("same-stack", "backup", "same-stack"),
            ("stale-backup", "backup", "stale"),
            ("wrong-observation-scope", "restore", "wrong-scope"),
            ("tree-unavailable", "tree", "missing"),
        ):
            with self.subTest(case=case):
                intent, expected, evidence = self.preflight_fixture()
                tree = self.tree
                if case == "backup-only":
                    evidence.pop("restore")
                elif case == "same-stack":
                    evidence["backup"]["custody"] = "same-stack"
                elif case == "stale-backup":
                    evidence["backup"]["observed_at"] = "2026-01-01T00:00:00Z"
                elif case == "wrong-observation-scope":
                    evidence["restore"]["scope_ref"] = "scope://synthetic/other"
                elif case == "tree-unavailable":
                    tree = None
                paths = self.write_preflight(intent, expected, evidence)
                if case == "missing":
                    paths[2].unlink()
                result = check_local_recovery_preflight(*paths, tree)
                self.assertEqual(result["outcome"], "blocked")
                self.assertEqual(result[field], status)
