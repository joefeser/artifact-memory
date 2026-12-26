import ctypes
import errno
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from artifact_memory.canonical import sha256_bytes
from artifact_memory.completion_capture import capture_verification
from artifact_memory.scan import make_scan_policy, scan_path, verify_path


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix", "capture requires owner-only POSIX storage")
class VerifyCompletionCaptureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.entry = self.source / "synthetic-private-name.txt"
        self.entry.write_text("synthetic private payload", encoding="utf-8")
        self.scan = self.root / "scan"
        scan = self.cli("scan", self.source, "--out", self.scan)
        self.assertEqual(scan.returncode, 0, scan.stderr)
        self.manifest = self.scan / "manifest.json"
        self.vault = self.root / "vault"
        self.vault.mkdir(mode=0o700)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "artifact_memory", *map(str, args), "--json"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )

    def verify(self, *options):
        result = self.cli("verify", self.source, self.manifest, *options)
        self.assertEqual(result.stderr, "")
        return result.returncode, json.loads(result.stdout)

    def capture(self, vault=None):
        return self.verify("--capture-vault", self.vault if vault is None else vault)

    def test_real_verify_captures_allowlisted_facts_and_exact_retry_deduplicates(self):
        status, plain = self.verify()
        self.assertEqual(status, 0)
        self.assertNotIn("capture", plain)
        self.assertEqual(list(self.vault.iterdir()), [])

        status, first = self.capture()
        self.assertEqual(status, 0)
        self.assertEqual(first["outcome"], "verified")
        self.assertEqual(first["capture"]["outcome"], "captured")
        digest = first["capture"]["digest"].removeprefix("sha-256:")
        target = self.vault / "objects" / "sha256" / digest[:2] / digest[2:]
        data = target.read_bytes()
        self.assertEqual(sha256_bytes(data), first["capture"]["digest"])
        self.assertEqual(len(data), first["capture"]["byte_size"])
        self.assertEqual(json.loads(data), {
            "kind": "filesystem-verification-completion-v1",
            "verification_outcome": "verified",
            "expected_manifest_ref": first["manifest_ref"],
            "observed_manifest_ref": first["actual_manifest_ref"],
            "tree_digest": first["receipt"]["manifest_tree_digest"],
            "policy_digest": first["receipt"]["policy_digest"],
            "accounted_entry_count": 1,
            "authority_boundary": "captured observation only; no knowledge admission or authority",
        })
        for forbidden in (str(self.root), self.entry.name, self.entry.read_text(), first["receipt"]["attempt_id"]):
            self.assertNotIn(forbidden.encode(), data)
        self.assertFalse((self.vault / "records").exists())

        status, retry = self.capture()
        self.assertEqual(status, 0)
        self.assertNotEqual(first["receipt"]["attempt_id"], retry["receipt"]["attempt_id"])
        self.assertEqual(retry["capture"]["outcome"], "duplicate")
        self.assertEqual(retry["capture"]["content_ref"], first["capture"]["content_ref"])
        self.assertEqual(list((self.vault / "objects").glob("sha256/*/*")), [target])

    def test_capture_honors_digest_bound_policy_and_distinguishes_verified_states(self):
        status, original = self.capture()
        self.assertEqual(status, 0)
        policy = make_scan_policy(exclusion_prefixes=(self.entry.name,))
        manifest, _ = scan_path(self.source, policy=policy)
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        policy_path = self.root / "policy.json"
        policy_path.write_text(json.dumps(policy), encoding="utf-8")
        status, missing = self.capture()
        self.assertEqual(status, 3)
        self.assertEqual(missing["outcome"], "policy-required")
        self.assertEqual(missing["capture"]["outcome"], "not-attempted")
        status, supplied = self.verify("--capture-vault", self.vault, "--policy", policy_path)
        self.assertEqual(status, 0)
        self.assertEqual(supplied["capture"]["outcome"], "captured")
        self.assertNotEqual(supplied["capture"]["content_ref"], original["capture"]["content_ref"])
        digest = supplied["capture"]["digest"].removeprefix("sha-256:")
        data = (self.vault / "objects" / "sha256" / digest[:2] / digest[2:]).read_bytes()
        self.assertEqual(json.loads(data)["policy_digest"], policy["policy_digest"])
        self.assertEqual(json.loads(data)["accounted_entry_count"], 0)
        self.assertNotIn(self.entry.name.encode(), data)

    def test_modified_input_does_not_capture(self):
        self.entry.write_text("synthetic changed payload", encoding="utf-8")
        status, result = self.capture()
        self.assertEqual(status, 2)
        self.assertEqual(result["outcome"], "digest-mismatch")
        self.assertEqual(result["capture"]["outcome"], "not-attempted")
        self.assertEqual(list(self.vault.iterdir()), [])

    def test_missing_manifest_does_not_capture(self):
        self.manifest.unlink()
        status, result = self.capture()
        self.assertEqual(status, 2)
        self.assertEqual(result["outcome"], "rejected")
        self.assertEqual(result["capture"]["outcome"], "not-attempted")
        self.assertEqual(list(self.vault.iterdir()), [])

    def test_missing_vault_receipts_capture_failure_without_erasing_verification(self):
        missing = self.root / "missing"
        status, result = self.capture(missing)
        self.assertEqual(status, 2)
        self.assertEqual(result["outcome"], "verified")
        self.assertEqual(result["capture"], {"outcome": "failed", "reason": "capture-vault-unavailable"})
        self.assertFalse(missing.exists())

    def test_git_worktree_and_source_destinations_are_rejected(self):
        self.source.chmod(0o700)
        worktree = self.root / "worktree"
        worktree.mkdir()
        (worktree / ".git").write_text("gitdir: synthetic-metadata\n", encoding="utf-8")
        nested = worktree / "vault"
        nested.mkdir(mode=0o700)
        nested_source = self.source / "nested-vault"
        nested_source.mkdir(mode=0o700)
        refreshed = self.cli("scan", self.source, "--out", self.scan)
        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        for destination in (self.root, self.source, nested_source, nested):
            with self.subTest(destination=destination.name):
                status, result = self.capture(destination)
                self.assertEqual(status, 2)
                self.assertEqual(result["outcome"], "verified")
                self.assertEqual(result["capture"], {"outcome": "failed", "reason": "capture-vault-unsafe"})
                self.assertFalse((destination / "objects").exists())

    def test_shared_vault_and_redirected_object_directory_are_rejected(self):
        self.vault.chmod(0o750)
        status, result = self.capture()
        self.assertEqual(status, 2)
        self.assertEqual(result["capture"]["reason"], "capture-vault-unsafe")
        self.vault.chmod(0o700)
        outside = self.root / "outside"
        outside.mkdir()
        (self.vault / "objects").symlink_to(outside, target_is_directory=True)
        status, result = self.capture()
        self.assertEqual(status, 2)
        self.assertEqual(result["capture"]["reason"], "capture-vault-unsafe")
        self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS extended ACLs")
    def test_macos_rejects_acl_on_owner_mode_capture_root_and_object_directory(self):
        objects = self.vault / "objects"
        objects.mkdir(mode=0o700)
        for directory in (self.vault, objects):
            with self.subTest(directory=directory.name):
                subprocess.run(
                    ["/bin/chmod", "+a", "everyone allow list,search,readattr", directory],
                    check=True, capture_output=True,
                )
                try:
                    self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
                    status, result = self.capture()
                    self.assertEqual(status, 2)
                    self.assertEqual(result["outcome"], "verified")
                    self.assertEqual(result["capture"], {"outcome": "failed", "reason": "capture-vault-unsafe"})
                    self.assertEqual(list(objects.iterdir()), [])
                finally:
                    subprocess.run(["/bin/chmod", "-N", directory], check=True, capture_output=True)

        status, result = self.capture()
        self.assertEqual(status, 0)
        self.assertEqual(result["capture"]["outcome"], "captured")

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS extended ACLs")
    def test_macos_acl_inspection_failure_does_not_capture(self):
        verified = verify_path(self.source, json.loads(self.manifest.read_text(encoding="utf-8")))
        self.assertEqual(verified["outcome"], "verified")
        native = mock.Mock()

        def failed_lookup(fd, acl_type):
            ctypes.set_errno(errno.EIO)
            return None

        native.acl_get_fd_np.side_effect = failed_lookup
        with mock.patch("artifact_memory.completion_capture.ctypes.CDLL", return_value=native):
            self.assertEqual(capture_verification(self.vault, self.source, verified), {
                "outcome": "failed", "reason": "capture-vault-unsafe",
            })
        native.acl_get_fd_np.assert_called_once()
        native.acl_free.assert_not_called()
        self.assertEqual(list(self.vault.iterdir()), [])

    def test_damaged_existing_capture_is_not_a_duplicate(self):
        self.assertEqual(self.capture()[0], 0)
        target, = (self.vault / "objects").glob("sha256/*/*")
        damaged = b"x" * target.stat().st_size
        target.write_bytes(damaged)
        status, result = self.capture()
        self.assertEqual(status, 2)
        self.assertEqual(result["outcome"], "verified")
        self.assertEqual(result["capture"]["outcome"], "failed")
        self.assertEqual(result["capture"]["diagnostics"], ["existing-object-integrity-failed"])
        self.assertEqual(target.read_bytes(), damaged)
