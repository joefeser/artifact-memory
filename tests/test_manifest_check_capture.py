import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from artifact_memory.canonical import sha256_bytes
from artifact_memory.manifest_check_capture import VAULT_SETTING, capture_completed_manifest_check

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix" and shutil.which("git"), "requires local POSIX capture and Git")
class ManifestCheckCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name).resolve()
        cls.repo = cls.root / "source"
        cls.repo.mkdir()
        cls.fixture = cls.repo / "fixtures" / "synthetic" / "manifests" / "v1"
        cls.fixture.parent.mkdir(parents=True)
        shutil.copytree(ROOT / cls.fixture.relative_to(cls.repo), cls.fixture)
        shutil.copytree(ROOT / "artifact_memory", cls.repo / "artifact_memory", ignore=shutil.ignore_patterns("__pycache__"))
        (cls.repo / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts" / "run_manifest_conformance.py", cls.repo / "scripts" / "run_manifest_conformance.py")
        cls.git("init", "-q")
        cls.git("add", ".")
        cls.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "Fixture")
        cls.head = cls.git("rev-parse", "HEAD").strip()

    @classmethod
    def git(cls, *args):
        return subprocess.run(["git", *args], cwd=cls.repo, check=True, capture_output=True, text=True).stdout

    def setUp(self):
        vault = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(vault.cleanup)
        self.vault = Path(vault.name)

    def cli(self, *args, setting=True):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop(VAULT_SETTING, None)
        if setting:
            env[VAULT_SETTING] = str(self.vault)
        return subprocess.run(
            [sys.executable, "scripts/run_manifest_conformance.py", *args],
            cwd=self.repo, env=env, capture_output=True, text=True, timeout=30,
        )

    def test_normal_check_captures_exact_receipt_and_duplicate_is_stable(self):
        plain = self.cli("--check", setting=False)
        self.assertEqual((plain.returncode, plain.stderr), (0, ""))
        unchecked = self.cli()
        self.assertEqual((unchecked.returncode, unchecked.stderr), (0, ""))
        self.assertEqual(list(self.vault.iterdir()), [])

        first = self.cli("--check")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, plain.stdout)
        receipt = json.loads(first.stdout)
        capture = json.loads(first.stderr)["manifest_check_capture"]
        self.assertEqual(capture["outcome"], "captured")
        target, = self.vault.glob("objects/sha256/*/*")
        data = target.read_bytes()
        self.assertEqual(sha256_bytes(data), capture["digest"])
        self.assertEqual(json.loads(data), {
            "kind": "manifest-conformance-check-completion-v1",
            "check_outcome": "matched",
            "source_commit": self.head,
            "manifest_conformance_receipt_id": receipt["receipt_id"],
            "vector_set_digest": receipt["vector_set_digest"],
            "authority_boundary": "captured observation only; no knowledge admission or authority",
        })
        self.assertFalse((self.vault / "records").exists())
        retry = self.cli("--check", "--format", "markdown")
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(retry.stdout, (self.fixture / "receipt.md").read_text(encoding="utf-8"))
        duplicate = json.loads(retry.stderr)["manifest_check_capture"]
        self.assertEqual(duplicate["outcome"], "duplicate")
        self.assertEqual(duplicate["content_ref"], capture["content_ref"])
        self.assertEqual(list(self.vault.glob("objects/sha256/*/*")), [target])

    def test_dirty_source_does_not_capture(self):
        untracked = self.repo / "synthetic-untracked.txt"
        untracked.write_text("unbound input", encoding="utf-8")
        self.addCleanup(untracked.unlink)
        checked = self.cli("--check")
        self.assertEqual(checked.returncode, 2)
        self.assertIn("capture-requires-clean-source", checked.stderr)
        self.assertEqual(list(self.vault.iterdir()), [])

    def test_index_flag_cannot_hide_unbound_source(self):
        path = self.fixture / "vectors.json"
        relative = path.relative_to(self.repo).as_posix()
        original = path.read_bytes()
        self.git("update-index", "--assume-unchanged", relative)
        try:
            path.write_bytes(original + b"\n")
            self.assertEqual(self.git("status", "--porcelain"), "")
            checked = self.cli("--check")
            self.assertEqual(checked.returncode, 2)
            self.assertIn("capture-requires-clean-source", checked.stderr)
            self.assertEqual(list(self.vault.iterdir()), [])
        finally:
            path.write_bytes(original)
            self.git("update-index", "--no-assume-unchanged", relative)

    def test_nondefault_fixture_does_not_capture(self):
        with tempfile.TemporaryDirectory(dir=self.root) as temporary:
            copy = Path(temporary) / "fixture"
            shutil.copytree(self.fixture, copy)
            checked = self.cli("--check", "--fixture", str(copy))
        self.assertEqual(checked.returncode, 2)
        self.assertIn("capture-requires-default-fixture", checked.stderr)
        self.assertEqual(list(self.vault.iterdir()), [])

    def test_failed_check_and_source_change_do_not_capture(self):
        with mock.patch.dict(os.environ, {VAULT_SETTING: str(self.vault)}):
            with mock.patch("sys.stderr") as errors:
                status = capture_completed_manifest_check(self.repo, self.fixture, self.fixture, lambda: (1, {}))
                self.assertEqual(status, 1)
                self.assertIn("manifest-check-failed", repr(errors.write.call_args_list))
            with (
                mock.patch("artifact_memory.manifest_check_capture._clean_source_commit", side_effect=[self.head, None]),
                mock.patch("sys.stderr") as errors,
            ):
                status = capture_completed_manifest_check(self.repo, self.fixture, self.fixture, lambda: (0, {}))
                self.assertEqual(status, 2)
                self.assertIn("capture-source-changed", repr(errors.write.call_args_list))
        self.assertEqual(list(self.vault.iterdir()), [])

    def test_unavailable_vault_fails_without_losing_the_verified_receipt(self):
        self.vault /= "missing"
        checked = self.cli("--check")
        self.assertEqual(checked.returncode, 2)
        self.assertEqual(json.loads(checked.stdout)["outcome"], "complete")
        self.assertIn("capture-vault-unavailable", checked.stderr)
        self.assertFalse(self.vault.exists())
