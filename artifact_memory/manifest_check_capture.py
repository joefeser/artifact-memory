"""Local opt-in capture for the existing manifest conformance check only."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .completion_capture import _store_completion_observation
from .validator import ValidationFailure

VAULT_SETTING = "AM_MANIFEST_CHECK_VAULT"


def _clean_source_commit(root: Path) -> str | None:
    # An inherited Git index/worktree override must not bind a different tree.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"

    def git(*args: str) -> bytes:
        return subprocess.run(
            ["git", "-c", "core.fsmonitor=false", *args], cwd=root, env=env,
            check=True, capture_output=True, timeout=10,
        ).stdout

    top = Path(os.fsdecode(git("rev-parse", "--show-toplevel").removesuffix(b"\n")))
    if top.resolve(strict=True) != root or git(
        "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none",
    ):
        return None
    # Git status alone can hide edits to assume-unchanged or skip-worktree entries.
    if any(not entry.startswith(b"H ") for entry in git("ls-files", "-v", "-z").split(b"\0") if entry):
        return None
    head = git("rev-parse", "--verify", "HEAD").strip().decode("ascii")
    return head if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head) else None


def capture_completed_manifest_check(
    root: Path,
    default_fixture: Path,
    fixture: Path,
    run_check: Callable[[], tuple[int, dict[str, Any]]],
) -> int:
    configured = os.environ.get(VAULT_SETTING)
    if configured is None:
        return run_check()[0]

    def report(status: int, **capture: Any) -> int:
        print(json.dumps({"manifest_check_capture": capture}, sort_keys=True), file=sys.stderr)
        return status

    vault = Path(configured)
    if not vault.is_absolute():
        return report(2, outcome="failed", reason="capture-vault-path-not-absolute")
    try:
        if fixture.resolve(strict=True) != default_fixture or fixture.is_symlink():
            return report(2, outcome="failed", reason="capture-requires-default-fixture")
        source = _clean_source_commit(root)
    except (OSError, UnicodeError, RuntimeError, subprocess.SubprocessError):
        return report(2, outcome="failed", reason="capture-source-unavailable")
    if source is None:
        return report(2, outcome="failed", reason="capture-requires-clean-source")

    try:
        status, receipt = run_check()
    except (OSError, UnicodeError, RecursionError, ValidationFailure):
        return report(1, outcome="not-attempted", reason="manifest-check-failed")
    if status != 0:
        return report(status, outcome="not-attempted", reason="manifest-check-failed")

    try:
        if _clean_source_commit(root) != source:
            return report(2, outcome="failed", reason="capture-source-changed")
    except (OSError, UnicodeError, RuntimeError, subprocess.SubprocessError):
        return report(2, outcome="failed", reason="capture-source-unavailable")

    capture = _store_completion_observation(vault, root, {
        "kind": "manifest-conformance-check-completion-v1",
        "check_outcome": "matched",
        "source_commit": source,
        "manifest_conformance_receipt_id": receipt["receipt_id"],
        "vector_set_digest": receipt["vector_set_digest"],
        "authority_boundary": "captured observation only; no knowledge admission or authority",
    })
    return report(2 if capture["outcome"] == "failed" else 0, **capture)
