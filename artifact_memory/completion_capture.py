"""Opt-in, local capture of a completed filesystem verification."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, sha256_bytes
from .vault import register_bytes


def _private_destination(vault: Path, source: Path, digest: str) -> Path | None:
    # This slice supports owner-only POSIX vaults. Mode bits are not a Windows ACL check.
    if os.name != "posix" or vault.is_symlink():
        return None
    root = vault.resolve(strict=True)
    source = source.resolve(strict=True)
    source_metadata = source.stat()
    root_metadata = root.stat()
    if any(os.path.samestat(parent.stat(), root_metadata) for parent in source.parents):
        return None
    for ancestor in (root, *root.parents):
        if os.path.samestat(ancestor.stat(), source_metadata):
            return None
        if os.path.lexists(ancestor / ".git") or (
            (ancestor / "HEAD").is_file()
            and (ancestor / "objects").is_dir()
            and (ancestor / "refs").is_dir()
        ):
            return None
    if not stat.S_ISDIR(root_metadata.st_mode) or root_metadata.st_uid != os.getuid() or root_metadata.st_mode & 0o077:
        return None
    # Registration follows parents when writing. Reject pre-existing redirects
    # before delegating; the owner must not concurrently rearrange this vault.
    directory = root
    for component in ("objects", "sha256", digest[:2]):
        directory /= component
        try:
            metadata = directory.lstat()
        except FileNotFoundError:
            break
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o022:
            return None
    return root


def capture_verification(vault: Path, source: Path, result: dict[str, Any]) -> dict[str, Any]:
    """Capture a strict projection of this process's verify_path result, not its inputs."""
    if result["outcome"] != "verified":
        return {"outcome": "not-attempted", "reason": "verification-not-successful"}
    receipt = result["receipt"]
    data = canonical_bytes({
        "kind": "filesystem-verification-completion-v1",
        "verification_outcome": "verified",
        "expected_manifest_ref": result["manifest_ref"],
        "observed_manifest_ref": result["actual_manifest_ref"],
        "tree_digest": receipt["manifest_tree_digest"],
        "policy_digest": receipt["policy_digest"],
        "accounted_entry_count": receipt["accounted_entry_count"],
        "authority_boundary": "captured observation only; no knowledge admission or authority",
    })
    try:
        destination = _private_destination(vault, source, sha256_bytes(data).removeprefix("sha-256:"))
        if destination is None:
            return {"outcome": "failed", "reason": "capture-vault-unsafe"}
    except (OSError, RuntimeError):
        return {"outcome": "failed", "reason": "capture-vault-unavailable"}
    try:
        registration = register_bytes(destination, data, media_type="application/json")
    except OSError:
        return {"outcome": "failed", "reason": "capture-storage-error"}
    if registration["outcome"] not in {"registered", "duplicate"}:
        return {"outcome": "failed", "reason": "capture-registration-failed", "diagnostics": registration["diagnostics"]}
    return {
        "outcome": "captured" if registration["outcome"] == "registered" else "duplicate",
        "receipt_id": registration["receipt_id"],
        "content_ref": registration["content_ref"],
        "digest": registration["digest"],
        "byte_size": registration["byte_size"],
    }
