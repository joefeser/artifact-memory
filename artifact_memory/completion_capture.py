"""Opt-in, local capture of a completed filesystem verification."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import sys
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, sha256_bytes
from .vault import register_bytes


_DARWIN_PC_EXTENDED_SECURITY = 13  # _PC_EXTENDED_SECURITY_NP in <sys/unistd.h>
_DARWIN_ACL_TYPE_EXTENDED = 0x100  # ACL_TYPE_EXTENDED in <sys/acl.h>


def _darwin_directory_has_no_acl(path: Path, metadata: os.stat_result) -> bool:
    """Accept only native ACL absence on the directory we checked."""
    try:
        native = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        get_acl = native.acl_get_fd_np
        get_acl.argtypes = (ctypes.c_int, ctypes.c_int)
        get_acl.restype = ctypes.c_void_p
        free_acl = native.acl_free
        free_acl.argtypes = (ctypes.c_void_p,)
        free_acl.restype = ctypes.c_int
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            if not os.path.samestat(opened, metadata) or (
                opened.st_mode, opened.st_uid
            ) != (metadata.st_mode, metadata.st_uid):
                return False
            if os.fpathconf(fd, _DARWIN_PC_EXTENDED_SECURITY) != 1:
                return False
            ctypes.set_errno(0)
            acl = get_acl(fd, _DARWIN_ACL_TYPE_EXTENDED)
            if acl:
                free_acl(acl)
                return False
            # On ACL-capable local macOS storage, no attached extended ACL
            # returns ENOENT. The open fd rules out a missing pathname.
            return ctypes.get_errno() == errno.ENOENT
        finally:
            os.close(fd)
    except (AttributeError, OSError, ValueError):
        return False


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
    if sys.platform == "darwin" and not _darwin_directory_has_no_acl(root, root_metadata):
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
        if sys.platform == "darwin" and not _darwin_directory_has_no_acl(directory, metadata):
            return None
    return root


def capture_verification(vault: Path, source: Path, result: dict[str, Any]) -> dict[str, Any]:
    """Capture a strict projection of this process's verify_path result, not its inputs."""
    if result["outcome"] != "verified":
        return {"outcome": "not-attempted", "reason": "verification-not-successful"}
    receipt = result["receipt"]
    return _store_completion_observation(vault, source, {
        "kind": "filesystem-verification-completion-v1",
        "verification_outcome": "verified",
        "expected_manifest_ref": result["manifest_ref"],
        "observed_manifest_ref": result["actual_manifest_ref"],
        "tree_digest": receipt["manifest_tree_digest"],
        "policy_digest": receipt["policy_digest"],
        "accounted_entry_count": receipt["accounted_entry_count"],
        "authority_boundary": "captured observation only; no knowledge admission or authority",
    })


def _store_completion_observation(
    vault: Path, source: Path, observation: dict[str, Any]
) -> dict[str, Any]:
    """Storage seam for fixed, producer-owned projections, not arbitrary submissions."""
    data = canonical_bytes(observation)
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
