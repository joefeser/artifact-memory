"""Record an owner-declared local exception match, never an execution grant."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import stat
from typing import Any
from uuid import uuid4

from .canonical import canonical_bytes, receipt_with_digest, sha256_bytes
from .local_custody import MAX_JSON, _expectation, _instant
from .schema_resources import load_schema
from .validator import ValidationFailure, load_json_bytes, validate

SCHEMA_ID = "artifact-memory/local-owner-exception/v1"
RECEIPT_SCHEMA_ID = "artifact-memory/local-owner-exception-audit/v1"
RECEIPT_PREFIX = "owner-exception-audit://sha-256/"
AUTHORITY = "owner declaration only; issuer-unverified; no execution authority"
MAX_PLAN_BYTES = 1024 * 1024


def _read_local(path: Path, limit: int) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("not a regular file")
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("input missing or too large")
    return data


def _digest(doc: dict[str, Any]) -> str:
    return sha256_bytes(canonical_bytes(doc))


def _blocked(reason: str) -> dict[str, str]:
    return {"outcome": "blocked", "reason": reason, "authority_boundary": AUTHORITY}


def _match(
    exception: dict[str, Any], intent: dict[str, Any], expected: dict[str, Any],
    plan_digest: str, now: datetime,
) -> str | None:
    if intent["scope_ref"] != expected["scope_ref"] or intent["recovery_location"]["endpoint_ref"] != expected["endpoint_ref"]:
        return "intent-expectation-mismatch"
    if exception["scope_ref"] != intent["scope_ref"]:
        return "scope-mismatch"
    if any(exception[key] != intent[key] for key in ("operation", "operation_ref")):
        return "operation-mismatch"
    if exception["intent_digest"] != _digest(intent):
        return "intent-mismatch"
    if exception["expectation_digest"] != _digest(expected):
        return "expectation-mismatch"
    if exception["operation_plan_digest"] != plan_digest:
        return "operation-plan-mismatch"
    issued, expiry = _instant(exception["issued_at"]), _instant(exception["expires_at"])
    if expiry <= issued:
        return "invalid-window"
    if now < issued:
        return "not-yet-effective"
    if now >= expiry:
        return "expired"
    return None


def _write_receipt(directory: Path, receipt: dict[str, Any]) -> None:
    resolved = directory.resolve(strict=True)
    # Reject worktrees (including linked worktrees with a .git file) and
    # Git metadata or bare repositories before writing any private bytes.
    for ancestor in (resolved, *resolved.parents):
        if os.path.lexists(ancestor / ".git") or (
            os.path.lexists(ancestor / "HEAD") and os.path.isdir(ancestor / "objects")
            and os.path.isdir(ancestor / "refs")
        ):
            raise ValueError("Git directory")
    fd = os.open(resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("not a private owner-controlled directory")
        name = receipt["receipt_id"].removeprefix(RECEIPT_PREFIX) + ".json"
        temp = ".owner-exception-" + uuid4().hex
        temp_fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(temp_fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(canonical_bytes(receipt) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            # Publish complete bytes without replacing a regular file or link.
            os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=fd)
    finally:
        os.close(fd)


def record_local_owner_exception(
    exception_path: Path, intent_path: Path, expectation_path: Path, plan_path: Path,
    audit_dir: Path,
) -> dict[str, str]:
    if os.name != "posix":
        return _blocked("private-audit-platform-unsupported")
    try:
        exception = load_json_bytes(_read_local(exception_path, MAX_JSON))
        validate(exception, load_schema("core", "local-owner-exception.v1.schema.json"))
        if not exception["reason"].strip():
            return _blocked("invalid-exception")
        intent = load_json_bytes(_read_local(intent_path, MAX_JSON))
        validate(intent, load_schema("core", "local-recovery-intent.v1.schema.json"))
        expected = load_json_bytes(_read_local(expectation_path, MAX_JSON))
        plan_digest = sha256_bytes(_read_local(plan_path, MAX_PLAN_BYTES))
        now = datetime.now(timezone.utc)
        _expectation(expected, now)
        reason = _match(exception, intent, expected, plan_digest, now)
        if reason is not None:
            return _blocked(reason)
        receipt = receipt_with_digest(RECEIPT_SCHEMA_ID, RECEIPT_PREFIX, {
            "outcome": "matching-declaration-recorded",
            "authority_boundary": AUTHORITY,
            "evaluated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "exception_digest": _digest(exception),
            "exception": exception,
        })
    except (OSError, ValidationFailure, ValueError, RecursionError):
        return _blocked("input-unavailable-or-invalid")
    try:
        _write_receipt(audit_dir, receipt)
    except FileExistsError:
        return _blocked("audit-receipt-already-exists")
    except (OSError, RuntimeError, ValueError, NotImplementedError):
        return _blocked("private-audit-write-failed")
    return {"outcome": "matching-declaration-recorded", "authority_boundary": AUTHORITY}
