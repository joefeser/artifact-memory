"""Model-free checks of one operator-selected backup generation and restore."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import stat
from typing import Any

from .canonical import canonical_bytes, sha256_bytes
from .extensions import ExtensionFailure, preserve_extensions
from .scan import ScanLimits, make_scan_policy, scan_path, validate_manifest_identity
from .schema_resources import load_schema
from .validator import ValidationFailure, load_json_bytes, validate

EXPECTATION = "artifact-memory/local-custody-expectation/v1"
EVIDENCE = "artifact-memory/local-custody-evidence/v1"
AUTHORITY = "local operator evidence only; no execution, disclosure, or teardown authority"
PREFLIGHT_AUTHORITY = "local recovery evidence only; not approval, deployment, or teardown authority"
COMMON = {"scope_ref", "endpoint_ref", "source_manifest_digest"}
OBSERVATION = COMMON | {"snapshot_id", "observed_at"}
EXTRA = {
    "backup": {"outcome", "custody"},
    "integrity": {"outcome", "coverage"},
    "restore": {"outcome", "isolated", "target_initially_empty"},
}
MAX_JSON = 4 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_BYTES = 64 * 1024 * 1024
SPAN = {"backup": 7, "integrity": 30, "restore": 90}


def _matches(value: Any, pattern: str) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _instant(value: Any) -> datetime:
    if not _matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"):
        raise ValueError("invalid instant")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _identity(doc: dict[str, Any]) -> bool:
    return (
        _matches(doc.get("scope_ref"), r"scope://[A-Za-z0-9._~-]+/[A-Za-z0-9._~-]+")
        and _matches(doc.get("endpoint_ref"), r"endpoint://[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)?")
        and _matches(doc.get("source_manifest_digest"), r"sha-256:[0-9a-f]{64}")
    )


def _expectation(doc: Any, now: datetime) -> datetime:
    if (
        not isinstance(doc, dict) or set(doc) != COMMON | {"schema_id", "material_change_at"}
        or doc["schema_id"] != EXPECTATION or not _identity(doc)
    ):
        raise ValueError("invalid expectation")
    changed = _instant(doc["material_change_at"])
    if changed > now:
        raise ValueError("future material change")
    return changed


def _observation(
    kind: str, evidence: dict[str, Any], expected: dict[str, Any], now: datetime,
    changed: datetime, backup: dict[str, Any] | None,
) -> tuple[str, datetime | None]:
    if kind not in evidence:
        return "missing", None
    obs = evidence[kind]
    if not isinstance(obs, dict) or set(obs) != OBSERVATION | EXTRA[kind] or not _identity(obs):
        return "invalid", None
    if not _matches(obs["snapshot_id"], r"[0-9a-f]{64}") or obs["snapshot_id"] == "0" * 64:
        return "invalid", None
    try:
        when = _instant(obs["observed_at"])
    except ValueError:
        return "invalid", None
    if when > now:
        return "invalid", None
    if any(obs[key] != expected[key] for key in COMMON):
        return "wrong-scope", None
    if kind != "backup":
        if backup is None:
            return "backup-unverified", None
        if obs["snapshot_id"] != backup["snapshot_id"]:
            return "wrong-generation", None
        if when < _instant(backup["observed_at"]):
            return "invalid", None
    if kind == "backup":
        if obs["custody"] == "same-stack":
            return "same-stack", None
        if obs["custody"] != "off-machine":
            return "invalid", None
    elif kind == "integrity":
        if obs["coverage"] != "selected-snapshot-data":
            return "not-verified", None
    elif obs["isolated"] is not True or obs["target_initially_empty"] is not True:
        return "not-isolated", None
    if obs["outcome"] != "verified":
        return "not-verified", None
    if now - when > timedelta(days=SPAN[kind]) or (kind == "backup" and when < changed):
        return "stale", when
    return "verified", when


def _verify_tree(root: Path | None, manifest: Any, expected_digest: str) -> str:
    if root is None or manifest is None:
        return "missing"
    try:
        if not isinstance(manifest, dict):
            return "invalid"
        validate_manifest_identity(manifest)
        if sha256_bytes(canonical_bytes(manifest)) != expected_digest:
            return "manifest-mismatch"
        if "extensions" in manifest:
            try:
                preserve_extensions({}, {
                    "schema_id": "artifact-memory/extension-bundle/v1",
                    "extensions": manifest["extensions"],
                })
            except ExtensionFailure as exc:
                return "unsupported" if exc.code == "required-extension-unsupported" else "invalid"
        policy = make_scan_policy()
        entries = manifest["entries"]
        if (
            manifest["completeness"] != "complete" or manifest["policy_ref"] != policy["policy_id"]
            or not entries or len(entries) > MAX_ENTRIES
            or sum(entry.get("byte_size", 0) for entry in entries) > MAX_BYTES
        ):
            return "unsupported"
        # The scanner stops before accepting a further entry at the limit.
        actual, receipt = scan_path(
            root, ScanLimits(max_entries=MAX_ENTRIES + 1, max_bytes=MAX_BYTES), policy=policy,
        )
        if receipt["outcome"] != "complete":
            return "incomplete"
        return "verified" if actual["entries"] == entries else "tree-mismatch"
    except (ValidationFailure, OSError, ValueError, RecursionError):
        return "invalid"


def assess_local_custody(
    expected: Any, evidence: Any, *, now: datetime,
    manifest: Any = None, restored_tree: Path | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "outcome": "not-verified", "authority_boundary": AUTHORITY,
        "backup": "not-checked", "integrity": "not-checked", "restore": "not-checked",
        "tree": "not-checked",
    }
    try:
        changed = _expectation(expected, now)
    except (ValueError, TypeError):
        return result | {"reason": "invalid-expectation"}
    if evidence is None:
        return result | {kind: "missing" for kind in EXTRA}
    if (
        not isinstance(evidence, dict) or not set(evidence) <= {"schema_id", *EXTRA}
        or evidence.get("schema_id") != EVIDENCE
    ):
        return result | {"reason": "invalid-evidence"}
    backup_status, when = _observation("backup", evidence, expected, now, changed, None)
    result["backup"] = backup_status
    backup = evidence["backup"] if when is not None else None
    for kind in ("integrity", "restore"):
        result[kind], _ = _observation(kind, evidence, expected, now, changed, backup)
    if result["restore"] == "verified":
        result["tree"] = _verify_tree(restored_tree, manifest, expected["source_manifest_digest"])
    if all(result[key] == "verified" for key in ("backup", "integrity", "restore", "tree")):
        result["outcome"] = "verified"
    return result


def _read(path: Path) -> Any:
    # The operator supplies stable local regular files, never devices or links.
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("not a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise ValueError("input too large")
    value = load_json_bytes(data)
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def _read_inputs(
    expectation: Path, evidence: Path, manifest: Path | None,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    expected = _read(expectation)
    try:
        observed = _read(evidence)
    except FileNotFoundError:
        observed = None
    return expected, observed, _read(manifest) if manifest is not None else None


def check_local_custody(
    expectation: Path, evidence: Path, manifest: Path | None, restored_tree: Path | None,
) -> dict[str, Any]:
    try:
        expected, observed, manifest_value = _read_inputs(expectation, evidence, manifest)
        return assess_local_custody(
            expected, observed, now=datetime.now(timezone.utc),
            manifest=manifest_value, restored_tree=restored_tree,
        )
    except (OSError, ValidationFailure, ValueError, RecursionError):
        return {"outcome": "not-verified", "reason": "input-unavailable-or-invalid", "authority_boundary": AUTHORITY}


def _blocked(reason: str) -> dict[str, Any]:
    return {"outcome": "blocked", "reason": reason, "authority_boundary": PREFLIGHT_AUTHORITY}


def _assess_recovery_preflight(
    intent: dict[str, Any], expected: dict[str, Any], evidence: dict[str, Any] | None,
    *, now: datetime, manifest: dict[str, Any] | None, restored_tree: Path | None,
) -> dict[str, Any]:
    location = intent["recovery_location"]
    try:
        _expectation(expected, now)
    except ValueError:
        return _blocked("invalid-expectation")
    if intent["scope_ref"] != expected["scope_ref"]:
        return _blocked("wrong-operation-scope")
    if location["endpoint_ref"] != expected["endpoint_ref"]:
        return _blocked("wrong-recovery-endpoint")
    if set(intent["affected_boundary_refs"]).intersection(location["boundary_refs"]):
        return _blocked("recovery-inside-operation-boundary")
    backup = evidence.get("backup") if evidence is not None else None
    snapshot = backup.get("snapshot_id") if isinstance(backup, dict) else None
    if _matches(snapshot, r"[0-9a-f]{64}") and snapshot != "0" * 64 and snapshot != location["snapshot_id"]:
        return _blocked("wrong-recovery-generation")
    custody = assess_local_custody(expected, evidence, now=now, manifest=manifest, restored_tree=restored_tree)
    checks = {kind: custody[kind] for kind in ("backup", "integrity", "restore", "tree")}
    if custody["outcome"] != "verified":
        return _blocked(custody.get("reason", "custody-not-verified")) | checks
    return {"outcome": "recovery-evidence-verified", "authority_boundary": PREFLIGHT_AUTHORITY} | checks


def check_local_recovery_preflight(
    intent_path: Path, expectation: Path, evidence: Path, manifest: Path | None,
    restored_tree: Path | None,
) -> dict[str, Any]:
    try:
        intent = _read(intent_path)
        validate(intent, load_schema("core", "local-recovery-intent.v1.schema.json"))
    except (OSError, ValidationFailure, ValueError, RecursionError):
        return _blocked("intent-unavailable-or-invalid")
    try:
        expected, observed, manifest_value = _read_inputs(expectation, evidence, manifest)
        return _assess_recovery_preflight(
            intent, expected, observed, now=datetime.now(timezone.utc),
            manifest=manifest_value, restored_tree=restored_tree,
        )
    except (OSError, ValidationFailure, ValueError, RecursionError):
        return _blocked("input-unavailable-or-invalid")
