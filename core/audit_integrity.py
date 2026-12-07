"""Canonical audit event serialization, hash chaining, and legacy snapshot primitives.

Phase 7E.2: Deterministic SHA-256 audit hash-chain helpers.
Uses domain separation (`b"IOT_IDS_AUDIT_V1\\x00"` and `b"IOT_IDS_LEGACY_SNAPSHOT_V1\\x00"`)
and strict schema-versioned canonical JSON encoding.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

AUDIT_DOMAIN_SEPARATOR: bytes = b"IOT_IDS_AUDIT_V1\x00"
LEGACY_SNAPSHOT_DOMAIN_SEPARATOR: bytes = b"IOT_IDS_LEGACY_SNAPSHOT_V1\x00"
GENESIS_HASH: str = "0" * 64
AUDIT_SCHEMA_VERSION: int = 1
LEGACY_SNAPSHOT_SCHEMA_VERSION: int = 1

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_STREAM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$")


class AuditSerializationError(ValueError):
    """Raised when audit event fields or JSON payloads fail strict canonical validation."""


def validate_stream_id(stream_id: Any) -> str:
    """Validate persistent audit stream identifier."""
    if not isinstance(stream_id, str) or not _STREAM_ID_RE.fullmatch(stream_id):
        raise AuditSerializationError(
            "Invalid stream_id: must be 8-128 characters matching ^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$."
        )
    return stream_id


def stream_id_to_bytes32(stream_id: str) -> bytes:
    """Derive a fixed 32-byte identifier for future AuditAnchorRegistry.sol compatibility."""
    validated = validate_stream_id(stream_id)
    return hashlib.sha256(validated.encode("utf-8")).digest()


def validate_sha256_hex(digest: Any, field_name: str = "hash") -> str:
    """Validate lowercase 64-character hexadecimal SHA-256 digest."""
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise AuditSerializationError(
            f"Invalid {field_name}: expected 64 lowercase hexadecimal characters."
        )
    return digest


def _reject_non_finite_constant(constant: str) -> Any:
    raise AuditSerializationError(f"Non-finite JSON constant rejected: {constant!r}")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AuditSerializationError(f"Duplicate JSON object key rejected: {key!r}")
        result[key] = value
    return result


def parse_details_json_strict(details_json: Optional[str]) -> Dict[str, Any]:
    """Parse details_json strictly, rejecting invalid JSON, duplicate keys, and NaN/Infinity."""
    if details_json is None:
        raise AuditSerializationError("details_json cannot be None for chained audit events.")
    if not isinstance(details_json, str):
        raise AuditSerializationError("details_json must be a JSON string.")
    try:
        parsed = json.loads(
            details_json,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_non_finite_constant,
        )
    except AuditSerializationError:
        raise
    except Exception as exc:
        raise AuditSerializationError(f"Invalid details_json payload: {exc}") from exc

    if not isinstance(parsed, dict):
        raise AuditSerializationError("details_json must decode to a JSON object.")
    return _normalize_value(parsed)


def _normalize_value(value: Any) -> Any:
    """Normalize supported JSON-compatible values deterministically and reject ambiguous types."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AuditSerializationError(f"Non-finite float value rejected: {value!r}")
        # Normalize IEEE -0.0 to 0.0 for canonical JSON stability
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        normalized: Dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise AuditSerializationError(f"Dictionary key must be str, got {type(k).__name__}")
            normalized[k] = _normalize_value(v)
        return normalized
    if isinstance(value, list):
        return [_normalize_value(item) for item in value]
    raise AuditSerializationError(f"Unsupported type in audit payload: {type(value).__name__}")


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    """Encode normalized mapping to compact UTF-8 canonical JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or value == "":
        raise AuditSerializationError(f"Required string field '{field_name}' must be a non-empty str.")
    return value


def _optional_str(value: Any, field_name: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise AuditSerializationError(f"Optional string field '{field_name}' must be str or None.")
    return value


def _optional_finite_float(value: Any, field_name: str) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AuditSerializationError(f"Field '{field_name}' must be numeric or None.")
    f_val = float(value)
    if not math.isfinite(f_val):
        raise AuditSerializationError(f"Non-finite value rejected for '{field_name}': {value!r}")
    return 0.0 if f_val == 0.0 else f_val


def canonical_serialize_event(
    *,
    schema_version: int,
    stream_id: str,
    sequence: int,
    row_id: int,
    event_id: str,
    timestamp: str,
    event_type: str,
    status: str,
    model_id: Optional[str],
    model_version: Optional[str],
    verification_status: Optional[str],
    prediction: Optional[str],
    inference_latency_ms: Optional[float],
    verification_latency_ms: Optional[float],
    details: Mapping[str, Any],
    previous_hash: str,
) -> bytes:
    """Produce deterministic canonical UTF-8 bytes for a chained audit event."""
    if isinstance(schema_version, bool) or schema_version != AUDIT_SCHEMA_VERSION:
        raise AuditSerializationError(f"Unsupported audit schema_version: {schema_version!r}")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise AuditSerializationError(f"Invalid sequence: {sequence!r}")
    if isinstance(row_id, bool) or not isinstance(row_id, int) or row_id < 1:
        raise AuditSerializationError(f"Invalid row_id: {row_id!r}")
    if not isinstance(details, Mapping):
        raise AuditSerializationError("details must be a mapping.")

    payload: Dict[str, Any] = {
        "schema_version": schema_version,
        "stream_id": validate_stream_id(stream_id),
        "sequence": sequence,
        "row_id": row_id,
        "event_id": _require_str(event_id, "event_id"),
        "timestamp": _require_str(timestamp, "timestamp"),
        "event_type": _require_str(event_type, "event_type"),
        "status": _require_str(status, "status"),
        "model_id": _optional_str(model_id, "model_id"),
        "model_version": _optional_str(model_version, "model_version"),
        "verification_status": _optional_str(verification_status, "verification_status"),
        "prediction": _optional_str(prediction, "prediction"),
        "inference_latency_ms": _optional_finite_float(inference_latency_ms, "inference_latency_ms"),
        "verification_latency_ms": _optional_finite_float(verification_latency_ms, "verification_latency_ms"),
        "details": _normalize_value(dict(details)),
        "previous_hash": validate_sha256_hex(previous_hash, "previous_hash"),
    }
    return _canonical_json_bytes(payload)


def compute_entry_hash(canonical_bytes: bytes) -> str:
    """Compute SHA-256 entry hash with domain separation."""
    if not isinstance(canonical_bytes, (bytes, bytearray)):
        raise AuditSerializationError("canonical_bytes must be bytes.")
    return hashlib.sha256(AUDIT_DOMAIN_SEPARATOR + bytes(canonical_bytes)).hexdigest().lower()


def compute_event_commitment(**kwargs: Any) -> Tuple[bytes, str]:
    """Serialize event canonically and return `(canonical_bytes, entry_hash)`."""
    c_bytes = canonical_serialize_event(**kwargs)
    return c_bytes, compute_entry_hash(c_bytes)


def compute_legacy_snapshot_digest(rows: Iterable[Mapping[str, Any]]) -> Tuple[str, int, int]:
    """Stream-compute deterministic SHA-256 digest over legacy rows ordered by `id ASC`.

    Protects membership, exact row ordering (`id`), all persisted columns, exact
    historical `details_json` text, record count, and max row ID without loading the
    entire historical table into memory at once.
    """
    hasher = hashlib.sha256(LEGACY_SNAPSHOT_DOMAIN_SEPARATOR)
    count = 0
    max_id = 0
    prev_id = 0

    for row in rows:
        row_id = int(row["id"])
        if row_id <= prev_id:
            raise AuditSerializationError(
                f"Legacy snapshot rows must be strictly ordered by id ASC (got {row_id} after {prev_id})."
            )
        prev_id = row_id
        max_id = row_id
        count += 1

        record = {
            "id": row_id,
            "event_id": row["event_id"],
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "model_id": row["model_id"],
            "model_version": row["model_version"],
            "verification_status": row["verification_status"],
            "prediction": row["prediction"],
            "inference_latency_ms": _optional_finite_float(row["inference_latency_ms"], "inference_latency_ms"),
            "verification_latency_ms": _optional_finite_float(row["verification_latency_ms"], "verification_latency_ms"),
            "status": row["status"],
            "details_json": row["details_json"],
        }
        rec_bytes = _canonical_json_bytes(record)
        hasher.update(len(rec_bytes).to_bytes(8, "big"))
        hasher.update(rec_bytes)

    trailer = _canonical_json_bytes(
        {
            "legacy_max_id": max_id,
            "legacy_row_count": count,
            "snapshot_schema_version": LEGACY_SNAPSHOT_SCHEMA_VERSION,
        }
    )
    hasher.update(len(trailer).to_bytes(8, "big"))
    hasher.update(trailer)
    return hasher.hexdigest().lower(), count, max_id
