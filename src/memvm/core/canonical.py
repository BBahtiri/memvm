"""Canonical wire JSON, SHA-256 digests, UTC/SQLite timestamp encoders, and typed value keys."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import UTC, datetime
from enum import Enum
from typing import Any


def normalize_utc(dt: datetime | str) -> datetime:
    """Parse or normalize an aware timestamp into a timezone-aware UTC datetime.

    Naive datetimes, date-only strings, and non-string/non-datetime inputs raise ValueError.
    """
    if isinstance(dt, str):
        raw = dt.strip()
        if not raw or ("T" not in raw and "t" not in raw and " " not in raw):
            raise ValueError("Timestamp must be an RFC3339 date-time string with timezone")
        parsed = datetime.fromisoformat(raw)
    elif isinstance(dt, datetime):
        parsed = dt
    else:
        raise ValueError(  # noqa: TRY004 - intentional ValueError for Pydantic BeforeValidator
            f"Expected datetime or RFC3339 string, got {type(dt).__name__}"
        )

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware (include 'Z' or UTC offset)")

    return parsed.astimezone(UTC)


def format_utc(dt: datetime | str) -> str:
    """Format a UTC timestamp for canonical wire JSON.

    Uses YYYY-MM-DDTHH:MM:SSZ when microsecond == 0, else YYYY-MM-DDTHH:MM:SS.ffffffZ.
    """
    utc = normalize_utc(dt)
    base = (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}"
    )
    if utc.microsecond == 0:
        return f"{base}Z"
    return f"{base}.{utc.microsecond:06d}Z"


def format_sqlite_utc(dt: datetime | str) -> str:
    """Format a UTC timestamp as fixed-width 27-character 6-microsecond UTC text for SQLite.

    Always emits YYYY-MM-DDTHH:MM:SS.ffffffZ so SQL lexicographic comparisons match
    exact microsecond chronological order.
    """
    utc = normalize_utc(dt)
    return (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}"
        f".{utc.microsecond:06d}Z"
    )


def _normalize_for_canonical(value: Any) -> Any:
    """Recursively normalize Python/Pydantic objects for canonical JSON serialization."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values (NaN/Infinity) are not allowed in canonical JSON")
        return value
    if isinstance(value, datetime):
        return format_utc(value)
    if isinstance(value, Enum):
        return _normalize_for_canonical(value.value)
    if hasattr(value, "model_dump") and callable(value.model_dump):
        return _normalize_for_canonical(value.model_dump(mode="python"))
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON object keys must be str, got {type(k).__name__}")
            normalized[k] = _normalize_for_canonical(v)
        return normalized
    if isinstance(value, (list, tuple)):
        return [_normalize_for_canonical(item) for item in value]
    raise TypeError(f"Unsupported type for canonical JSON: {type(value).__name__}")


def canonical_json(obj: Any) -> str:
    """Serialize obj into deterministic compact canonical JSON, preserving nulls and rejecting NaN/Inf."""
    normalized = _normalize_for_canonical(obj)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_digest(obj: Any) -> str:
    """Compute a 'sha256:<hex>' digest of raw bytes or canonical JSON for structured objects."""
    if isinstance(obj, (bytes, bytearray)):
        payload = bytes(obj)
    else:
        payload = canonical_json(obj).encode("utf-8")
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def typed_value_key(value: Any) -> tuple[str, Any]:
    """Produce a hashable, type-tagged key distinguishing bool from int (e.g. ('bool', True) != ('int', 1))."""
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values are not allowed in typed_value_key")
        return ("float", value)
    if value is None:
        return ("null", None)
    if isinstance(value, (list, tuple)):
        return ("list", tuple(typed_value_key(item) for item in value))
    raise TypeError(f"Unsupported value type for typed_value_key: {type(value).__name__}")


__all__ = [
    "canonical_json",
    "format_sqlite_utc",
    "format_utc",
    "normalize_utc",
    "sha256_digest",
    "typed_value_key",
]
