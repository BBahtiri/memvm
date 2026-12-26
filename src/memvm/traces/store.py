"""Lossless raw episodic trace store with recursive secret filtering and deterministic search."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from memvm.core.canonical import canonical_json
from memvm.core.errors import ForbiddenError, ValidationError
from memvm.core.events import assert_no_disallowed_keys
from memvm.core.models import RawTraceRecord
from memvm.storage.protocol import StorageRepository
from memvm.traces.telemetry import compute_trace_telemetry


class TraceService:
    """Tenant-scoped raw episodic trace archive enforcing secret-field hygiene on direct ingest."""

    def __init__(self, repo: StorageRepository) -> None:
        self.repo = repo

    def ingest_records(
        self,
        records: Iterable[RawTraceRecord],
        *,
        tenant_id: str | None = None,
    ) -> int:
        """Validate all records for disallowed fields and finite JSON, then persist them.

        Validation completes across the entire batch BEFORE writing any row so a single
        poisoned record results in zero persisted traces.
        """
        if tenant_id is not None and (not isinstance(tenant_id, str) or not tenant_id.strip()):
            raise ValidationError("INVALID_TENANT_ID", "tenant_id must be a non-empty string")

        validated: list[RawTraceRecord] = []
        for record in records:
            if not isinstance(record, RawTraceRecord):
                raise ValidationError(
                    "INVALID_RAW_TRACE",
                    "Each trace record must be a RawTraceRecord",
                )
            if tenant_id is not None and record.tenant_id != tenant_id:
                raise ForbiddenError(
                    "TENANT_MISMATCH",
                    "Trace tenant_id does not match caller tenant",
                    security_event=True,
                )
            assert_no_disallowed_keys(record.observation)
            assert_no_disallowed_keys(record.input_shape)
            assert_no_disallowed_keys(record.source_refs)
            try:
                canonical_json(record.observation)
                canonical_json(record.input_shape)
                canonical_json(record.source_refs)
            except (TypeError, ValueError) as exc:
                raise ValidationError(
                    "INVALID_RAW_TRACE",
                    "Trace JSON fields must be valid finite JSON",
                ) from exc
            validated.append(record)

        for record in validated:
            self.repo.insert_raw_trace(record)
        return len(validated)

    def ingest_record(
        self,
        record: RawTraceRecord,
        *,
        tenant_id: str | None = None,
    ) -> None:
        """Validate and persist a single RawTraceRecord."""
        self.ingest_records([record], tenant_id=tenant_id)

    def search(
        self,
        tenant_id: str,
        tool: str | None = None,
        workflow: str | None = None,
        result_status: str | None = None,
        independent_success: bool | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[RawTraceRecord]:
        """Deterministically search raw traces within ``tenant_id``."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValidationError("INVALID_TENANT_ID", "tenant_id must be a non-empty string")
        if independent_success is not None and type(independent_success) is not bool:
            raise ValidationError(
                "INVALID_FILTER",
                "independent_success must be a strict boolean",
            )
        if type(limit) is not int or limit < 1 or limit > 10000:
            raise ValidationError(
                "INVALID_LIMIT",
                "limit must be an integer between 1 and 10000",
            )
        return self.repo.search_raw_traces(
            tenant_id=tenant_id,
            tool=tool,
            workflow=workflow,
            result_status=result_status,
            independent_success=independent_success,
            query=query,
            limit=limit,
        )

    def telemetry(
        self,
        tenant_id: str,
        tool: str | None = None,
        workflow: str | None = None,
        result_status: str | None = None,
        independent_success: bool | None = None,
        query: str | None = None,
        limit: int = 10000,
    ) -> dict[str, Any]:
        """Search tenant traces and compute compiled-rule vs. raw-trace-search telemetry."""
        traces = self.search(
            tenant_id=tenant_id,
            tool=tool,
            workflow=workflow,
            result_status=result_status,
            independent_success=independent_success,
            query=query,
            limit=limit,
        )
        return compute_trace_telemetry(traces)


__all__ = ["TraceService"]
