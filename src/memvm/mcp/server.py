"""Real-lifecycle MCP 2025-11-25 JSON-RPC 2.0 stdio server for MemVM.

Guarantees:
- Identity (`tenant_id`, `subject`) is bound strictly at server construction / process startup
  and validated against `IDENTIFIER_RE`.
- Tool schemas expose ZERO `tenant_id` or `subject` parameters and set
  `additionalProperties: false`; model-authored identity arguments are rejected via strict
  `extra="forbid"` Pydantic models with structured `isError: true` payloads.
- JSON-RPC notifications (messages lacking `"id"`, including `notifications/initialized` and
  `notifications/cancelled`) are handled silently and NEVER emit anything on stdout.
- All diagnostic and error logs write strictly to `stderr`; `stdout` carries ONLY clean
  newline-delimited JSON-RPC 2.0 responses.
"""

from __future__ import annotations

import json
import re
import sys
import uuid
from collections.abc import Callable, Sequence
from typing import Annotated, Any, Literal, NoReturn, TextIO

from pydantic import Field, field_validator
from pydantic import ValidationError as PydanticValidationError

from memvm import __version__
from memvm.core.canonical import canonical_json
from memvm.core.errors import MemVMError, NotFoundError
from memvm.core.evaluator import RuleEvaluator
from memvm.core.models import (
    IDENTIFIER_RE,
    EvaluationRequest,
    SecurityRejectionRecord,
    StrictBool,
    StrictModel,
)
from memvm.storage.protocol import Clock, StorageRepository, bound_identifier
from memvm.traces.store import TraceService

MCP_PROTOCOL_VERSION = "2025-11-25"
MCP_SERVER_INFO: dict[str, str] = {"name": "memvm", "version": __version__}
MCP_SERVER_CAPABILITIES: dict[str, dict[str, Any]] = {"tools": {}}

_FORBIDDEN_IDENTITY_KEYS: frozenset[str] = frozenset({"tenant_id", "subject"})
_SAFE_LOC_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}\Z")
_SUBJECT_ID_RE = re.compile(r"^[a-zA-Z0-9._:@-]{1,256}\Z")


def _reject_non_finite_json(constant: str) -> NoReturn:
    raise ValueError(f"Non-finite JSON constant not allowed: {constant}")


def _to_wire_value(obj: Any) -> Any:
    """Convert domain records/models to canonical wire JSON Python structures (UTC 'Z' strings)."""
    return json.loads(canonical_json(obj))


def _sanitize_pydantic_errors(errors: Sequence[dict[str, Any]]) -> str:
    """Summarize Pydantic validation errors without echoing untrusted submitted values."""
    summaries: list[str] = []
    for err in errors[:5]:
        err_type = str(err.get("type", "validation_error"))
        raw_loc = err.get("loc", ())
        loc_parts: list[str] = []
        if isinstance(raw_loc, (list, tuple)):
            last_idx = len(raw_loc) - 1
            for idx, seg in enumerate(raw_loc):
                if err_type == "extra_forbidden" and idx == last_idx:
                    loc_parts.append("<extra>")
                elif isinstance(seg, int):
                    loc_parts.append(str(seg))
                else:
                    seg_str = str(seg)
                    loc_parts.append(
                        seg_str if _SAFE_LOC_SEGMENT_RE.fullmatch(seg_str) else "<field>"
                    )
        loc_text = ".".join(loc_parts) if loc_parts else "arguments"
        raw_msg = str(err.get("msg", err_type))
        if err_type == "json_invalid":
            msg = "Malformed JSON input"
        elif "Invalid isoformat string" in raw_msg:
            msg = "Invalid RFC3339 timestamp format"
        else:
            msg = raw_msg.split("\n", 1)[0][:180]
        summaries.append(f"{loc_text}: {msg}")
    return "Invalid tool arguments: " + "; ".join(summaries) if summaries else "Invalid tool arguments"


def _validate_bound_identity(value: str, field_name: str) -> str:
    if type(value) is not str or not value or value != value.strip():
        raise ValueError(f"{field_name} must be a non-empty identifier without surrounding whitespace")
    if not IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"{field_name} must match {IDENTIFIER_RE.pattern}")
    return value


# ---------------------------------------------------------------------------
# Strict MCP Tool Input Models (extra="forbid", ZERO identity fields)
# ---------------------------------------------------------------------------


class MCPTraceSearchInput(StrictModel):
    """Strict input model for the `memvm.trace_search` MCP tool."""

    tool: str | None = Field(default=None, min_length=1, max_length=128)
    workflow: str | None = Field(default=None, min_length=1, max_length=128)
    result_status: str | None = Field(default=None, min_length=1, max_length=64)
    independent_success: StrictBool | None = None
    query: str | None = Field(default=None, max_length=256)
    limit: Annotated[int, Field(strict=True, ge=1, le=1000)] = 100


class MCPWatchdogStatusInput(StrictModel):
    """Strict input model for the `memvm.watchdog_status` MCP tool."""

    subject_kind: Literal["RULE", "SKILL"]
    subject_id: str = Field(min_length=1, max_length=256)

    @field_validator("subject_id")
    @classmethod
    def _check_subject_id(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError("subject_id must be a non-empty string without surrounding whitespace")
        if not _SUBJECT_ID_RE.fullmatch(value):
            raise ValueError("subject_id must be a valid safe identifier")
        return value


class MCPSourceGetInput(StrictModel):
    """Strict input model for the `memvm.source_get` MCP tool."""

    source_id: str = Field(min_length=1, max_length=128)

    @field_validator("source_id")
    @classmethod
    def _check_source_id(cls, value: str) -> str:
        if not IDENTIFIER_RE.fullmatch(value):
            raise ValueError("source_id must be a valid safe identifier")
        return value


# ---------------------------------------------------------------------------
# Advertised MCP Tool Definitions (additionalProperties: false, no identity fields)
# ---------------------------------------------------------------------------


_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "memvm.evaluate",
        "description": (
            "Strictly read-only single-snapshot evaluation of active compiled advisory rules "
            "for the server-bound tenant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {
                    "type": ["string", "null"],
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Optional standalone host execution correlation identifier.",
                },
                "rule_id": {
                    "type": ["string", "null"],
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Optional explicit rule identifier for direct evaluation.",
                },
                "tool": {
                    "type": "string",
                    "description": "Dotted lowercase tool identifier (e.g. 'refund.reserve').",
                },
                "currency": {
                    "type": "string",
                    "description": "3-letter uppercase ISO-4217 currency code.",
                },
                "amount_minor": {
                    "type": "integer",
                    "description": "Signed 64-bit integer amount in minor currency units.",
                },
                "scope_path": {
                    "type": "string",
                    "default": "base",
                    "description": "Contiguous scope hierarchy path.",
                },
                "tool_schema_digest": {
                    "type": ["string", "null"],
                    "description": "Optional sha256 digest of the target tool schema.",
                },
                "observation": {
                    "type": "object",
                    "default": {},
                    "additionalProperties": {"type": ["string", "integer", "boolean"]},
                    "description": "Typed key-value observation for precondition matching.",
                },
                "belief_entropy": {
                    "type": ["number", "null"],
                    "minimum": 0.0,
                    "description": "Optional non-negative belief entropy for drift probing.",
                },
            },
            "required": ["tool", "currency", "amount_minor"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memvm.trace_search",
        "description": "Deterministically search raw episodic traces for the server-bound tenant.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": ["string", "null"], "minLength": 1, "maxLength": 128},
                "workflow": {"type": ["string", "null"], "minLength": 1, "maxLength": 128},
                "result_status": {"type": ["string", "null"], "minLength": 1, "maxLength": 64},
                "independent_success": {"type": ["boolean", "null"]},
                "query": {"type": ["string", "null"], "maxLength": 256},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
            },
            "required": [],
            "additionalProperties": False,
        },
    },
    {
        "name": "memvm.watchdog_status",
        "description": (
            "Read PAWL anytime-valid watchdog certificate history for a RULE or SKILL "
            "within the server-bound tenant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "subject_kind": {"type": "string", "enum": ["RULE", "SKILL"]},
                "subject_id": {"type": "string", "minLength": 1, "maxLength": 256},
            },
            "required": ["subject_kind", "subject_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memvm.source_get",
        "description": (
            "Read current authoritative source pointer and latest clause revision "
            "within the server-bound tenant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "required": ["source_id"],
            "additionalProperties": False,
        },
    },
)


class MCPStdioServer:
    """MCP 2025-11-25 JSON-RPC 2.0 stdio server bound to a fixed `(tenant_id, subject)`."""

    def __init__(
        self,
        repo: StorageRepository,
        clock: Clock,
        tenant_id: str,
        subject: str,
        *,
        log_stream: TextIO | None = None,
    ) -> None:
        self.tenant_id = _validate_bound_identity(tenant_id, "tenant_id")
        self.subject = _validate_bound_identity(subject, "subject")
        self.repo = repo
        self.clock = clock
        self._log_stream = log_stream
        self._evaluator = RuleEvaluator(repo=repo, clock=clock)
        self._traces = TraceService(repo=repo)
        self.initialized = False

        self._tool_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "memvm.evaluate": self._call_evaluate,
            "memvm.trace_search": self._call_trace_search,
            "memvm.watchdog_status": self._call_watchdog_status,
            "memvm.source_get": self._call_source_get,
        }

    # ------------------------------------------------------------------
    # Stderr-only diagnostic logging (NEVER writes to stdout)
    # ------------------------------------------------------------------

    def _log_stderr(self, event: str, **fields: Any) -> None:
        stream = sys.stderr if self._log_stream is None else self._log_stream
        payload = {"event": event, **fields}
        try:
            stream.write(
                json.dumps(
                    payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                + "\n"
            )
            stream.flush()
        except OSError:
            pass

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 framing helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        }

    @staticmethod
    def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": code,
                "message": message,
            },
        }

    @staticmethod
    def _tool_ok(payload: dict[str, Any]) -> dict[str, Any]:
        wire = _to_wire_value(payload)
        return {
            "content": [{"type": "text", "text": canonical_json(wire)}],
            "structuredContent": wire,
            "isError": False,
        }

    @staticmethod
    def _tool_error(code: str, message: str) -> dict[str, Any]:
        err_payload = {"error": {"code": code, "message": message}}
        return {
            "content": [{"type": "text", "text": canonical_json(err_payload)}],
            "structuredContent": err_payload,
            "isError": True,
        }

    @staticmethod
    def _is_valid_request_id(req_id: Any) -> bool:
        if req_id is None:
            return True
        return type(req_id) in (str, int)

    # ------------------------------------------------------------------
    # Tool implementations (strictly tenant-bound)
    # ------------------------------------------------------------------

    def _call_evaluate(self, arguments: dict[str, Any]) -> dict[str, Any]:
        req = EvaluationRequest.model_validate(arguments)
        resp = self._evaluator.evaluate(self.tenant_id, req)
        return _to_wire_value(resp)

    def _call_trace_search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        inp = MCPTraceSearchInput.model_validate(arguments)
        records = self._traces.search(
            tenant_id=self.tenant_id,
            tool=inp.tool,
            workflow=inp.workflow,
            result_status=inp.result_status,
            independent_success=inp.independent_success,
            query=inp.query,
            limit=inp.limit,
        )
        items = [_to_wire_value(rec) for rec in records]
        return {"items": items, "count": len(items)}

    def _call_watchdog_status(self, arguments: dict[str, Any]) -> dict[str, Any]:
        inp = MCPWatchdogStatusInput.model_validate(arguments)
        certs = self.repo.list_pawl_certificates(
            self.tenant_id,
            inp.subject_kind,
            inp.subject_id,
        )
        items = [_to_wire_value(cert) for cert in certs]
        return {
            "subject_kind": inp.subject_kind,
            "subject_id": inp.subject_id,
            "latest": items[0] if items else None,
            "items": items,
            "count": len(items),
        }

    def _call_source_get(self, arguments: dict[str, Any]) -> dict[str, Any]:
        inp = MCPSourceGetInput.model_validate(arguments)
        found = self.repo.get_source(self.tenant_id, inp.source_id)
        if found is None:
            raise NotFoundError("SOURCE_NOT_FOUND", f"Source {inp.source_id!r} not found")
        current_revision, revision = found
        return {
            "source_id": inp.source_id,
            "current_revision": current_revision,
            "revision": _to_wire_value(revision),
        }

    def _handle_tools_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        if type(tool_name) is not str or not tool_name:
            return self._jsonrpc_error(req_id, -32602, "Invalid params: 'name' must be a non-empty string")

        handler = self._tool_handlers.get(tool_name)
        if handler is None:
            return self._jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

        raw_arguments = params.get("arguments")
        if raw_arguments is None:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_arguments, dict):
            arguments = raw_arguments
        else:
            return self._jsonrpc_result(
                req_id,
                self._tool_error(
                    "INVALID_TOOL_ARGUMENTS",
                    "Tool arguments must be a JSON object",
                ),
            )

        # Explicitly catch spoofed identity keys before/alongside Pydantic extra="forbid"
        spoofed_keys = sorted(_FORBIDDEN_IDENTITY_KEYS.intersection(arguments.keys()))
        if spoofed_keys:
            self._log_stderr(
                "mcp.tool.identity_argument_rejected",
                tool=tool_name,
                rejected_keys=spoofed_keys,
            )
            return self._jsonrpc_result(
                req_id,
                self._tool_error(
                    "FORBIDDEN_IDENTITY_ARGUMENT",
                    "Identity fields (tenant_id, subject) are bound at server startup and forbidden in tool arguments",
                ),
            )

        try:
            payload = handler(arguments)
        except PydanticValidationError as exc:
            safe_msg = _sanitize_pydantic_errors(exc.errors())
            return self._jsonrpc_result(
                req_id,
                self._tool_error("INVALID_TOOL_ARGUMENTS", safe_msg),
            )
        except MemVMError as exc:
            if exc.security_event:
                self.repo.record_security_rejection(
                    SecurityRejectionRecord(
                        rejection_id=bound_identifier(f"rej-{uuid.uuid4().hex}", 128),
                        auth_tenant_id=bound_identifier(self.tenant_id, 128),
                        auth_subject=bound_identifier(self.subject, 128),
                        reason_code=bound_identifier(exc.code, 128),
                        endpoint=bound_identifier(f"mcp:{tool_name}", 256),
                        occurred_at=self.clock.now(),
                        sanitized_context={
                            "transport": "mcp",
                            "tool": tool_name,
                            "reason_code": bound_identifier(exc.code, 128),
                        },
                    )
                )
            return self._jsonrpc_result(
                req_id,
                self._tool_error(exc.code, exc.message),
            )
        except Exception as exc:  # noqa: BLE001 - isolate unexpected tool errors cleanly on stderr
            self._log_stderr(
                "mcp.tool.internal_error",
                tool=tool_name,
                error_type=type(exc).__name__,
            )
            return self._jsonrpc_result(
                req_id,
                self._tool_error("INTERNAL_ERROR", "Internal tool execution error"),
            )

        return self._jsonrpc_result(req_id, self._tool_ok(payload))

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 message & stdio stream loops
    # ------------------------------------------------------------------

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Process one decoded JSON-RPC 2.0 message; return None for notifications."""
        if not isinstance(message, dict):
            return self._jsonrpc_error(None, -32600, "Invalid Request")

        # JSON-RPC 2.0 §4.1: Any message without an "id" member is a notification.
        # Notifications MUST NEVER produce a JSON-RPC response on stdout.
        if "id" not in message:
            method = message.get("method")
            if method == "notifications/initialized":
                self.initialized = True
            return None

        req_id = message["id"]
        if not self._is_valid_request_id(req_id):
            return self._jsonrpc_error(None, -32600, "Invalid Request: invalid 'id' type")

        if message.get("jsonrpc") != "2.0":
            return self._jsonrpc_error(req_id, -32600, "Invalid Request: 'jsonrpc' must be '2.0'")

        method = message.get("method")
        if type(method) is not str or not method:
            return self._jsonrpc_error(req_id, -32600, "Invalid Request: 'method' must be a string")

        raw_params = message.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return self._jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object")

        if method == "initialize":
            return self._jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": MCP_SERVER_CAPABILITIES,
                    "serverInfo": MCP_SERVER_INFO,
                },
            )

        if method == "ping":
            return self._jsonrpc_result(req_id, {})

        if method == "tools/list":
            return self._jsonrpc_result(req_id, {"tools": list(_TOOL_DEFINITIONS)})

        if method == "tools/call":
            return self._handle_tools_call(req_id, params)

        return self._jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def handle_line(self, line: str) -> str | None:
        """Decode one newline-delimited JSON-RPC line and return a compact response line or None."""
        stripped = line.strip()
        if not stripped:
            return None

        try:
            message = json.loads(stripped, parse_constant=_reject_non_finite_json)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            self._log_stderr("mcp.parse_error", error_type=type(exc).__name__)
            err = self._jsonrpc_error(None, -32700, "Parse error")
            return json.dumps(err, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

        try:
            response = self.handle_message(message)
        except Exception as exc:  # noqa: BLE001 - guard stdio loop against unexpected faults
            self._log_stderr("mcp.internal_error", error_type=type(exc).__name__)
            req_id = message.get("id") if isinstance(message, dict) and "id" in message else None
            if req_id is not None and not self._is_valid_request_id(req_id):
                req_id = None
            response = self._jsonrpc_error(req_id, -32603, "Internal error")

        if response is None:
            return None
        return json.dumps(response, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    def serve_streams(self, stdin: TextIO, stdout: TextIO) -> None:
        """Serve newline-delimited JSON-RPC 2.0 messages until EOF on stdin."""
        while True:
            raw_line = stdin.readline()
            if raw_line == "":
                break
            response_line = self.handle_line(raw_line)
            if response_line is not None:
                stdout.write(response_line + "\n")
                stdout.flush()


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "MCP_SERVER_CAPABILITIES",
    "MCP_SERVER_INFO",
    "MCPSourceGetInput",
    "MCPStdioServer",
    "MCPTraceSearchInput",
    "MCPWatchdogStatusInput",
]
