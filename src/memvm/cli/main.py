"""Click CLI (`memvm`) exposing local-first and enterprise MemVM workflows."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, NoReturn

import click
import uvicorn
from pydantic import ValidationError as PydanticValidationError

from memvm.api.app import create_app
from memvm.auth.principal import AuthVerifier, HMACJWTVerifier, LocalHeaderVerifier
from memvm.core.canonical import canonical_json
from memvm.core.compiler import RuleCompiler
from memvm.core.errors import ConflictError, MemVMError, NotFoundError, ValidationError
from memvm.core.evaluator import RuleEvaluator
from memvm.core.events import assert_no_disallowed_keys
from memvm.core.guard_export import export_constraint_package
from memvm.core.lifecycle import LifecycleService
from memvm.core.models import (
    IDENTIFIER_RE,
    SHA256_DIGEST_RE,
    CohortCreateRequest,
    CohortStatus,
    CSMethod,
    EvaluationRequest,
    JobStatus,
    PairRecordInput,
    PairSplit,
    PawlExperimentCreateRequest,
    PawlTrialInput,
    RawTraceRecord,
    RuleInput,
    RuleState,
    SourcePublishRequest,
    TransitionRequest,
    TrialMode,
)
from memvm.evaluation.pawl import (
    PawlWatchdog,
    compute_skill_revision_digest,
    write_skill_watchdog_artifacts,
)
from memvm.evaluation.simulation import run_coverage_simulation
from memvm.mcp.server import MCPStdioServer
from memvm.storage.postgres import PostgresRepository
from memvm.storage.protocol import StorageRepository, SystemClock, bound_identifier
from memvm.storage.sqlite import SQLiteRepository
from memvm.traces.store import TraceService
from memvm.worker.evaluator_worker import EvaluationWorker

_SAFE_LOC_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}\Z")
_SAFE_SKILL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z")
_SUBJECT_ID_RE = re.compile(r"^[a-zA-Z0-9._:@-]{1,256}\Z")


def _reject_non_finite_json(constant: str) -> NoReturn:
    raise ValueError(f"Non-finite JSON constant not allowed: {constant}")


def _to_wire_value(obj: Any) -> Any:
    return json.loads(canonical_json(obj))


def _sanitize_pydantic_errors(errors: Sequence[dict[str, Any]]) -> str:
    """Format Pydantic validation failures without echoing submitted secret or raw values."""
    summaries: list[str] = []
    for err in errors[:5]:
        err_type = str(err.get("type", "validation_error"))
        raw_loc = err.get("loc", ())
        parts: list[str] = []
        if isinstance(raw_loc, (list, tuple)):
            last_idx = len(raw_loc) - 1
            for idx, seg in enumerate(raw_loc):
                if err_type == "extra_forbidden" and idx == last_idx:
                    parts.append("<extra>")
                elif isinstance(seg, int):
                    parts.append(str(seg))
                else:
                    seg_str = str(seg)
                    parts.append(
                        seg_str if _SAFE_LOC_SEGMENT_RE.fullmatch(seg_str) else "<field>"
                    )
        loc_str = ".".join(parts) if parts else "input"
        raw_msg = str(err.get("msg", err_type))
        if err_type == "json_invalid":
            msg = "Malformed JSON input"
        elif "Invalid isoformat string" in raw_msg:
            msg = "Invalid RFC3339 timestamp format"
        else:
            msg = raw_msg.split("\n", 1)[0][:180]
        summaries.append(f"{loc_str}: {msg}")
    return "Validation failed: " + "; ".join(summaries) if summaries else "Validation failed"


def _validate_safe_skill_id(skill_id: str) -> str:
    if (
        not isinstance(skill_id, str)
        or not skill_id
        or "/" in skill_id
        or "\\" in skill_id
        or ".." in skill_id
        or "\x00" in skill_id
        or not _SAFE_SKILL_ID_RE.fullmatch(skill_id)
    ):
        raise ValidationError(
            "INVALID_SKILL_ID",
            "skill_id must be a single safe identifier without path traversal",
        )
    return skill_id


def _validate_identifier(value: str, field_name: str, code: str) -> str:
    if type(value) is not str or not value or value != value.strip() or not IDENTIFIER_RE.fullmatch(value):
        raise ValidationError(code, f"{field_name} must be a valid non-empty identifier")
    return value


def _load_json_object(file_path: Path) -> dict[str, Any]:
    raw_text = file_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text, parse_constant=_reject_non_finite_json)
    if not isinstance(parsed, dict):
        raise ValidationError("INVALID_JSON_OBJECT", "Input JSON file must contain a JSON object")
    return parsed


def _load_jsonl_objects(file_path: Path) -> list[dict[str, Any]]:
    objects: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(file_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped, parse_constant=_reject_non_finite_json)
        if not isinstance(parsed, dict):
            raise ValidationError(
                "INVALID_JSON_OBJECT",
                f"JSONL line {line_no} must be a JSON object",
            )
        objects.append(parsed)
    return objects


def _atomic_write_json_file(target: Path, payload: Any) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    tmp_path.write_text(
        json.dumps(
            _to_wire_value(payload),
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, target)


def _open_repository(db: str) -> StorageRepository:
    """Open SQLite or PostgreSQL repository and apply packaged migrations automatically."""
    db_clean = db.strip()
    if not db_clean:
        raise ValidationError("INVALID_DB", "--db must be a non-empty SQLite path or PostgreSQL DSN")
    repo: StorageRepository
    if db_clean.startswith(("postgresql://", "postgres://")):
        repo = PostgresRepository(dsn=db_clean)
    else:
        repo = SQLiteRepository(db_clean)
    try:
        repo.apply_migrations()
    except Exception:
        close_fn = getattr(repo, "close", None)
        if callable(close_fn):
            close_fn()
        raise
    return repo


@contextmanager
def _repo_context(db: str) -> Iterator[StorageRepository]:
    repo = _open_repository(db)
    try:
        yield repo
    finally:
        close_fn = getattr(repo, "close", None)
        if callable(close_fn):
            close_fn()


def _emit_output(payload: Any, *, as_json: bool, text: str | None = None) -> None:
    if as_json or text is None:
        click.echo(
            json.dumps(
                _to_wire_value(payload),
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
            )
        )
    else:
        click.echo(text)


def _fail_cli(code: str, message: str, *, as_json: bool, exit_code: int = 1) -> NoReturn:
    if as_json:
        click.echo(
            json.dumps(
                {"error": {"code": code, "message": message}},
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
            ),
            err=True,
        )
    else:
        click.echo(f"Error [{code}]: {message}", err=True)
    raise SystemExit(exit_code)


@contextmanager
def _cli_error_guard(*, as_json: bool) -> Iterator[None]:
    try:
        yield
    except MemVMError as exc:
        _fail_cli(exc.code, exc.message, as_json=as_json)
    except PydanticValidationError as exc:
        _fail_cli("VALIDATION_ERROR", _sanitize_pydantic_errors(exc.errors()), as_json=as_json)
    except json.JSONDecodeError as exc:
        _fail_cli(
            "INVALID_JSON",
            f"Malformed JSON at line {exc.lineno}, column {exc.colno}",
            as_json=as_json,
        )
    except ValueError as exc:
        raw_val_msg = str(exc)
        safe_val_msg = (
            "Invalid RFC3339 timestamp format"
            if "Invalid isoformat string" in raw_val_msg
            else raw_val_msg
        )
        _fail_cli("INVALID_ARGUMENT", safe_val_msg, as_json=as_json)
    except OSError as exc:
        _fail_cli("IO_ERROR", str(exc), as_json=as_json)


def _get_db(ctx: click.Context) -> str:
    obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    return str(obj.get("db", "./memvm.db"))


def _configure_stderr_logging() -> None:
    """Route Python logging exclusively to stderr so MCP stdout remains pure JSON-RPC."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        stream = getattr(handler, "stream", None)
        if stream is sys.stdout:
            root.removeHandler(handler)
    structured = logging.getLogger("memvm.structured")
    for handler in list(structured.handlers):
        stream = getattr(handler, "stream", None)
        if stream is sys.stdout:
            structured.removeHandler(handler)
    if not structured.handlers and not root.handlers:
        err_handler = logging.StreamHandler(sys.stderr)
        err_handler.setFormatter(logging.Formatter("%(message)s"))
        structured.addHandler(err_handler)
        structured.propagate = False


# ---------------------------------------------------------------------------
# Top-level Click CLI Group
# ---------------------------------------------------------------------------


@click.group(name="memvm")
@click.option(
    "--db",
    default="./memvm.db",
    show_default=True,
    envvar="MEMVM_DB",
    help="SQLite database path or PostgreSQL DSN (postgresql://...).",
)
@click.pass_context
def cli(ctx: click.Context, db: str) -> None:
    """MemVM: typed, clause-bound, drift-aware, and anytime-valid experience compiler."""
    ctx.ensure_object(dict)
    ctx.obj["db"] = db


# ---------------------------------------------------------------------------
# serve & worker
# ---------------------------------------------------------------------------


@cli.command("serve")
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind host address.")
@click.option("--port", default=8000, show_default=True, type=int, help="Bind TCP port.")
@click.option(
    "--auth-mode",
    type=click.Choice(["jwt", "local-headers"], case_sensitive=False),
    default="jwt",
    show_default=True,
    help="Authentication mode for /v1 endpoints.",
)
@click.option(
    "--jwt-secret",
    default=None,
    envvar="MEMVM_JWT_SECRET",
    help="HS256 signing secret (required when --auth-mode=jwt).",
)
@click.option("--jwt-issuer", default="memvm", show_default=True, help="Expected JWT iss claim.")
@click.option(
    "--jwt-audience",
    default="memvm-api",
    show_default=True,
    help="Expected JWT aud claim.",
)
@click.option(
    "--guard-signing-key",
    default=None,
    envvar="MEMVM_GUARD_SIGNING_KEY",
    help="Optional HMAC-SHA256 signing key for ConstraintPackage exports.",
)
@click.option(
    "--enforce-pawl-gate",
    is_flag=True,
    default=False,
    help="Opt-in enforcement blocking promotion of rules with CERTIFIED_RETIRE certificates.",
)
@click.pass_context
def cmd_serve(
    ctx: click.Context,
    host: str,
    port: int,
    auth_mode: str,
    jwt_secret: str | None,
    jwt_issuer: str,
    jwt_audience: str,
    guard_signing_key: str | None,
    enforce_pawl_gate: bool,
) -> None:
    """Run the MemVM /v1 FastAPI HTTP service via Uvicorn."""
    with _cli_error_guard(as_json=False):
        clock = SystemClock()
        mode_lower = auth_mode.lower()
        verifier: AuthVerifier
        if mode_lower == "jwt":
            if not jwt_secret:
                raise ValidationError(
                    "MISSING_JWT_SECRET",
                    "--jwt-secret (or MEMVM_JWT_SECRET) is required when --auth-mode=jwt",
                )
            verifier = HMACJWTVerifier(
                secret=jwt_secret,
                issuer=jwt_issuer,
                audience=jwt_audience,
                clock=clock,
            )
        else:
            verifier = LocalHeaderVerifier()

        with _repo_context(_get_db(ctx)) as repo:
            app = create_app(
                repo=repo,
                auth_verifier=verifier,
                clock=clock,
                guard_signing_key=guard_signing_key,
                enforce_pawl_retirement_gate=enforce_pawl_gate,
            )
            uvicorn.run(app, host=host, port=port)


@cli.command("worker")
@click.option("--once", is_flag=True, default=False, help="Process at most one due job and exit.")
@click.option(
    "--poll-interval",
    default=1.0,
    show_default=True,
    type=float,
    help="Polling interval in seconds when running continuously.",
)
@click.option(
    "--lease-seconds",
    default=30,
    show_default=True,
    type=int,
    help="Lease duration in seconds for fenced job execution.",
)
@click.option(
    "--auto-retire-active",
    is_flag=True,
    default=False,
    help="Opt-in automatic quarantine of ACTIVE rules certified for retirement by PAWL.",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_worker(
    ctx: click.Context,
    once: bool,
    poll_interval: float,
    lease_seconds: int,
    auto_retire_active: bool,
    as_json: bool,
) -> None:
    """Run the atomically fenced background evaluation worker."""
    with _cli_error_guard(as_json=as_json):
        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            worker = EvaluationWorker(
                repo=repo,
                clock=clock,
                lease_seconds=lease_seconds,
                auto_retire_active=auto_retire_active,
            )
            if once:
                processed = worker.run_once()
                _emit_output(
                    {"processed": processed},
                    as_json=as_json,
                    text="Processed 1 job." if processed else "No due jobs.",
                )
            else:
                try:
                    worker.run_forever(poll_interval_s=poll_interval)
                except KeyboardInterrupt:
                    pass


# ---------------------------------------------------------------------------
# source put | get
# ---------------------------------------------------------------------------


@cli.group("source")
def source_group() -> None:
    """Manage versioned authoritative policy source clauses."""


@source_group.command("put")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--source-id", required=True, help="Source clause identifier.")
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--subject", required=True, help="Publishing actor identifier.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_source_put(
    ctx: click.Context,
    file_path: Path,
    source_id: str,
    tenant: str,
    subject: str,
    as_json: bool,
) -> None:
    """Publish a source clause revision from a JSON file and quarantine drifted rules."""
    with _cli_error_guard(as_json=as_json):
        raw = _load_json_object(file_path)
        req = SourcePublishRequest.model_validate(raw)
        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            lifecycle = LifecycleService(repo=repo, clock=clock)
            result = lifecycle.publish_source(
                tenant_id=tenant,
                source_id=source_id,
                req=req,
                actor=subject,
            )
            current_revision = result.revision.revision
            if not result.created:
                pointer = repo.get_source(tenant, source_id)
                if pointer is not None:
                    current_revision = pointer[0]
            payload = {
                "created": result.created,
                "source_id": source_id,
                "current_revision": current_revision,
                "revision": _to_wire_value(result.revision),
                "quarantined_rules": result.quarantined_rules,
            }
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"Source {source_id} revision {result.revision.revision} "
                    f"({'created' if result.created else 'replayed'}); "
                    f"quarantined={len(result.quarantined_rules)}"
                ),
            )


@source_group.command("get")
@click.argument("source_id")
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_source_get(
    ctx: click.Context,
    source_id: str,
    tenant: str,
    as_json: bool,
) -> None:
    """Read the current pointer and latest clause revision for a source."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        _validate_identifier(source_id, "source_id", "INVALID_SOURCE_ID")
        with _repo_context(_get_db(ctx)) as repo:
            found = repo.get_source(tenant, source_id)
            if found is None:
                raise NotFoundError("SOURCE_NOT_FOUND", f"Source {source_id!r} not found")
            current_revision, revision = found
            payload = {
                "source_id": source_id,
                "current_revision": current_revision,
                "revision": _to_wire_value(revision),
            }
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"Source {source_id}: current_revision={current_revision}, "
                    f"threshold_minor={revision.threshold_minor}"
                ),
            )


# ---------------------------------------------------------------------------
# rule compile | transition | eval | export-guard
# ---------------------------------------------------------------------------


@cli.group("rule")
def rule_group() -> None:
    """Compile, govern, evaluate, and export advisory rules."""


@rule_group.command("compile")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--rule-id", required=True, help="Target rule identifier.")
@click.option("--version", required=True, type=int, help="Strict positive rule version.")
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--subject", required=True, help="Authoring actor identifier.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_rule_compile(
    ctx: click.Context,
    file_path: Path,
    rule_id: str,
    version: int,
    tenant: str,
    subject: str,
    as_json: bool,
) -> None:
    """Compile a declarative RuleInput JSON file into an immutable SHADOW rule version."""
    with _cli_error_guard(as_json=as_json):
        raw = _load_json_object(file_path)
        rule_input = RuleInput.model_validate(raw)
        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            compiler = RuleCompiler(repo=repo, clock=clock)
            record, created = compiler.compile_rule(
                tenant_id=tenant,
                rule_id=rule_id,
                version=version,
                rule_input=rule_input,
                actor=subject,
            )
            payload = _to_wire_value(record)
            payload["created"] = created
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"Rule {record.rule_id} v{record.version} [{record.state.value}] "
                    f"({'created' if created else 'replayed'}) digest={record.compiled_digest}"
                ),
            )


@rule_group.command("transition")
@click.argument("rule_id")
@click.argument("version", type=int)
@click.option("--transition-id", required=True, help="Idempotent transition identifier.")
@click.option(
    "--expected",
    "expected_state",
    required=True,
    type=click.Choice([s.value for s in RuleState], case_sensitive=False),
    help="Expected current rule state.",
)
@click.option(
    "--target",
    "target_state",
    required=True,
    type=click.Choice([s.value for s in RuleState], case_sensitive=False),
    help="Desired target rule state.",
)
@click.option("--review-id", required=True, help="Dual-control review identifier.")
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--reviewer", required=True, help="Reviewing actor identifier (must differ from author).")
@click.option("--reason", default="", help="Optional transition reason.")
@click.option(
    "--enforce-pawl-gate",
    is_flag=True,
    default=False,
    help="Enforce PAWL CERTIFIED_RETIRE block during promotion.",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_rule_transition(
    ctx: click.Context,
    rule_id: str,
    version: int,
    transition_id: str,
    expected_state: str,
    target_state: str,
    review_id: str,
    tenant: str,
    reviewer: str,
    reason: str,
    enforce_pawl_gate: bool,
    as_json: bool,
) -> None:
    """Apply an atomic dual-control rule lifecycle transition."""
    with _cli_error_guard(as_json=as_json):
        req = TransitionRequest(
            expected_state=RuleState(expected_state.upper()),
            target_state=RuleState(target_state.upper()),
            review_id=review_id,
            reason=reason,
        )
        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            lifecycle = LifecycleService(
                repo=repo,
                clock=clock,
                enforce_pawl_retirement_gate=enforce_pawl_gate,
            )
            rule, transition, created = lifecycle.transition_rule(
                tenant_id=tenant,
                rule_id=rule_id,
                version=version,
                transition_id=transition_id,
                req=req,
                reviewer_id=reviewer,
            )
            payload = {
                "rule": _to_wire_value(rule),
                "transition": _to_wire_value(transition),
                "created": created,
            }
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"Rule {rule.rule_id} v{rule.version}: "
                    f"{transition.from_state.value} -> {transition.to_state.value} "
                    f"(transition={transition.transition_id})"
                ),
            )


@rule_group.command("eval")
@click.option("--run-id", default=None, help="Optional standalone host execution correlation identifier.")
@click.option("--rule-id", default=None, help="Optional explicit rule identifier for direct mode.")
@click.option("--tool", required=True, help="Dotted lowercase tool identifier.")
@click.option("--currency", required=True, help="3-letter uppercase ISO-4217 currency code.")
@click.option(
    "--amount-minor",
    required=True,
    type=int,
    help="Signed 64-bit integer amount in minor currency units.",
)
@click.option("--scope-path", default="base", show_default=True, help="Contiguous scope path.")
@click.option("--tool-schema-digest", default=None, help="Optional sha256 tool schema digest.")
@click.option(
    "--observation-json",
    default=None,
    help="Optional JSON object string containing typed observation fields.",
)
@click.option(
    "--belief-entropy",
    default=None,
    type=float,
    help="Optional non-negative belief entropy for selective drift probing.",
)
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_rule_eval(
    ctx: click.Context,
    run_id: str | None,
    rule_id: str | None,
    tool: str,
    currency: str,
    amount_minor: int,
    scope_path: str,
    tool_schema_digest: str | None,
    observation_json: str | None,
    belief_entropy: float | None,
    tenant: str,
    as_json: bool,
) -> None:
    """Evaluate active advisory rules in a strictly read-only single snapshot."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        observation: dict[str, Any] = {}
        if observation_json is not None:
            parsed_obs = json.loads(observation_json, parse_constant=_reject_non_finite_json)
            if not isinstance(parsed_obs, dict):
                raise ValidationError(
                    "INVALID_OBSERVATION",
                    "--observation-json must decode to a JSON object",
                )
            observation = parsed_obs

        req = EvaluationRequest(
            run_id=run_id,
            rule_id=rule_id,
            tool=tool,
            currency=currency,
            amount_minor=amount_minor,
            scope_path=scope_path,
            tool_schema_digest=tool_schema_digest,
            observation=observation,
            belief_entropy=belief_entropy,
        )
        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            evaluator = RuleEvaluator(repo=repo, clock=clock)
            resp = evaluator.evaluate(tenant_id=tenant, req=req)
            payload = _to_wire_value(resp)
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"decision={resp.decision.value} reason={resp.reason.value} "
                    f"rule={resp.rule_id or '-'} v{resp.rule_version or '-'} "
                    f"drift_probe={resp.drift_probe_triggered}"
                ),
            )


@rule_group.command("export-guard")
@click.argument("rule_id")
@click.argument("version", type=int)
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option(
    "--out",
    "out_path",
    default=None,
    type=click.Path(dir_okay=False, path_type=Path),
    help="Optional file path to write the exported ConstraintPackage JSON.",
)
@click.option(
    "--signing-key",
    default=None,
    envvar="MEMVM_GUARD_SIGNING_KEY",
    help="Optional HMAC-SHA256 signing key.",
)
@click.option("--key-id", default="default", show_default=True, help="HMAC signing key ID.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_rule_export_guard(
    ctx: click.Context,
    rule_id: str,
    version: int,
    tenant: str,
    out_path: Path | None,
    signing_key: str | None,
    key_id: str,
    as_json: bool,
) -> None:
    """Export a reviewed, fresh ACTIVE rule version as a ConstraintPackage for Epoch."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            pkg = export_constraint_package(
                repo=repo,
                clock=clock,
                tenant_id=tenant,
                rule_id=rule_id,
                version=version,
                signing_key=signing_key,
                key_id=key_id,
            )
            payload = _to_wire_value(pkg)
            if out_path is not None:
                _atomic_write_json_file(out_path, payload)
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"Exported ConstraintPackage for {pkg.rule_id} v{pkg.rule_version} "
                    f"digest={pkg.package_digest}"
                    + (f" -> {out_path}" if out_path is not None else "")
                ),
            )


# ---------------------------------------------------------------------------
# eval run
# ---------------------------------------------------------------------------


@cli.group("eval")
def eval_group() -> None:
    """Run fixed-cohort paired evaluations (mem_pairs)."""


@eval_group.command("run")
@click.argument("cohort_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("pairs_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option(
    "--subject",
    default="cli-reviewer",
    show_default=True,
    help="Reviewer identifier creating the cohort.",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_eval_run(
    ctx: click.Context,
    cohort_file: Path,
    pairs_file: Path,
    tenant: str,
    subject: str,
    as_json: bool,
) -> None:
    """Create a cohort, append mem_pairs from JSONL, seal, and evaluate via the fenced worker."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        _validate_identifier(subject, "subject", "INVALID_SUBJECT")

        raw_cohort = _load_json_object(cohort_file)
        cohort_req = CohortCreateRequest.model_validate(raw_cohort)

        raw_pairs = _load_jsonl_objects(pairs_file)
        pairs = [PairRecordInput.model_validate(item) for item in raw_pairs]

        seen_pair_ids: set[str] = set()
        seen_case_ids: set[str] = set()
        eval_holdout_count = 0
        for pair in pairs:
            if pair.pair_id in seen_pair_ids:
                raise ConflictError(
                    "PAIR_ALREADY_EXISTS",
                    f"Duplicate pair_id {pair.pair_id!r} in cohort {cohort_req.cohort_id!r}",
                )
            seen_pair_ids.add(pair.pair_id)
            if pair.case_id in seen_case_ids:
                raise ConflictError(
                    "DUPLICATE_CASE_ID",
                    f"Duplicate case_id {pair.case_id!r} in cohort {cohort_req.cohort_id!r}",
                )
            seen_case_ids.add(pair.case_id)
            if pair.split in (PairSplit.EVAL, PairSplit.HOLDOUT):
                eval_holdout_count += 1
        if eval_holdout_count != cohort_req.sample_count:
            raise ConflictError(
                "COHORT_SAMPLE_COUNT_MISMATCH",
                (
                    f"Cohort {cohort_req.cohort_id!r} requires exactly {cohort_req.sample_count} "
                    f"EVAL/HOLDOUT cases before finalization, found {eval_holdout_count}"
                ),
            )

        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            now = clock.now()
            cohort_dict = cohort_req.model_dump(mode="python")
            cohort_dict["status"] = CohortStatus.FROZEN.value
            cohort_dict["summary"] = None
            cohort_dict["created_by"] = subject
            cohort_dict["created_at"] = now
            cohort_dict["updated_at"] = now
            repo.create_cohort(tenant, cohort_dict)

            added = 0
            if pairs:
                added = repo.add_pairs(
                    tenant_id=tenant,
                    cohort_id=cohort_req.cohort_id,
                    pairs=pairs,
                    now=now,
                )

            job = repo.finalize_cohort_atomic(
                tenant_id=tenant,
                cohort_id=cohort_req.cohort_id,
                now=clock.now(),
            )

            worker = EvaluationWorker(repo=repo, clock=clock)
            worker.run_job(tenant, job.job_id)

            finished_job = repo.get_job(tenant, job.job_id)
            if finished_job is None:
                raise NotFoundError("JOB_NOT_FOUND", f"Evaluation job {job.job_id!r} not found")
            if finished_job.status != JobStatus.COMPLETED:
                err_text = finished_job.last_error or f"Evaluation job ended with {finished_job.status.value}"
                code = "EVAL_COHORT_FAILED"
                message = err_text
                if ":" in err_text:
                    maybe_code, maybe_msg = err_text.split(":", 1)
                    if re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", maybe_code.strip()):
                        code = maybe_code.strip()
                        message = maybe_msg.strip() or err_text
                raise ValidationError(code, message)

            updated_cohort = repo.get_cohort(tenant, cohort_req.cohort_id)
            if updated_cohort is None:
                raise NotFoundError(
                    "COHORT_NOT_FOUND", f"Cohort {cohort_req.cohort_id!r} not found"
                )
            payload = {
                "cohort_id": cohort_req.cohort_id,
                "job_id": job.job_id,
                "status": updated_cohort["status"],
                "added_pairs": added,
                "summary": updated_cohort["summary"],
            }
            summary = updated_cohort["summary"] or {}
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"Cohort {cohort_req.cohort_id}: status={updated_cohort['status']} "
                    f"valid_pairs={summary.get('valid_pairs')} "
                    f"recommendation={summary.get('recommendation')}"
                ),
            )


# ---------------------------------------------------------------------------
# watchdog audit | status | simulate
# ---------------------------------------------------------------------------


@cli.group("watchdog")
def watchdog_group() -> None:
    """Run PAWL anytime-valid skill/rule audits, status checks, and simulations."""


@watchdog_group.command("audit")
@click.argument("trials_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--skill-id", required=True, help="Local skill identifier.")
@click.option("--tenant", default="local", show_default=True, help="Tenant identifier.")
@click.option(
    "--subject",
    default="cli-watchdog",
    show_default=True,
    help="Actor recording the experiment and trials.",
)
@click.option(
    "--skills-dir",
    default=None,
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory containing <skill_id>/SKILL.md and .memvm/ watchdog sidecars.",
)
@click.option(
    "--skill-revision",
    default=None,
    help="Explicit sha256:<hex> skill revision digest (optional if SKILL.md is in --skills-dir).",
)
@click.option(
    "--experiment-id",
    default=None,
    help="Optional PAWL experiment identifier (auto-generated when omitted).",
)
@click.option(
    "--mode",
    type=click.Choice([m.value for m in TrialMode], case_sensitive=False),
    default=TrialMode.PAIRED.value,
    show_default=True,
    help="PAWL trial normalization mode.",
)
@click.option(
    "--q-min",
    default=0.10,
    show_default=True,
    type=float,
    help="Minimum withholding probability bound for IPW_WITHHOLDING.",
)
@click.option("--alpha", default=0.05, show_default=True, type=float, help="Significance level.")
@click.option(
    "--min-samples",
    default=20,
    show_default=True,
    type=int,
    help="Minimum contiguous resolved samples before certification.",
)
@click.option(
    "--retire-threshold",
    default=0.0,
    show_default=True,
    type=float,
    help="Retire threshold (CERTIFIED_RETIRE when UCB < retire_threshold).",
)
@click.option(
    "--promote-threshold",
    default=0.0,
    show_default=True,
    type=float,
    help="Promote threshold (CERTIFIED_PROMOTE when LCB > promote_threshold).",
)
@click.option(
    "--method",
    type=click.Choice([m.value for m in CSMethod], case_sensitive=False),
    default=CSMethod.WSR_EB.value,
    show_default=True,
    help="Confidence sequence method.",
)
@click.option(
    "--evaluator-version",
    default="cli-v1",
    show_default=True,
    help="Evaluator contract version pinned on the experiment.",
)
@click.option(
    "--assignment-policy",
    default="cli-audit",
    show_default=True,
    help="Assignment policy label pinned on the experiment.",
)
@click.option(
    "--authorized",
    is_flag=True,
    default=False,
    help="Explicitly authorize IPW withholding trials for this experiment.",
)
@click.option(
    "--apply-frontmatter",
    is_flag=True,
    default=False,
    help="Opt-in edit of SKILL.md YAML frontmatter on CERTIFIED_RETIRE (creates SKILL.md.bak).",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_watchdog_audit(
    ctx: click.Context,
    trials_file: Path,
    skill_id: str,
    tenant: str,
    subject: str,
    skills_dir: Path | None,
    skill_revision: str | None,
    experiment_id: str | None,
    mode: str,
    q_min: float,
    alpha: float,
    min_samples: int,
    retire_threshold: float,
    promote_threshold: float,
    method: str,
    evaluator_version: str,
    assignment_policy: str,
    authorized: bool,
    apply_frontmatter: bool,
    as_json: bool,
) -> None:
    """Audit a local skill's trials with PAWL and bind certificates to SKILL.md SHA-256."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        _validate_identifier(subject, "subject", "INVALID_SUBJECT")
        safe_skill_id = _validate_safe_skill_id(skill_id)

        if skill_revision is not None and not SHA256_DIGEST_RE.fullmatch(skill_revision):
            raise ValidationError(
                "INVALID_SKILL_REVISION",
                "--skill-revision must match ^sha256:[0-9a-f]{64}$",
            )

        # Resolve revision digest from <skills_dir>/<skill_id>/SKILL.md when present
        subject_revision_digest: str
        if skills_dir is not None:
            try:
                computed_digest = compute_skill_revision_digest(skills_dir, safe_skill_id)
            except NotFoundError:
                if skill_revision is None:
                    raise
                subject_revision_digest = skill_revision
            else:
                if skill_revision is not None and skill_revision != computed_digest:
                    raise ConflictError(
                        "SKILL_REVISION_MISMATCH",
                        "--skill-revision does not match the SHA-256 digest of SKILL.md",
                    )
                subject_revision_digest = computed_digest
        elif skill_revision is not None:
            subject_revision_digest = skill_revision
        else:
            raise ValidationError(
                "MISSING_SKILL_REVISION",
                "Provide --skills-dir containing <skill_id>/SKILL.md or --skill-revision",
            )

        raw_trials = _load_jsonl_objects(trials_file)
        trials = [PawlTrialInput.model_validate(item) for item in raw_trials]

        trial_mode = TrialMode(mode.upper())
        cs_method = CSMethod(method.upper())
        resolved_exp_id = (
            _validate_identifier(experiment_id, "experiment_id", "INVALID_EXPERIMENT_ID")
            if experiment_id is not None
            else bound_identifier(
                f"skill-audit-{safe_skill_id}-{uuid.uuid4().hex[:12]}",
                128,
            )
        )

        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            watchdog = PawlWatchdog(repo=repo, clock=clock)
            existing_exp = repo.get_pawl_experiment(tenant, resolved_exp_id)
            if existing_exp is None:
                watchdog.register_experiment(
                    tenant_id=tenant,
                    req=PawlExperimentCreateRequest(
                        experiment_id=resolved_exp_id,
                        subject_kind="SKILL",
                        subject_id=safe_skill_id,
                        subject_revision_digest=subject_revision_digest,
                        mode=trial_mode,
                        evaluator_version=evaluator_version,
                        assignment_policy=assignment_policy,
                        q_min=q_min,
                        alpha=alpha,
                        min_samples=min_samples,
                        authorized=authorized,
                    ),
                    actor=subject,
                )
            else:
                if (
                    existing_exp.subject_kind != "SKILL"
                    or existing_exp.subject_id != safe_skill_id
                    or existing_exp.subject_revision_digest != subject_revision_digest
                    or existing_exp.mode != trial_mode
                ):
                    raise ConflictError(
                        "EXPERIMENT_CONTRACT_MISMATCH",
                        f"Existing experiment {resolved_exp_id!r} contract does not match "
                        "skill_id, revision digest, or mode",
                    )

            for trial in trials:
                watchdog.record_trial(
                    tenant_id=tenant,
                    experiment_id=resolved_exp_id,
                    trial=trial,
                    actor=subject,
                )

            cert = watchdog.evaluate_experiment(
                tenant_id=tenant,
                experiment_id=resolved_exp_id,
                retire_threshold=retire_threshold,
                promote_threshold=promote_threshold,
                method=cs_method,
                save_certificate=True,
            )

            artifact_path: Path | None = None
            if skills_dir is not None:
                artifact_path = write_skill_watchdog_artifacts(
                    skills_dir=skills_dir,
                    cert=cert,
                    apply_frontmatter=apply_frontmatter,
                )

            payload = _to_wire_value(cert)
            payload["trials_ingested"] = len(trials)
            payload["artifact_path"] = None if artifact_path is None else str(artifact_path)
            _emit_output(
                payload,
                as_json=as_json,
                text=(
                    f"Skill {cert.subject_id} ({cert.subject_revision_digest}): "
                    f"decision={cert.decision.value} samples={cert.sample_count} "
                    f"mean_lift={cert.mean_lift} lcb={cert.lcb} ucb={cert.ucb}"
                ),
            )


@watchdog_group.command("status")
@click.option(
    "--subject-kind",
    required=True,
    type=click.Choice(["RULE", "SKILL"], case_sensitive=False),
    help="Subject kind (RULE or SKILL).",
)
@click.option("--subject-id", required=True, help="Subject identifier.")
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_watchdog_status(
    ctx: click.Context,
    subject_kind: str,
    subject_id: str,
    tenant: str,
    as_json: bool,
) -> None:
    """Inspect PAWL certificate history for a RULE or SKILL."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        if (
            type(subject_id) is not str
            or not subject_id
            or subject_id != subject_id.strip()
            or not _SUBJECT_ID_RE.fullmatch(subject_id)
        ):
            raise ValidationError(
                "INVALID_SUBJECT_ID",
                "subject_id must be a valid non-empty identifier",
            )
        kind = subject_kind.upper()
        with _repo_context(_get_db(ctx)) as repo:
            certs = repo.list_pawl_certificates(tenant, kind, subject_id)
            items = [_to_wire_value(c) for c in certs]
            payload = {
                "subject_kind": kind,
                "subject_id": subject_id,
                "latest": items[0] if items else None,
                "items": items,
                "count": len(items),
            }
            latest_decision = items[0]["decision"] if items else "NONE"
            _emit_output(
                payload,
                as_json=as_json,
                text=f"Watchdog status for {kind} {subject_id}: count={len(items)} latest={latest_decision}",
            )


@watchdog_group.command("simulate")
@click.option("--runs", default=120, show_default=True, type=int, help="Monte Carlo runs.")
@click.option("--trials", default=150, show_default=True, type=int, help="Trials per run.")
@click.option("--alpha", default=0.05, show_default=True, type=float, help="Significance level.")
@click.option("--seed", default=7, show_default=True, type=int, help="Deterministic RNG seed.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
def cmd_watchdog_simulate(
    runs: int,
    trials: int,
    alpha: float,
    seed: int,
    as_json: bool,
) -> None:
    """Run the deterministic PAWL coverage alarm and generous-grader sensitivity study."""
    with _cli_error_guard(as_json=as_json):
        summary = run_coverage_simulation(
            runs=runs,
            trials_per_run=trials,
            alpha=alpha,
            seed=seed,
        )
        _emit_output(
            summary,
            as_json=as_json,
            text=(
                f"PAWL simulation (runs={runs}, trials={trials}, alpha={alpha}, seed={seed}): "
                f"null_misses={summary['null_misses']}/{runs} "
                f"(alarm_max={summary['binomial_alarm_max_misses']}, "
                f"triggered={summary['binomial_alarm_triggered']}), "
                f"retire_45fp={summary['harmful_retire_rate_45_fp']:.3f}, "
                f"retire_70fp={summary['harmful_retire_rate_70_fp']:.3f}"
            ),
        )


# ---------------------------------------------------------------------------
# trace ingest | search | telemetry
# ---------------------------------------------------------------------------


@cli.group("trace")
def trace_group() -> None:
    """Archive, search, and compare raw episodic traces."""


@trace_group.command("ingest")
@click.argument("traces_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_trace_ingest(
    ctx: click.Context,
    traces_file: Path,
    tenant: str,
    as_json: bool,
) -> None:
    """Ingest raw traces from JSONL with recursive secret-field rejection."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        clock = SystemClock()
        raw_items = _load_jsonl_objects(traces_file)
        records: list[RawTraceRecord] = []
        for raw_item in raw_items:
            # Check disallowed secret keys BEFORE Pydantic validation so secret values
            # can never leak and nested secrets always raise DISALLOWED_DATA_FIELD.
            assert_no_disallowed_keys(raw_item)
            item = dict(raw_item)
            item.setdefault("tenant_id", tenant)
            item.setdefault("trace_record_id", f"trc-{uuid.uuid4().hex}")
            item.setdefault("occurred_at", clock.now())
            records.append(RawTraceRecord.model_validate(item))

        with _repo_context(_get_db(ctx)) as repo:
            service = TraceService(repo=repo)
            ingested = service.ingest_records(records, tenant_id=tenant)
            payload = {"ingested": ingested, "tenant_id": tenant}
            _emit_output(
                payload,
                as_json=as_json,
                text=f"Ingested {ingested} raw trace(s) for tenant {tenant}.",
            )


@trace_group.command("search")
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--tool", default=None, help="Filter by tool name.")
@click.option("--workflow", default=None, help="Filter by workflow name.")
@click.option("--result-status", default=None, help="Filter by result_status.")
@click.option(
    "--independent-success",
    type=click.Choice(["true", "false"], case_sensitive=False),
    default=None,
    help="Filter by independent_success boolean.",
)
@click.option("--query", default=None, help="Substring query across structured trace payloads.")
@click.option("--limit", default=100, show_default=True, type=int, help="Maximum traces returned.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_trace_search(
    ctx: click.Context,
    tenant: str,
    tool: str | None,
    workflow: str | None,
    result_status: str | None,
    independent_success: str | None,
    query: str | None,
    limit: int,
    as_json: bool,
) -> None:
    """Deterministically search raw episodic traces for a tenant."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        parsed_success: bool | None = None
        if independent_success is not None:
            parsed_success = independent_success.lower() == "true"

        with _repo_context(_get_db(ctx)) as repo:
            service = TraceService(repo=repo)
            records = service.search(
                tenant_id=tenant,
                tool=tool,
                workflow=workflow,
                result_status=result_status,
                independent_success=parsed_success,
                query=query,
                limit=limit,
            )
            items = [_to_wire_value(rec) for rec in records]
            payload = {"items": items, "count": len(items)}
            _emit_output(
                payload,
                as_json=as_json,
                text=f"Found {len(items)} trace(s) for tenant {tenant}.",
            )


@trace_group.command("telemetry")
@click.option("--tenant", required=True, help="Tenant identifier.")
@click.option("--tool", default=None, help="Filter by tool name.")
@click.option("--workflow", default=None, help="Filter by workflow name.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def cmd_trace_telemetry(
    ctx: click.Context,
    tenant: str,
    tool: str | None,
    workflow: str | None,
    as_json: bool,
) -> None:
    """Compare compiled-rule vs. raw-trace-search accuracy, cost, and latency."""
    with _cli_error_guard(as_json=as_json):
        _validate_identifier(tenant, "tenant", "INVALID_TENANT_ID")
        with _repo_context(_get_db(ctx)) as repo:
            service = TraceService(repo=repo)
            summary = service.telemetry(
                tenant_id=tenant,
                tool=tool,
                workflow=workflow,
            )
            _emit_output(
                summary,
                as_json=as_json,
                text=(
                    f"Telemetry (total={summary['total_traces']}): "
                    f"compiled={summary['compiled_rule']['count']}, "
                    f"raw_search={summary['raw_trace_search']['count']}, "
                    f"unknown={summary['unknown']['count']}"
                ),
            )


# ---------------------------------------------------------------------------
# mcp stdio server
# ---------------------------------------------------------------------------


@cli.command("mcp")
@click.option(
    "--tenant",
    default=None,
    envvar="MEMVM_TENANT_ID",
    help="Bound tenant identifier (or set MEMVM_TENANT_ID).",
)
@click.option(
    "--subject",
    default=None,
    envvar="MEMVM_SUBJECT",
    help="Bound subject identifier (or set MEMVM_SUBJECT).",
)
@click.pass_context
def cmd_mcp(ctx: click.Context, tenant: str | None, subject: str | None) -> None:
    """Start the MCP 2025-11-25 JSON-RPC 2.0 stdio server bound to (tenant, subject)."""
    _configure_stderr_logging()
    with _cli_error_guard(as_json=False):
        if tenant is None or not tenant.strip():
            raise ValidationError(
                "MISSING_TENANT_ID",
                "--tenant (or MEMVM_TENANT_ID) is required to start the MCP server",
            )
        if subject is None or not subject.strip():
            raise ValidationError(
                "MISSING_SUBJECT",
                "--subject (or MEMVM_SUBJECT) is required to start the MCP server",
            )

        clock = SystemClock()
        with _repo_context(_get_db(ctx)) as repo:
            server = MCPStdioServer(
                repo=repo,
                clock=clock,
                tenant_id=tenant,
                subject=subject,
                log_stream=sys.stderr,
            )
            server.serve_streams(sys.stdin, sys.stdout)


if __name__ == "__main__":
    cli()
