"""Recoverable post-commit advisory LLM enrichment service (M10.6 / P10-EXIT-01/02/05).

Runs strictly AFTER deterministic incident persistence commits and AFTER ingestion
checkpoint leases are released. Uses PostgreSQL row-level locking (`FOR UPDATE SKIP LOCKED`
+ post-lock `clock_timestamp()`) and a monotonically increasing `enrichment_generation`
claim token so crashes, restarts, same-owner reclamation, and concurrent workers recover
cleanly without Redis, Celery, Kafka, or any new distributed infrastructure.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from agents.mitigation_agent import generate_mitigation_node
from agents.report_agent import (
    PERMANENT_REPORT_ERROR_CODES,
    build_report_content_from_incident,
    resolve_immutable_artifact_path,
    save_report_artifacts,
)
from agents.state import AgentState
from agents.threat_agent import extract_threat_intel_node
from sqlalchemy import and_, exists, func, or_, select, text, tuple_
from sqlalchemy.orm import Session, aliased, selectinload, sessionmaker

from zylar.core.llm_resilience import LLMCapacityExhaustedError, get_llm_circuit_breaker
from zylar.core.metrics import get_metrics_collector
from zylar.core.redaction import sanitize_exception_message, sanitize_text
from zylar.core.settings import Settings, get_settings
from zylar.persistence.models import IncidentModel, ReportArtifactModel

logger = logging.getLogger("zylar.ingestion.enrichment")

DEFAULT_MAX_ENRICHMENT_ATTEMPTS = 3
DEFAULT_ENRICHMENT_LEASE_SECONDS = 30
DEFAULT_ENRICHMENT_RETRY_BACKOFF_SECONDS = 15.0
DEFAULT_REAPER_BATCH_SIZE = 50
DEFAULT_ENRICHMENT_LOCK_TIMEOUT_MS = 3000
DEFAULT_ENRICHMENT_STMT_TIMEOUT_MS = 5000
DEFAULT_REPORT_FAILURE_COOLDOWN_SECONDS = 30.0
_MAX_COOLDOWN_ENTRIES = 512

_RECONCILE_STATE_LOCK = threading.Lock()
_RECONCILE_FAILURE_COOLDOWN: dict[uuid.UUID, float] = {}
_MISSING_FILE_SCAN_CURSOR: tuple[str, str] | None = None
_DB_RECONCILE_CURSOR: tuple[datetime, uuid.UUID] | None = None
_DB_RECONCILE_CYCLE_COUNT = 0
_DB_RECONCILE_RESET_INTERVAL = 8


def reset_report_reconciliation_state() -> None:
    """Clears in-process report reconciliation cursors and failure cooldown state (testing/maintenance)."""
    global _MISSING_FILE_SCAN_CURSOR, _DB_RECONCILE_CURSOR, _DB_RECONCILE_CYCLE_COUNT
    with _RECONCILE_STATE_LOCK:
        _RECONCILE_FAILURE_COOLDOWN.clear()
        _MISSING_FILE_SCAN_CURSOR = None
        _DB_RECONCILE_CURSOR = None
        _DB_RECONCILE_CYCLE_COUNT = 0


def _prune_and_snapshot_cooldowns(now_mono: float) -> set[uuid.UUID]:
    """Prunes expired failure cooldown entries and returns currently cooled incident UUIDs."""
    with _RECONCILE_STATE_LOCK:
        expired = [k for k, deadline in _RECONCILE_FAILURE_COOLDOWN.items() if deadline <= now_mono]
        for k in expired:
            _RECONCILE_FAILURE_COOLDOWN.pop(k, None)
        return set(_RECONCILE_FAILURE_COOLDOWN.keys())


def _record_reconcile_outcome_cooldown(
    inc_uuid: uuid.UUID,
    *,
    succeeded: bool,
    cooldown_seconds: float,
) -> None:
    """Applies a bounded cooldown after a failed reconciliation attempt so it cannot starve others."""
    with _RECONCILE_STATE_LOCK:
        if succeeded:
            _RECONCILE_FAILURE_COOLDOWN.pop(inc_uuid, None)
            return
        if cooldown_seconds <= 0:
            return
        now_mono = time.monotonic()
        if len(_RECONCILE_FAILURE_COOLDOWN) >= _MAX_COOLDOWN_ENTRIES:
            expired = [
                k for k, deadline in _RECONCILE_FAILURE_COOLDOWN.items() if deadline <= now_mono
            ]
            for k in expired:
                _RECONCILE_FAILURE_COOLDOWN.pop(k, None)
            if len(_RECONCILE_FAILURE_COOLDOWN) >= _MAX_COOLDOWN_ENTRIES:
                oldest_key = min(
                    _RECONCILE_FAILURE_COOLDOWN, key=lambda k: _RECONCILE_FAILURE_COOLDOWN[k]
                )
                _RECONCILE_FAILURE_COOLDOWN.pop(oldest_key, None)
        _RECONCILE_FAILURE_COOLDOWN[inc_uuid] = now_mono + cooldown_seconds


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _is_postgresql_session(session: Session) -> bool:
    try:
        bind = session.get_bind()
    except Exception:
        return False
    return (
        bind is not None
        and getattr(bind, "dialect", None) is not None
        and bind.dialect.name == "postgresql"
    )


def _set_enrichment_timeouts(
    session: Session,
    *,
    lock_timeout_ms: int = DEFAULT_ENRICHMENT_LOCK_TIMEOUT_MS,
    statement_timeout_ms: int = DEFAULT_ENRICHMENT_STMT_TIMEOUT_MS,
) -> None:
    if not _is_postgresql_session(session):
        return
    l_ms = max(1, int(lock_timeout_ms))
    s_ms = max(1, int(statement_timeout_ms))
    session.execute(text(f"SET LOCAL lock_timeout = '{l_ms}ms'"))
    session.execute(text(f"SET LOCAL statement_timeout = '{s_ms}ms'"))


def _db_now(session: Session) -> datetime:
    if _is_postgresql_session(session):
        val = session.execute(text("SELECT clock_timestamp()")).scalar_one()
        if isinstance(val, datetime):
            return _ensure_utc(val) or datetime.now(UTC)
    return datetime.now(UTC)


def _check_enrichment_fence(
    row: IncidentModel | None,
    *,
    claimed_uuid: uuid.UUID,
    owner_id: str,
    claim_generation: int,
    db_now: datetime,
) -> bool:
    """Validates exact writeback authority after acquiring row lock `FOR UPDATE`.

    Checks identity, owner, exact monotonic claim generation, current IN_PROGRESS state,
    and post-lock lease expiration against PostgreSQL `clock_timestamp()`.
    """
    if row is None:
        return False
    if row.id != claimed_uuid:
        return False
    if row.enrichment_owner != owner_id:
        return False
    if int(row.enrichment_generation or 0) != claim_generation:
        return False
    if row.enrichment_status != "IN_PROGRESS":
        return False
    expires_at = _ensure_utc(row.enrichment_lease_expires_at)
    if expires_at is None or expires_at <= db_now:
        return False
    return True


def reap_expired_final_attempt_enrichments(
    session: Session,
    *,
    max_attempts: int = DEFAULT_MAX_ENRICHMENT_ATTEMPTS,
    batch_size: int = DEFAULT_REAPER_BATCH_SIZE,
) -> int:
    """Transitions a bounded batch of expired IN_PROGRESS rows at max attempts to terminal FAILED."""
    if batch_size <= 0:
        raise ValueError("batch_size must be positive.")
    _set_enrichment_timeouts(session)
    now = _db_now(session)
    stmt = (
        select(IncidentModel)
        .where(
            and_(
                IncidentModel.enrichment_status == "IN_PROGRESS",
                IncidentModel.enrichment_attempts >= max_attempts,
                IncidentModel.enrichment_lease_expires_at.is_not(None),
                IncidentModel.enrichment_lease_expires_at <= now,
            )
        )
        .order_by(IncidentModel.enrichment_lease_expires_at.asc())
        .limit(batch_size)
        .with_for_update(skip_locked=True)
    )
    rows = list(session.execute(stmt).scalars().all())
    for row in rows:
        row.enrichment_status = "FAILED"
        row.enrichment_owner = None
        row.enrichment_lease_expires_at = None
        row.enrichment_next_retry_at = None
        if not row.enrichment_last_error:
            row.enrichment_last_error = "ENRICHMENT_LEASE_EXPIRED_MAX_ATTEMPTS"
    if rows:
        session.flush()
    return len(rows)


def claim_enrichment_incident(
    session: Session,
    owner_id: str,
    *,
    incident_uuid: uuid.UUID | None = None,
    lease_seconds: int = DEFAULT_ENRICHMENT_LEASE_SECONDS,
    max_attempts: int = DEFAULT_MAX_ENRICHMENT_ATTEMPTS,
    reaper_batch_size: int = DEFAULT_REAPER_BATCH_SIZE,
) -> tuple[IncidentModel | None, int]:
    """Reaps bounded expired final-attempt rows and claims one eligible incident.

    Returns `(claimed_incident_or_none, reaped_count)`. Callers MUST commit even when
    `claimed_incident` is `None` if `reaped_count > 0` so terminal transitions persist!
    """
    if lease_seconds <= 0:
        raise ValueError("lease_seconds must be positive.")
    reaped = reap_expired_final_attempt_enrichments(
        session,
        max_attempts=max_attempts,
        batch_size=reaper_batch_size,
    )
    now = _db_now(session)
    eligible = and_(
        IncidentModel.enrichment_attempts < max_attempts,
        or_(
            and_(
                IncidentModel.enrichment_status == "PENDING",
                or_(
                    IncidentModel.enrichment_next_retry_at.is_(None),
                    IncidentModel.enrichment_next_retry_at <= now,
                ),
            ),
            and_(
                IncidentModel.enrichment_status == "IN_PROGRESS",
                IncidentModel.enrichment_lease_expires_at.is_not(None),
                IncidentModel.enrichment_lease_expires_at <= now,
            ),
        ),
    )
    stmt = (
        select(IncidentModel)
        .options(selectinload(IncidentModel.event_refs))
        .where(eligible)
        .order_by(IncidentModel.created_at.asc())
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if incident_uuid is not None:
        stmt = stmt.where(IncidentModel.id == incident_uuid)

    incident = session.execute(stmt).scalar_one_or_none()
    if incident is None:
        return None, reaped

    prev_last_error = incident.enrichment_last_error
    incident.enrichment_status = "IN_PROGRESS"
    incident.enrichment_owner = owner_id
    incident.enrichment_attempts = int(incident.enrichment_attempts or 0) + 1
    incident.enrichment_generation = int(incident.enrichment_generation or 0) + 1
    incident.enrichment_lease_expires_at = now + timedelta(seconds=lease_seconds)
    incident.enrichment_last_error = None
    incident._prev_last_error = prev_last_error  # type: ignore[attr-defined]
    session.flush()
    return incident, reaped


def _release_unattempted_claim(
    session_factory: sessionmaker[Session],
    *,
    claimed_uuid: uuid.UUID,
    owner_id: str,
    claim_generation: int,
    prev_status: str,
    prev_attempts: int,
    prev_next_retry_at: datetime | None,
    prev_last_error: str | None,
) -> None:
    """Restores a claimed row when breaker denies admission BEFORE any LLM invocation."""
    try:
        with session_factory() as session:
            _set_enrichment_timeouts(session)
            row = session.execute(
                select(IncidentModel).where(IncidentModel.id == claimed_uuid).with_for_update()
            ).scalar_one_or_none()
            db_now = _db_now(session)
            if not _check_enrichment_fence(
                row,
                claimed_uuid=claimed_uuid,
                owner_id=owner_id,
                claim_generation=claim_generation,
                db_now=db_now,
            ):
                session.rollback()
                return
            assert row is not None
            row.enrichment_status = prev_status
            row.enrichment_attempts = prev_attempts
            row.enrichment_owner = None
            row.enrichment_lease_expires_at = None
            row.enrichment_next_retry_at = prev_next_retry_at
            row.enrichment_last_error = prev_last_error
            session.commit()
    except Exception as exc:
        logger.warning(
            "Failed to release unattempted enrichment claim (%s): %s",
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )


def _persist_enrichment_failure(
    session_factory: sessionmaker[Session],
    *,
    claimed_uuid: uuid.UUID,
    claimed_inc_id: str,
    owner_id: str,
    claim_generation: int,
    claimed_attempts: int,
    max_attempts: int,
    safe_err: str,
) -> str:
    """Persists failure state strictly under exact claim fence + post-lock DB clock."""
    with session_factory() as session:
        _set_enrichment_timeouts(session)
        row = session.execute(
            select(IncidentModel).where(IncidentModel.id == claimed_uuid).with_for_update()
        ).scalar_one_or_none()
        db_now = _db_now(session)
        if not _check_enrichment_fence(
            row,
            claimed_uuid=claimed_uuid,
            owner_id=owner_id,
            claim_generation=claim_generation,
            db_now=db_now,
        ):
            session.rollback()
            logger.warning(
                "Enrichment failure writeback fenced for %s (owner=%s, gen=%d).",
                claimed_inc_id,
                owner_id,
                claim_generation,
            )
            return "FENCED"

        assert row is not None
        row.enrichment_owner = None
        row.enrichment_lease_expires_at = None
        row.enrichment_last_error = safe_err[:256]
        if claimed_attempts >= max_attempts:
            row.enrichment_status = "FAILED"
            row.enrichment_next_retry_at = None
        else:
            row.enrichment_status = "PENDING"
            backoff = DEFAULT_ENRICHMENT_RETRY_BACKOFF_SECONDS * (2 ** (claimed_attempts - 1))
            row.enrichment_next_retry_at = db_now + timedelta(seconds=backoff)
        session.commit()
    return "FAILED_ATTEMPT"


def regenerate_incident_report(
    session_factory: sessionmaker[Session],
    incident_uuid: uuid.UUID,
    *,
    deadline_monotonic: float | None = None,
) -> dict[str, str]:
    """Regenerates immutable versioned report artifacts from the authoritative persisted row."""
    with session_factory() as session:
        row = session.execute(
            select(IncidentModel).where(IncidentModel.id == incident_uuid)
        ).scalar_one_or_none()
        if row is None:
            return {"json": "SKIPPED_NOT_FOUND", "pdf": "SKIPPED_NOT_FOUND"}
        report_content = build_report_content_from_incident(row)
        mitigation_plan = list(row.mitigation_plan or [])
        content_version = int(row.report_content_version or 1)

    return save_report_artifacts(
        report_content,
        mitigation_plan,
        content_version=content_version,
        session_factory=session_factory,
        deadline_monotonic=deadline_monotonic,
    )


def _artifact_file_exists_for_row(row: ReportArtifactModel, base_dir: Any = None) -> bool:
    """Checks safely whether an AVAILABLE report_artifacts row points to an existing regular file."""
    if not row.artifact_relpath or not row.content_sha256:
        return False
    try:
        target, _ = resolve_immutable_artifact_path(
            incident_id=str(row.incident_id),
            content_version=int(row.current_version),
            content_sha256=str(row.content_sha256),
            extension=str(row.format),
            base_dir=base_dir,
        )
        return target.is_file()
    except Exception:
        return False


def reconcile_pending_reports(
    session_factory: sessionmaker[Session],
    *,
    max_per_cycle: int = 5,
    base_dir: Any = None,
    failure_cooldown_seconds: float = DEFAULT_REPORT_FAILURE_COOLDOWN_SECONDS,
) -> list[dict[str, Any]]:
    """Bounded, fair report reconciliation running independently of enrichment status (P10-PR-01).

    Recovers:
    - Initial incident committed without report publication.
    - Enrichment committed without report regeneration (current_version < report_content_version).
    - Missing files (via fair rotating bounded cursor across AVAILABLE rows) or retryable
      FAILED/PENDING JSON/PDF publications.
    Filters DB-authoritative eligibility in SQL BEFORE applying `max_per_cycle` so older
    incidents needing recovery are never permanently starved by newer healthy incidents.
    Applies a bounded process-local cooldown on failed candidates so persistent failures
    cannot starve other eligible candidates.
    Never re-executes LLM enrichment; regenerates strictly from authoritative persisted IncidentModel.
    Skips permanent rendering errors (e.g. unsupported Unicode glyphs) at the same content_version.
    """
    global _MISSING_FILE_SCAN_CURSOR, _DB_RECONCILE_CURSOR, _DB_RECONCILE_CYCLE_COUNT
    if max_per_cycle <= 0:
        return []

    collector = get_metrics_collector()
    fs_scan_limit = max(max_per_cycle * 5, 25)
    now_mono = time.monotonic()
    cooled_ids = _prune_and_snapshot_cooldowns(now_mono)
    candidates: list[uuid.UUID] = []
    candidate_set: set[uuid.UUID] = set()

    # Reserve at least 1 slot for filesystem missing-file recovery when max_per_cycle >= 2
    # so a continuous DB backlog cannot indefinitely starve missing-file detection.
    fs_reserved = 1 if max_per_cycle >= 2 else 0
    db_budget = max_per_cycle - fs_reserved

    with session_factory() as session:
        perm_codes = tuple(PERMANENT_REPORT_ERROR_CODES)
        desired_ver_expr = func.coalesce(IncidentModel.report_content_version, 1)

        def _format_satisfied_exists(fmt: str) -> Any:
            art_alias = aliased(ReportArtifactModel)
            return exists(
                select(1).where(
                    art_alias.incident_id == IncidentModel.incident_id,
                    art_alias.format == fmt,
                    art_alias.current_version >= desired_ver_expr,
                    or_(
                        art_alias.status == "AVAILABLE",
                        and_(
                            art_alias.status == "FAILED",
                            art_alias.error_code.in_(perm_codes),
                        ),
                    ),
                )
            )

        base_db_stmt = select(IncidentModel.id, IncidentModel.updated_at).where(
            or_(
                ~_format_satisfied_exists("json"),
                ~_format_satisfied_exists("pdf"),
            )
        )
        if cooled_ids:
            base_db_stmt = base_db_stmt.where(IncidentModel.id.not_in(cooled_ids))

        # Phase A: DB-authoritative eligibility filter applied BEFORE candidate limit,
        # using a rotating (updated_at, id) cursor so persistently failing oldest incidents
        # cannot starve later eligible incidents even if polling intervals exceed cooldown.
        # Every `_DB_RECONCILE_RESET_INTERVAL` cycles, reserve 1 slot for an oldest-first
        # probe WITHOUT discarding the forward cursor, so neither expired-cooldown older
        # rows nor tail rows can be starved indefinitely.
        with _RECONCILE_STATE_LOCK:
            _DB_RECONCILE_CYCLE_COUNT += 1
            run_oldest_probe = _DB_RECONCILE_CYCLE_COUNT >= _DB_RECONCILE_RESET_INTERVAL
            if run_oldest_probe:
                _DB_RECONCILE_CYCLE_COUNT = 0
            db_cursor = _DB_RECONCILE_CURSOR

        next_db_cursor: tuple[datetime, uuid.UUID] | None = db_cursor
        if db_budget > 0:
            if run_oldest_probe:
                oldest_stmt = base_db_stmt.order_by(
                    IncidentModel.updated_at.asc(), IncidentModel.id.asc()
                ).limit(1)
                for inc_uuid, _ in session.execute(oldest_stmt).all():
                    if inc_uuid not in candidate_set:
                        candidates.append(inc_uuid)
                        candidate_set.add(inc_uuid)

            forward_budget = db_budget - len(candidates)
            if forward_budget > 0:
                db_stmt = base_db_stmt
                if candidate_set:
                    db_stmt = db_stmt.where(IncidentModel.id.not_in(candidate_set))
                if db_cursor is not None:
                    db_stmt = db_stmt.where(
                        tuple_(IncidentModel.updated_at, IncidentModel.id) > db_cursor
                    )
                db_stmt = db_stmt.order_by(
                    IncidentModel.updated_at.asc(), IncidentModel.id.asc()
                ).limit(forward_budget)
                db_rows = list(session.execute(db_stmt).all())

                # Wrap around to the beginning only when the forward cursor passed the tail.
                if not db_rows and db_cursor is not None:
                    wrap_stmt = base_db_stmt
                    if candidate_set:
                        wrap_stmt = wrap_stmt.where(IncidentModel.id.not_in(candidate_set))
                    wrap_stmt = wrap_stmt.order_by(
                        IncidentModel.updated_at.asc(), IncidentModel.id.asc()
                    ).limit(forward_budget)
                    db_rows = list(session.execute(wrap_stmt).all())

                if db_rows:
                    last_id, last_updated = db_rows[-1]
                    next_db_cursor = (last_updated, last_id)
                    for inc_uuid, _ in db_rows:
                        candidates.append(inc_uuid)
                        candidate_set.add(inc_uuid)
                elif not candidate_set:
                    next_db_cursor = None

        # Phase B: Fair rotating bounded scan of AVAILABLE artifacts to detect missing files.
        # Retain unselected missing-file candidates by setting the next cursor strictly before
        # the first missing row deferred due to `max_per_cycle` budget.
        remaining_slots = max_per_cycle - len(candidates)
        if remaining_slots > 0:
            with _RECONCILE_STATE_LOCK:
                cursor = _MISSING_FILE_SCAN_CURSOR

            fs_stmt = select(ReportArtifactModel).where(ReportArtifactModel.status == "AVAILABLE")
            if cursor is not None:
                fs_stmt = fs_stmt.where(
                    tuple_(ReportArtifactModel.incident_id, ReportArtifactModel.format) > cursor
                )
            fs_stmt = fs_stmt.order_by(
                ReportArtifactModel.incident_id.asc(),
                ReportArtifactModel.format.asc(),
            ).limit(fs_scan_limit)
            available_rows = list(session.execute(fs_stmt).scalars().all())

            # Default next cursor wraps when fewer than `fs_scan_limit` rows remain.
            if len(available_rows) < fs_scan_limit:
                next_cursor: tuple[str, str] | None = None
            else:
                last_row = available_rows[-1]
                next_cursor = (str(last_row.incident_id), str(last_row.format))

            missing_rows_with_idx: list[tuple[int, str]] = []
            for idx, row in enumerate(available_rows):
                if not _artifact_file_exists_for_row(row, base_dir=base_dir):
                    missing_rows_with_idx.append((idx, str(row.incident_id)))

            if missing_rows_with_idx:
                missing_inc_ids = list({inc_id for _, inc_id in missing_rows_with_idx})
                inc_lookup_stmt = select(IncidentModel.incident_id, IncidentModel.id).where(
                    IncidentModel.incident_id.in_(missing_inc_ids)
                )
                if cooled_ids:
                    inc_lookup_stmt = inc_lookup_stmt.where(IncidentModel.id.not_in(cooled_ids))
                eligible_uuid_by_inc_id = {
                    str(inc_id): inc_uuid
                    for inc_id, inc_uuid in session.execute(inc_lookup_stmt).all()
                }
                first_deferred_idx: int | None = None
                for row_idx, inc_id in missing_rows_with_idx:
                    inc_uuid = eligible_uuid_by_inc_id.get(inc_id)
                    if inc_uuid is None or inc_uuid in candidate_set:
                        continue
                    if len(candidates) >= max_per_cycle:
                        first_deferred_idx = row_idx
                        break
                    candidates.append(inc_uuid)
                    candidate_set.add(inc_uuid)

                if first_deferred_idx is not None:
                    if first_deferred_idx > 0:
                        prev_row = available_rows[first_deferred_idx - 1]
                        next_cursor = (str(prev_row.incident_id), str(prev_row.format))
                    else:
                        next_cursor = cursor

            with _RECONCILE_STATE_LOCK:
                _MISSING_FILE_SCAN_CURSOR = next_cursor

        with _RECONCILE_STATE_LOCK:
            _DB_RECONCILE_CURSOR = next_db_cursor

    outcomes: list[dict[str, Any]] = []
    for inc_uuid in candidates:
        try:
            with session_factory() as session:
                inc_row = session.execute(
                    select(IncidentModel).where(IncidentModel.id == inc_uuid)
                ).scalar_one_or_none()
                if inc_row is None:
                    continue
                inc_id = str(inc_row.incident_id)
                report_content = build_report_content_from_incident(inc_row)
                mitigation_plan = list(inc_row.mitigation_plan or [])
                content_version = int(inc_row.report_content_version or 1)

            statuses = save_report_artifacts(
                report_content,
                mitigation_plan,
                content_version=content_version,
                session_factory=session_factory,
            )
            has_retryable_failure = any(
                str(st).upper() in ("FAILED", "ERROR", "PENDING") for st in statuses.values()
            )
            _record_reconcile_outcome_cooldown(
                inc_uuid,
                succeeded=not has_retryable_failure,
                cooldown_seconds=failure_cooldown_seconds,
            )
            outcomes.append(
                {
                    "incident_id": inc_id,
                    "content_version": content_version,
                    "statuses": statuses,
                }
            )
        except Exception as exc:
            _record_reconcile_outcome_cooldown(
                inc_uuid,
                succeeded=False,
                cooldown_seconds=failure_cooldown_seconds,
            )
            safe_err = sanitize_exception_message(exc, max_len=256)
            logger.warning(
                "Report reconciliation failed for incident_uuid=%s (%s): %s",
                inc_uuid,
                type(exc).__name__,
                safe_err,
            )
            collector.record_report_publication("reconcile", "error")
            outcomes.append(
                {
                    "incident_uuid": str(inc_uuid),
                    "status": "ERROR",
                    "error": safe_err,
                }
            )

    return outcomes


def enrich_incident_post_commit(
    session_factory: sessionmaker[Session],
    owner_id: str,
    *,
    incident_uuid: uuid.UUID | None = None,
    settings: Settings | None = None,
    max_attempts: int = DEFAULT_MAX_ENRICHMENT_ATTEMPTS,
    lease_seconds: int = DEFAULT_ENRICHMENT_LEASE_SECONDS,
    reaper_batch_size: int = DEFAULT_REAPER_BATCH_SIZE,
    regenerate_report: bool = False,
    cycle_deadline_monotonic: float | None = None,
) -> dict[str, Any]:
    """Executes one post-commit advisory enrichment attempt outside all ingestion locks/leases.

    Never alters `incident_id`, `idempotency_key`, `attack_classification`, `risk_score`,
    `risk_category`, or `event_refs`.
    Uses ONE circuit-breaker admission boundary and propagates remaining wall-clock deadline
    through every LLM node.
    """
    cfg = settings or get_settings()
    breaker = get_llm_circuit_breaker(cfg)
    collector = get_metrics_collector()

    # Fast-fail when breaker is OPEN without consuming a probe or claiming an incident.
    if breaker.state == "OPEN":
        collector.record_enrichment_attempt("circuit_open")
        return {"status": "CIRCUIT_OPEN", "incident_id": None}

    # 1. Reap bounded expired final-attempt rows and claim one eligible row in a short txn.
    reaped_count = 0
    with session_factory() as session:
        inc, reaped_count = claim_enrichment_incident(
            session,
            owner_id,
            incident_uuid=incident_uuid,
            lease_seconds=lease_seconds,
            max_attempts=max_attempts,
            reaper_batch_size=reaper_batch_size,
        )
        if inc is None:
            # MUST commit if reaper transitioned any expired final-attempt rows to FAILED!
            if reaped_count > 0:
                session.commit()
                collector.record_enrichment_attempt("reaped_failed", reaped_count)
            else:
                session.rollback()
            collector.record_enrichment_attempt("none_eligible")
            return {
                "status": "NONE_ELIGIBLE",
                "incident_id": None,
                "reaped": reaped_count,
            }

        prev_status = "PENDING"
        prev_attempts = max(0, int(inc.enrichment_attempts or 1) - 1)
        prev_next_retry_at = inc.enrichment_next_retry_at
        prev_last_error = getattr(inc, "_prev_last_error", inc.enrichment_last_error)

        claimed_uuid = inc.id
        claimed_inc_id = inc.incident_id
        claimed_attempts = int(inc.enrichment_attempts or 1)
        claim_generation = int(inc.enrichment_generation or 1)
        attack_cls = inc.attack_classification
        risk_score = inc.risk_score
        anomalies = [
            {
                "event_type": ref.event_source,
                "source_ip": ref.source_ip,
                "user": ref.user_identifier,
                "destination_port": ref.destination_port,
            }
            for ref in (inc.event_refs or [])
        ]
        session.commit()

    if reaped_count > 0:
        collector.record_enrichment_attempt("reaped_failed", reaped_count)

    # 2. Single circuit-breaker admission boundary strictly AFTER claiming an eligible incident.
    allowed, probe_token = breaker.acquire_probe()
    if not allowed:
        _release_unattempted_claim(
            session_factory,
            claimed_uuid=claimed_uuid,
            owner_id=owner_id,
            claim_generation=claim_generation,
            prev_status=prev_status,
            prev_attempts=prev_attempts,
            prev_next_retry_at=prev_next_retry_at,
            prev_last_error=prev_last_error,
        )
        collector.record_enrichment_attempt("circuit_open")
        return {"status": "CIRCUIT_OPEN", "incident_id": None, "reaped": reaped_count}

    # 3. Execute bounded advisory Ollama enrichment outside all DB locks/transactions.
    item_deadline = time.monotonic() + float(cfg.ollama_total_deadline_seconds)
    deadline = (
        min(item_deadline, float(cycle_deadline_monotonic))
        if cycle_deadline_monotonic is not None
        else item_deadline
    )
    breaker_recorded = False
    try:
        if time.monotonic() >= deadline:
            raise TimeoutError("Total LLM enrichment deadline exhausted before threat-intel call.")
        state: AgentState = {
            "anomalies": anomalies,
            "attack_classification": attack_cls,
            "risk_score": risk_score,
            "threat_intel": {},
            "defer_enrichment": False,
            "_llm_breaker_managed": True,
            "_llm_deadline_monotonic": deadline,
        }
        intel_out = extract_threat_intel_node(state)
        intel_status = str(intel_out.get("_llm_status") or "unknown")
        if intel_status != "ok":
            if intel_status in ("fallback_transport", "fallback_deadline"):
                breaker.record_failure(probe_token)
                breaker_recorded = True
            safe_err = f"THREAT_INTEL_{intel_status.upper()}"
            outcome = _persist_enrichment_failure(
                session_factory,
                claimed_uuid=claimed_uuid,
                claimed_inc_id=claimed_inc_id,
                owner_id=owner_id,
                claim_generation=claim_generation,
                claimed_attempts=claimed_attempts,
                max_attempts=max_attempts,
                safe_err=safe_err,
            )
            collector.record_enrichment_attempt(outcome.lower())
            return {
                "status": outcome,
                "incident_id": claimed_inc_id,
                "error": safe_err,
                "reaped": reaped_count,
            }

        if time.monotonic() >= deadline:
            raise TimeoutError("Total LLM enrichment deadline exhausted before mitigation call.")
        state["threat_intel"] = intel_out.get("threat_intel", {})
        mit_out = generate_mitigation_node(state)
        mit_status = str(mit_out.get("_llm_status") or "unknown")
        if mit_status not in ("ok", "skipped_low_risk"):
            if mit_status in ("fallback_transport", "fallback_deadline"):
                breaker.record_failure(probe_token)
                breaker_recorded = True
            safe_err = f"MITIGATION_{mit_status.upper()}"
            outcome = _persist_enrichment_failure(
                session_factory,
                claimed_uuid=claimed_uuid,
                claimed_inc_id=claimed_inc_id,
                owner_id=owner_id,
                claim_generation=claim_generation,
                claimed_attempts=claimed_attempts,
                max_attempts=max_attempts,
                safe_err=safe_err,
            )
            collector.record_enrichment_attempt(outcome.lower())
            return {
                "status": outcome,
                "incident_id": claimed_inc_id,
                "error": safe_err,
                "reaped": reaped_count,
            }

        advisory_intel = intel_out.get("threat_intel") or {}
        advisory_plan = mit_out.get("mitigation_plan") or []

        # 4. Write back ONLY advisory fields & advance report_content_version under exact fence.
        with session_factory() as session:
            _set_enrichment_timeouts(session)
            row = session.execute(
                select(IncidentModel).where(IncidentModel.id == claimed_uuid).with_for_update()
            ).scalar_one_or_none()
            db_now = _db_now(session)
            if not _check_enrichment_fence(
                row,
                claimed_uuid=claimed_uuid,
                owner_id=owner_id,
                claim_generation=claim_generation,
                db_now=db_now,
            ):
                session.rollback()
                collector.record_enrichment_attempt("fenced")
                return {
                    "status": "FENCED",
                    "incident_id": claimed_inc_id,
                    "reaped": reaped_count,
                }

            assert row is not None
            merged_intel = dict(row.threat_intel or {})
            merged_intel["advisory_enrichment"] = advisory_intel
            row.threat_intel = merged_intel
            if advisory_plan:
                row.mitigation_plan = list(advisory_plan)
            new_report_version = int(row.report_content_version or 1) + 1
            row.report_content_version = new_report_version
            row.enrichment_status = "COMPLETE"
            row.enrichment_owner = None
            row.enrichment_lease_expires_at = None
            row.enrichment_next_retry_at = None
            row.enrichment_last_error = None
            # NOTE: enrichment_generation is intentionally NEVER reset (stays monotonic).
            session.commit()

        breaker.record_success(probe_token)
        breaker_recorded = True
        collector.record_enrichment_attempt("complete")

        artifact_status: dict[str, str] | None = None
        if regenerate_report:
            try:
                artifact_status = regenerate_incident_report(
                    session_factory,
                    claimed_uuid,
                    deadline_monotonic=cycle_deadline_monotonic,
                )
            except Exception as rep_exc:
                logger.warning(
                    "Post-enrichment report regeneration failed for %s (%s): %s",
                    claimed_inc_id,
                    type(rep_exc).__name__,
                    sanitize_exception_message(rep_exc, max_len=256),
                )
                artifact_status = {"json": "FAILED", "pdf": "FAILED"}

        result: dict[str, Any] = {
            "status": "COMPLETE",
            "incident_id": claimed_inc_id,
            "incident_uuid": str(claimed_uuid),
            "report_content_version": new_report_version,
            "reaped": reaped_count,
        }
        if artifact_status is not None:
            result["artifact_status"] = artifact_status
        return result

    except BaseException as exc:
        if isinstance(exc, Exception):
            if isinstance(exc, LLMCapacityExhaustedError):
                # Local in-flight capacity exhaustion is backpressure, not a server failure.
                _release_unattempted_claim(
                    session_factory,
                    claimed_uuid=claimed_uuid,
                    owner_id=owner_id,
                    claim_generation=claim_generation,
                    prev_status=prev_status,
                    prev_attempts=prev_attempts,
                    prev_next_retry_at=prev_next_retry_at,
                    prev_last_error=prev_last_error,
                )
                collector.record_enrichment_attempt("capacity_exhausted")
                return {
                    "status": "CAPACITY_EXHAUSTED",
                    "incident_id": claimed_inc_id,
                    "reaped": reaped_count,
                }
            if isinstance(exc, TimeoutError):
                breaker.record_failure(probe_token)
                breaker_recorded = True
            safe_err = sanitize_text(
                f"{type(exc).__name__}: {sanitize_exception_message(exc, max_len=220)}", max_len=256
            )
            try:
                outcome = _persist_enrichment_failure(
                    session_factory,
                    claimed_uuid=claimed_uuid,
                    claimed_inc_id=claimed_inc_id,
                    owner_id=owner_id,
                    claim_generation=claim_generation,
                    claimed_attempts=claimed_attempts,
                    max_attempts=max_attempts,
                    safe_err=safe_err,
                )
            except Exception as persist_exc:
                logger.warning(
                    "Failed persisting enrichment error for %s (%s): %s",
                    claimed_inc_id,
                    type(persist_exc).__name__,
                    sanitize_exception_message(persist_exc, max_len=256),
                )
                outcome = "FAILED_ATTEMPT"
            collector.record_enrichment_attempt(outcome.lower())
            logger.warning("Post-commit enrichment failed for %s: %s", claimed_inc_id, safe_err)
            return {
                "status": outcome,
                "incident_id": claimed_inc_id,
                "error": safe_err,
                "reaped": reaped_count,
            }
        raise
    finally:
        if not breaker_recorded:
            breaker.release_half_open_probe(probe_token)
