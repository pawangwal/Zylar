"""Recoverable post-commit advisory LLM enrichment service (M10.6).

Runs strictly AFTER deterministic incident persistence commits and AFTER ingestion
checkpoint leases are released. Uses PostgreSQL row-level locking (`FOR UPDATE SKIP LOCKED`
+ `clock_timestamp()`) so crashes, restarts, and concurrent workers recover cleanly without
Redis, Celery, Kafka, or any new distributed infrastructure.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from agents.mitigation_agent import generate_mitigation_node
from agents.state import AgentState
from agents.threat_agent import extract_threat_intel_node
from sqlalchemy import and_, or_, select, text
from sqlalchemy.orm import Session, selectinload, sessionmaker

from zylar.core.llm_resilience import get_llm_circuit_breaker
from zylar.core.security import _sanitize_string
from zylar.core.settings import Settings, get_settings
from zylar.persistence.models import IncidentModel

logger = logging.getLogger("zylar.ingestion.enrichment")

DEFAULT_MAX_ENRICHMENT_ATTEMPTS = 3
DEFAULT_ENRICHMENT_LEASE_SECONDS = 30
DEFAULT_ENRICHMENT_RETRY_BACKOFF_SECONDS = 15.0


def _db_now(session: Session) -> datetime:
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        val = session.execute(text("SELECT clock_timestamp()")).scalar_one()
        if isinstance(val, datetime):
            return val.replace(tzinfo=UTC) if val.tzinfo is None else val.astimezone(UTC)
    return datetime.now(UTC)


def reap_expired_final_attempt_enrichments(
    session: Session,
    *,
    max_attempts: int = DEFAULT_MAX_ENRICHMENT_ATTEMPTS,
) -> int:
    """Transitions expired IN_PROGRESS rows at attempt budget exhaustion to terminal FAILED."""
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
) -> IncidentModel | None:
    """Claims one eligible PENDING/retryable/expired-lease incident for advisory enrichment."""
    reap_expired_final_attempt_enrichments(session, max_attempts=max_attempts)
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
        return None

    incident.enrichment_status = "IN_PROGRESS"
    incident.enrichment_owner = owner_id
    incident.enrichment_attempts = int(incident.enrichment_attempts or 0) + 1
    incident.enrichment_lease_expires_at = now + timedelta(seconds=lease_seconds)
    incident.enrichment_last_error = None
    session.flush()
    return incident


def enrich_incident_post_commit(
    session_factory: sessionmaker[Session],
    owner_id: str,
    *,
    incident_uuid: uuid.UUID | None = None,
    settings: Settings | None = None,
    max_attempts: int = DEFAULT_MAX_ENRICHMENT_ATTEMPTS,
    lease_seconds: int = DEFAULT_ENRICHMENT_LEASE_SECONDS,
) -> dict[str, Any]:
    """Executes one post-commit advisory enrichment attempt outside all DB locks/leases.

    Never alters `incident_id`, `idempotency_key`, `risk_score`, `risk_category`, or `event_refs`.
    """
    cfg = settings or get_settings()
    breaker = get_llm_circuit_breaker(cfg)

    if not breaker.allow_request():
        return {"status": "CIRCUIT_OPEN", "incident_id": None}

    # 1. Claim row in a short transaction and immediately release DB connection
    with session_factory() as session:
        inc = claim_enrichment_incident(
            session,
            owner_id,
            incident_uuid=incident_uuid,
            lease_seconds=lease_seconds,
            max_attempts=max_attempts,
        )
        if inc is None:
            session.rollback()
            return {"status": "NONE_ELIGIBLE", "incident_id": None}

        claimed_uuid = inc.id
        claimed_inc_id = inc.incident_id
        claimed_attempts = int(inc.enrichment_attempts or 1)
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

    # 2. Execute bounded advisory Ollama enrichment outside all DB locks/transactions
    deadline = time.monotonic() + float(cfg.ollama_total_deadline_seconds)
    try:
        if time.monotonic() >= deadline:
            raise TimeoutError("Total LLM enrichment deadline exhausted before threat-intel call.")
        state: AgentState = {
            "anomalies": anomalies,
            "attack_classification": attack_cls,
            "risk_score": risk_score,
            "threat_intel": {},
            "defer_enrichment": False,
        }
        intel_out = extract_threat_intel_node(state)
        if time.monotonic() >= deadline:
            raise TimeoutError("Total LLM enrichment deadline exhausted before mitigation call.")
        state["threat_intel"] = intel_out.get("threat_intel", {})
        mit_out = generate_mitigation_node(state)
        advisory_intel = intel_out.get("threat_intel") or {}
        advisory_plan = mit_out.get("mitigation_plan") or []
    except Exception as exc:
        breaker.record_failure()
        safe_err = _sanitize_string(f"{type(exc).__name__}: {exc}", max_str_len=256)
        with session_factory() as session:
            now = _db_now(session)
            row = session.execute(
                select(IncidentModel)
                .where(
                    IncidentModel.id == claimed_uuid,
                    IncidentModel.enrichment_owner == owner_id,
                    IncidentModel.enrichment_status == "IN_PROGRESS",
                )
                .with_for_update()
            ).scalar_one_or_none()
            if row is not None:
                row.enrichment_owner = None
                row.enrichment_lease_expires_at = None
                row.enrichment_last_error = safe_err
                if claimed_attempts >= max_attempts:
                    row.enrichment_status = "FAILED"
                    row.enrichment_next_retry_at = None
                else:
                    row.enrichment_status = "PENDING"
                    backoff = DEFAULT_ENRICHMENT_RETRY_BACKOFF_SECONDS * (2 ** (claimed_attempts - 1))
                    row.enrichment_next_retry_at = now + timedelta(seconds=backoff)
                session.commit()
        logger.warning("Post-commit enrichment failed for %s: %s", claimed_inc_id, safe_err)
        return {"status": "FAILED_ATTEMPT", "incident_id": claimed_inc_id, "error": safe_err}

    # 3. Write back ONLY advisory fields under owner fence
    with session_factory() as session:
        row = session.execute(
            select(IncidentModel)
            .where(
                IncidentModel.id == claimed_uuid,
                IncidentModel.enrichment_owner == owner_id,
                IncidentModel.enrichment_status == "IN_PROGRESS",
            )
            .with_for_update()
        ).scalar_one_or_none()
        if row is None:
            session.rollback()
            return {"status": "FENCED", "incident_id": claimed_inc_id}

        merged_intel = dict(row.threat_intel or {})
        merged_intel["advisory_enrichment"] = advisory_intel
        row.threat_intel = merged_intel
        if advisory_plan:
            row.mitigation_plan = list(advisory_plan)
        row.enrichment_status = "COMPLETE"
        row.enrichment_owner = None
        row.enrichment_lease_expires_at = None
        row.enrichment_next_retry_at = None
        row.enrichment_last_error = None
        session.commit()

    return {"status": "COMPLETE", "incident_id": claimed_inc_id}
