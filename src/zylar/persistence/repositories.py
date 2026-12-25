from __future__ import annotations

import hashlib
import json
import random
import socket
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, func, literal, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, selectinload

from zylar.core.redaction import sanitize_exception_message, sanitize_text
from zylar.persistence.dtos import IncidentCreate, PersistIncidentResult
from zylar.persistence.exceptions import (
    ConstraintViolationError,
    FencedLeaseError,
    IdempotencyConflictError,
    PersistenceError,
    RecordNotFoundError,
    StaleLeaseError,
)
from zylar.persistence.models import (
    AuditLogModel,
    DeadLetterEventModel,
    IncidentEventRefModel,
    IncidentModel,
    IngestionCheckpointModel,
    IPHistoryModel,
    RiskHistoryModel,
    UserHistoryModel,
    UserModel,
    WorkerInstanceModel,
)

VALID_STATUSES = frozenset(
    {"NEW", "TRIAGED", "INVESTIGATING", "RESOLVED", "CLOSED", "FALSE_POSITIVE"}
)


class IncidentRepository:
    """Repository managing incident records, event references, risk records, and audit logs.

    All operations operate on a caller-owned session and participate in the caller's transaction.
    This repository never commits or closes the session independently.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def get_by_id(self, incident_uuid: uuid.UUID) -> IncidentModel | None:
        """Retrieves an incident by its internal UUID primary key."""
        stmt = select(IncidentModel).where(IncidentModel.id == incident_uuid)
        return self._session.execute(stmt).scalar_one_or_none()

    def get_by_incident_id(self, incident_id: str) -> IncidentModel | None:
        """Retrieves an incident by its human-readable identifier (e.g. ZYLAR-INC-...)."""
        stmt = select(IncidentModel).where(IncidentModel.incident_id == incident_id)
        return self._session.execute(stmt).scalar_one_or_none()

    def get_by_idempotency_key(self, idempotency_key: str) -> IncidentModel | None:
        """Retrieves an incident by its caller-supplied idempotency key with constituent event references."""
        stmt = (
            select(IncidentModel)
            .options(selectinload(IncidentModel.event_refs))
            .where(IncidentModel.idempotency_key == idempotency_key)
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def list_incidents(
        self, limit: int = 50, offset: int = 0, status: str | None = None
    ) -> list[IncidentModel]:
        """Lists incidents ordered by creation time descending."""
        stmt = select(IncidentModel).order_by(IncidentModel.created_at.desc())
        if status is not None:
            stmt = stmt.where(IncidentModel.status == status)
        stmt = stmt.offset(offset).limit(limit)
        return list(self._session.execute(stmt).scalars().all())

    def create_incident(self, data: IncidentCreate) -> PersistIncidentResult:
        """Creates an incident and its related entities atomically within the caller's transaction.

        Guarantees idempotency:
        - If the idempotency key already exists and the payload matches, returns the existing record.
        - If the idempotency key already exists with a different payload, raises IdempotencyConflictError.
        - Handles concurrent insert races via savepoint rollback and post-conflict payload verification.
        """
        # 1. Pre-check for existing idempotency key (plus historical Phase 9 replay strictly
        #    for auto-generated canonical `inc:v1:` keys — never for explicit caller keys).
        existing = self.get_by_idempotency_key(data.idempotency_key)
        if existing is not None:
            if data.matches_existing(existing):
                return PersistIncidentResult(
                    incident=existing,
                    created=False,
                    idempotency_key=existing.idempotency_key,
                )
            raise IdempotencyConflictError(
                f"Idempotency key '{data.idempotency_key}' conflicts with existing incident "
                f"'{existing.incident_id}' (payload mismatch: classification, risk score, mitigation plan, threat intel, or event references)."
            )

        if data.is_canonical_auto_key:
            legacy_match = self._find_legacy_phase9_replay(data)
            if legacy_match is not None:
                return PersistIncidentResult(
                    incident=legacy_match,
                    created=False,
                    idempotency_key=legacy_match.idempotency_key,
                )

        # 2. Insert with savepoint to safely handle concurrent races without aborting the main transaction
        try:
            with self._session.begin_nested():
                incident = IncidentModel(
                    incident_id=data.incident_id,
                    idempotency_key=data.idempotency_key,
                    timestamp=data.timestamp,
                    attack_classification=data.attack_classification,
                    risk_score=data.risk_score,
                    risk_category=data.risk_category,
                    mitigation_plan=data.mitigation_plan,
                    threat_intel=data.threat_intel,
                    anomalous_events_count=data.anomalous_events_count,
                    status=data.status,
                    enrichment_status=data.enrichment_status,
                )
                self._session.add(incident)
                self._session.flush()

                for ref in data.event_refs:
                    event_ref = IncidentEventRefModel(
                        incident_id=incident.id,
                        event_source=ref.event_source,
                        source_event_id=ref.source_event_id,
                        raw_event_hash=ref.raw_event_hash,
                        source_ip=ref.source_ip,
                        destination_port=ref.destination_port,
                        user_identifier=ref.user_identifier,
                        event_timestamp=ref.event_timestamp,
                    )
                    self._session.add(event_ref)

                risk_rec = RiskHistoryModel(
                    incident_id=incident.id,
                    timestamp=data.timestamp,
                    risk_score=data.risk_score,
                )
                self._session.add(risk_rec)

                raw_corr = (data.correlation_id or "").strip() or data.idempotency_key
                safe_corr_id = (
                    raw_corr
                    if len(raw_corr) <= 64
                    else f"key:{hashlib.sha256(raw_corr.encode('utf-8')).hexdigest()[:56]}"
                )
                from zylar.core.security import sanitize_audit_details

                audit_log = AuditLogModel(
                    actor=data.actor,
                    action="INCIDENT_CREATED",
                    incident_id=incident.id,
                    correlation_id=safe_corr_id,
                    details=sanitize_audit_details(
                        {
                            "incident_id": incident.incident_id,
                            "classification": incident.attack_classification,
                            "risk_score": incident.risk_score,
                            "event_refs_count": len(data.event_refs),
                        }
                    ),
                )
                self._session.add(audit_log)
                self._session.flush()

                return PersistIncidentResult(
                    incident=incident,
                    created=True,
                    idempotency_key=data.idempotency_key,
                )

        except IntegrityError as exc:
            diag = getattr(getattr(exc, "orig", None), "diag", None)
            constraint_name = str(getattr(diag, "constraint_name", "") or "").lower()
            err_str = str(exc).lower()
            is_ikey_conflict = (
                constraint_name == "incidents_idempotency_key_key"
                or (not constraint_name and "incidents_idempotency_key" in err_str)
            )
            is_inc_id_conflict = (
                constraint_name == "incidents_incident_id_key"
                or (not constraint_name and "incidents_incident_id" in err_str)
            )
            if is_ikey_conflict or is_inc_id_conflict:
                conflicting = self.get_by_idempotency_key(data.idempotency_key)
                if conflicting is not None:
                    if data.matches_existing(conflicting):
                        return PersistIncidentResult(
                            incident=conflicting,
                            created=False,
                            idempotency_key=data.idempotency_key,
                        )
                    raise IdempotencyConflictError(
                        f"Idempotency key '{data.idempotency_key}' conflicts with concurrently created incident "
                        f"'{conflicting.incident_id}' (payload mismatch)."
                    ) from exc

            raise ConstraintViolationError(
                f"Integrity constraint violation during incident creation ({constraint_name or type(exc.orig).__name__ if exc.orig else 'IntegrityError'})."
            ) from exc
        except DBAPIError as exc:
            raise PersistenceError(
                f"Database error during incident creation ({type(exc.orig).__name__ if exc.orig else type(exc).__name__}): "
                f"{sanitize_exception_message(exc)}"
            ) from None

    def _find_legacy_phase9_replay(self, data: IncidentCreate) -> IncidentModel | None:
        """Resolves a persisted Phase 9 (`batch:...`) incident matching this canonical replay.

        Policy:
        - Direct lookup against exact Phase 9 (`d8c9c49`) derived `batch:` keys first.
        - Fallback candidate lookup filters `idempotency_key LIKE 'batch:%'` BEFORE applying
          the candidate limit (`LEGACY_REPLAY_CANDIDATE_LIMIT + 1`) and orders deterministically
          by `(created_at ASC, id ASC)` so overlapping non-legacy incidents never crowd out a
          legitimate Phase 9 match.
        - Ambiguity & exhaustion policy:
          * If more than one distinct historical `batch:` candidate matches, raises
            `IdempotencyConflictError` rather than arbitrarily picking one or creating a duplicate.
          * If the bounded candidate query is exhausted (`> LEGACY_REPLAY_CANDIDATE_LIMIT`
            overlapping historical `batch:` rows share the anchor event reference), raises
            `IdempotencyConflictError` rather than treating an inconclusive search as definitive
            absence or definitive uniqueness (P10-PR-03).
        - Classification-drift limitation:
          Matching requires compatible persisted classification/event evidence; if a historical
          incident's classification drifted under earlier detection rules, it will not match
          and historical identity provenance is never fabricated.
        """
        legacy_candidate_limit = 20
        matched_by_id: dict[uuid.UUID, IncidentModel] = {}
        for legacy_key in data.legacy_idempotency_keys:
            cand = self.get_by_idempotency_key(legacy_key)
            if cand is not None and data.matches_legacy_incident(cand):
                matched_by_id[cand.id] = cand

        candidates: list[IncidentModel] = []
        anchor: Any = None
        if data.event_refs:
            anchor = data.event_refs[0]
            candidates = list(
                self._session.execute(
                    select(IncidentModel)
                    .join(
                        IncidentEventRefModel,
                        IncidentEventRefModel.incident_id == IncidentModel.id,
                    )
                    .options(selectinload(IncidentModel.event_refs))
                    .where(
                        IncidentEventRefModel.event_source == anchor.event_source,
                        IncidentEventRefModel.source_event_id == anchor.source_event_id,
                        IncidentModel.idempotency_key.like("batch:%"),
                    )
                    .order_by(IncidentModel.created_at.asc(), IncidentModel.id.asc())
                    .limit(legacy_candidate_limit + 1)
                )
                .scalars()
                .unique()
                .all()
            )
            for cand in candidates:
                if data.matches_legacy_incident(cand):
                    matched_by_id[cand.id] = cand

        if len(matched_by_id) > 1:
            ids = sorted(c.incident_id for c in matched_by_id.values())
            raise IdempotencyConflictError(
                f"Ambiguous historical Phase 9 replay candidates for canonical key "
                f"'{data.idempotency_key}': {ids}."
            )
        if anchor is not None and len(candidates) > legacy_candidate_limit:
            raise IdempotencyConflictError(
                f"Inconclusive historical Phase 9 replay search for canonical key "
                f"'{data.idempotency_key}': more than {legacy_candidate_limit} overlapping "
                f"historical `batch:` candidates share anchor event "
                f"({anchor.event_source}:{anchor.source_event_id})."
            )
        if len(matched_by_id) == 1:
            return next(iter(matched_by_id.values()))
        return None

    def update_status(
        self,
        incident_id: str | uuid.UUID,
        new_status: str,
        actor: str,
        correlation_id: str,
        reason: str | None = None,
    ) -> IncidentModel:
        """Updates the status of an existing incident and records an audit log entry."""
        if new_status not in VALID_STATUSES:
            raise ConstraintViolationError(
                f"Invalid status '{new_status}'. Allowed values are: {sorted(VALID_STATUSES)}"
            )

        if isinstance(incident_id, uuid.UUID):
            incident = self.get_by_id(incident_id)
        else:
            incident = self.get_by_incident_id(incident_id)

        if incident is None:
            raise RecordNotFoundError(f"Incident '{incident_id}' not found.")

        old_status = incident.status
        incident.status = new_status
        incident.updated_at = datetime.now(UTC)

        from zylar.core.security import sanitize_audit_details

        raw_corr = (correlation_id or "").strip() or "unknown"
        safe_corr_id = (
            raw_corr
            if len(raw_corr) <= 64
            else f"key:{hashlib.sha256(raw_corr.encode('utf-8')).hexdigest()[:56]}"
        )
        audit_log = AuditLogModel(
            actor=actor,
            action="STATUS_CHANGE",
            incident_id=incident.id,
            correlation_id=safe_corr_id,
            details=sanitize_audit_details(
                {
                    "old_status": old_status,
                    "new_status": new_status,
                    "reason": reason or "",
                }
            ),
        )
        self._session.add(audit_log)
        self._session.flush()
        return incident


class OffenderHistoryRepository:
    """Repository managing IP and User recurrence history.

    Utilizes PostgreSQL atomic upserts (INSERT ... ON CONFLICT DO UPDATE) to prevent
    lost updates under concurrent write operations.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def get_ip_history(self, ip_address: str) -> IPHistoryModel | None:
        """Retrieves offense history for a single IP address."""
        stmt = select(IPHistoryModel).where(IPHistoryModel.ip_address == ip_address.strip())
        return self._session.execute(stmt).scalar_one_or_none()

    def get_user_history(self, username: str) -> UserHistoryModel | None:
        """Retrieves offense history for a single username."""
        stmt = select(UserHistoryModel).where(UserHistoryModel.username == username.strip())
        return self._session.execute(stmt).scalar_one_or_none()

    def get_recurrence_factor(self, ips: list[str], users: list[str]) -> int:
        """Calculates historical recurrence risk factor (0-100) based on accumulated offenses.

        Follows the Zylar SOC heuristic: 5 points per past offense, capped at 100.
        """
        clean_ips = [ip.strip() for ip in ips if ip and ip.strip()]
        clean_users = [u.strip() for u in users if u and u.strip()]

        total_offenses = 0

        if clean_ips:
            stmt = select(func.coalesce(func.sum(IPHistoryModel.offense_count), 0)).where(
                IPHistoryModel.ip_address.in_(clean_ips)
            )
            total_offenses += int(self._session.execute(stmt).scalar() or 0)

        if clean_users:
            stmt = select(func.coalesce(func.sum(UserHistoryModel.offense_count), 0)).where(
                UserHistoryModel.username.in_(clean_users)
            )
            total_offenses += int(self._session.execute(stmt).scalar() or 0)

        return min(100, total_offenses * 5)

    def record_offenses(
        self,
        ips: list[str],
        users: list[str],
        risk_score: int,
        timestamp: datetime,
    ) -> None:
        """Atomically increments offense counts and refreshes last_seen monotonically.

        Normalizes, deduplicates, and sorts keys ascending before upsert to eliminate
        intra-batch double-counting and cross-writer deadlock risk. Older timestamps
        never regress `last_seen` or `last_risk_score`.
        """
        clean_ips = sorted({ip.strip() for ip in ips if ip and ip.strip()})
        clean_users = sorted({u.strip().lower() for u in users if u and u.strip()})
        norm_ts = _ensure_utc(timestamp) or datetime.now(UTC)

        is_pg = _is_postgresql_session(self._session)

        for ip in clean_ips:
            if is_pg:
                stmt = (
                    pg_insert(IPHistoryModel)
                    .values(
                        ip_address=ip,
                        offense_count=1,
                        last_seen=norm_ts,
                        last_risk_score=risk_score,
                    )
                    .on_conflict_do_update(
                        index_elements=[IPHistoryModel.ip_address],
                        set_={
                            "offense_count": IPHistoryModel.offense_count + 1,
                            "last_seen": case(
                                (norm_ts >= IPHistoryModel.last_seen, norm_ts),
                                else_=IPHistoryModel.last_seen,
                            ),
                            "last_risk_score": case(
                                (norm_ts >= IPHistoryModel.last_seen, risk_score),
                                else_=IPHistoryModel.last_risk_score,
                            ),
                            "updated_at": func.now(),
                        },
                    )
                )
                self._session.execute(stmt)
            else:
                existing_ip = self.get_ip_history(ip)
                if existing_ip is not None:
                    existing_ip.offense_count += 1
                    existing_ts = _ensure_utc(existing_ip.last_seen)
                    if existing_ts is None or norm_ts >= existing_ts:
                        existing_ip.last_seen = norm_ts
                        existing_ip.last_risk_score = risk_score
                else:
                    self._session.add(
                        IPHistoryModel(
                            ip_address=ip,
                            offense_count=1,
                            last_seen=norm_ts,
                            last_risk_score=risk_score,
                        )
                    )

        for user in clean_users:
            if is_pg:
                stmt = (
                    pg_insert(UserHistoryModel)
                    .values(
                        username=user,
                        offense_count=1,
                        last_seen=norm_ts,
                        last_risk_score=risk_score,
                    )
                    .on_conflict_do_update(
                        index_elements=[UserHistoryModel.username],
                        set_={
                            "offense_count": UserHistoryModel.offense_count + 1,
                            "last_seen": case(
                                (norm_ts >= UserHistoryModel.last_seen, norm_ts),
                                else_=UserHistoryModel.last_seen,
                            ),
                            "last_risk_score": case(
                                (norm_ts >= UserHistoryModel.last_seen, risk_score),
                                else_=UserHistoryModel.last_risk_score,
                            ),
                            "updated_at": func.now(),
                        },
                    )
                )
                self._session.execute(stmt)
            else:
                existing_user = self.get_user_history(user)
                if existing_user is not None:
                    existing_user.offense_count += 1
                    existing_ts = _ensure_utc(existing_user.last_seen)
                    if existing_ts is None or norm_ts >= existing_ts:
                        existing_user.last_seen = norm_ts
                        existing_user.last_risk_score = risk_score
                else:
                    self._session.add(
                        UserHistoryModel(
                            username=user,
                            offense_count=1,
                            last_seen=norm_ts,
                            last_risk_score=risk_score,
                        )
                    )

        self._session.flush()

    def get_top_offenders(self, limit: int = 5) -> dict[str, list[dict[str, Any]]]:
        """Retrieves the top recurring offending IPs and usernames ordered by offense count."""
        ip_stmt = (
            select(
                IPHistoryModel.ip_address, IPHistoryModel.offense_count, IPHistoryModel.last_seen
            )
            .order_by(IPHistoryModel.offense_count.desc())
            .limit(limit)
        )
        top_ips = [
            {
                "ip": row[0],
                "count": row[1],
                "last_seen": row[2].isoformat() if hasattr(row[2], "isoformat") else str(row[2]),
            }
            for row in self._session.execute(ip_stmt).all()
        ]

        user_stmt = (
            select(
                UserHistoryModel.username,
                UserHistoryModel.offense_count,
                UserHistoryModel.last_seen,
            )
            .order_by(UserHistoryModel.offense_count.desc())
            .limit(limit)
        )
        top_users = [
            {
                "user": row[0],
                "count": row[1],
                "last_seen": row[2].isoformat() if hasattr(row[2], "isoformat") else str(row[2]),
            }
            for row in self._session.execute(user_stmt).all()
        ]

        return {"top_ips": top_ips, "top_users": top_users}


MAX_DEAD_LETTER_PAYLOAD_BYTES = 64 * 1024  # 64 KiB (65,536 bytes)
MAX_DEAD_LETTER_PREVIEW_BYTES = 1024


def derive_dlq_source_doc_id(
    *,
    doc_id: str | None = None,
    raw_hash: str,
) -> str:
    """Derives a disjoint, collision-proof `dead_letter_events.source_doc_id` key.

    Namespaces strictly separate external/ES document IDs from legacy/fallback rows so
    an attacker cannot spoof `legacy-pk:<id>` or `payload_hash:<sha>` via ES `_id`:
      - Non-empty ES doc ID: `es:<doc_id>` (or `es_hash:<sha256(doc_id)>` if len > 256)
      - Missing/blank doc ID: `payload_hash:<raw_hash>`
    """
    source_doc_id, _ = derive_dlq_identity(doc_id=doc_id, raw_hash=raw_hash)
    return source_doc_id


def derive_dlq_identity(
    *,
    doc_id: str | None = None,
    raw_hash: str,
) -> tuple[str, str]:
    """Returns `(source_doc_id, id_provenance)` authoritatively without trusting external prefixes."""
    clean_doc = (doc_id or "").strip()
    if clean_doc:
        candidate = f"es:{clean_doc}"
        if len(candidate) <= 256:
            return candidate, "es_doc_id"
        digest = hashlib.sha256(clean_doc.encode("utf-8")).hexdigest()
        return f"es_hash:{digest}", "es_doc_id_hash"
    return f"payload_hash:{raw_hash}", "payload_hash"


def _ensure_utc(dt: datetime | None) -> datetime | None:
    """Ensures datetime is timezone-aware UTC, normalizing offset-naive SQLite timestamps."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def normalize_cursor_timestamp(timestamp: datetime) -> datetime:
    """Normalizes a cursor timestamp to UTC with millisecond precision matching ES `date`."""
    if timestamp.tzinfo is None or timestamp.tzinfo.utcoffset(timestamp) is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    else:
        timestamp = timestamp.astimezone(UTC)
    return timestamp.replace(microsecond=(timestamp.microsecond // 1000) * 1000)


def _is_postgresql_session(session: Session) -> bool:
    bind = None
    try:
        bind = session.get_bind()
    except Exception:
        return False
    return (
        bind is not None
        and getattr(bind, "dialect", None) is not None
        and bind.dialect.name == "postgresql"
    )


def _set_local_timeout_ms(session: Session, setting_name: str, timeout_ms: int) -> None:
    """Sets a validated integer millisecond `SET LOCAL` timeout on PostgreSQL sessions."""
    if setting_name not in (
        "lock_timeout",
        "statement_timeout",
        "idle_in_transaction_session_timeout",
    ):
        raise ValueError(f"Unsupported PostgreSQL timeout setting: {setting_name}")
    ms = int(timeout_ms)
    if ms <= 0:
        raise ValueError(f"{setting_name} must be positive (got {ms} ms).")
    if _is_postgresql_session(session):
        from sqlalchemy import text

        # PostgreSQL SET LOCAL accepts integer literal milliseconds; setting_name is allowlisted.
        session.execute(text(f"SET LOCAL {setting_name} = '{ms}ms'"))


class CheckpointRepository:
    """Repository managing persistent ingestion watermarks, lease state, and dead-letter quarantine."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _db_now(self) -> datetime:
        """Reads post-lock database clock (`clock_timestamp()`) on PostgreSQL, UTC wall clock elsewhere."""
        if _is_postgresql_session(self._session):
            from sqlalchemy import text

            val = self._session.execute(text("SELECT clock_timestamp()")).scalar_one()
            if isinstance(val, datetime):
                return _ensure_utc(val) or datetime.now(UTC)
        return datetime.now(UTC)

    def tighten_statement_timeout(self, remaining_budget_seconds: float) -> None:
        """Shrinks PG per-statement `statement_timeout` to remaining monotonic budget.

        Note: PostgreSQL 16 lacks PG 17's `transaction_timeout`; this bounds each
        subsequent statement against the remaining commit-headroom budget.
        """
        remaining_ms = int(remaining_budget_seconds * 1000)
        if remaining_ms <= 0:
            raise FencedLeaseError(
                "Transaction commit headroom exhausted before SQL statement execution."
            )
        _set_local_timeout_ms(self._session, "statement_timeout", max(1, remaining_ms))

    def verify_write_lease(
        self,
        stream_id: str,
        worker_id: str,
        lease_generation: int,
        *,
        min_commit_headroom_seconds: float = 2.0,
        lock_timeout_ms: int = 5000,
        statement_timeout_ms: int | None = None,
        idle_in_transaction_timeout_ms: int = 10000,
    ) -> tuple[IngestionCheckpointModel, datetime, float]:
        """Locks checkpoint row `FOR UPDATE` FIRST and verifies ownership, generation, expiry, and headroom.

        Returns `(checkpoint, db_now, remaining_budget_seconds)` so callers can enforce
        shrinking per-statement timeouts across downstream mutations on PostgreSQL 16.

        NOTE: PostgreSQL 16 does NOT support a cumulative transaction timeout
        (`transaction_timeout` was added in PostgreSQL 17). `statement_timeout` bounds each
        individual statement only; callers must combine it with `lock_timeout`,
        `idle_in_transaction_session_timeout`, and monotonic deadline checks between statements.
        """
        if not worker_id or lease_generation is None:
            raise FencedLeaseError(
                f"Cannot verify lease for stream '{stream_id}': "
                "both worker_id and lease_generation are required fencing tokens."
            )
        if min_commit_headroom_seconds < 0:
            raise ValueError("min_commit_headroom_seconds must be non-negative.")

        if _is_postgresql_session(self._session):
            _set_local_timeout_ms(self._session, "lock_timeout", lock_timeout_ms)
            _set_local_timeout_ms(
                self._session, "idle_in_transaction_session_timeout", idle_in_transaction_timeout_ms
            )
            eff_stmt_ms = (
                statement_timeout_ms
                if statement_timeout_ms is not None
                else max(5000, int(lock_timeout_ms))
            )
            _set_local_timeout_ms(self._session, "statement_timeout", eff_stmt_ms)

        stmt = (
            select(IngestionCheckpointModel)
            .where(IngestionCheckpointModel.stream_id == stream_id)
            .with_for_update()
        )
        checkpoint = self._session.execute(stmt).scalar_one_or_none()
        if checkpoint is None:
            raise RecordNotFoundError(f"Checkpoint for stream '{stream_id}' does not exist.")

        # Always read database clock strictly AFTER acquiring row lock!
        db_now = self._db_now()

        if checkpoint.status != "PROCESSING":
            raise FencedLeaseError(
                f"Cannot commit for stream '{stream_id}': expected status 'PROCESSING', "
                f"got '{checkpoint.status}'."
            )

        if checkpoint.lease_owner != worker_id or checkpoint.lease_generation != lease_generation:
            raise FencedLeaseError(
                f"Stale lease for stream '{stream_id}': active owner is '{checkpoint.lease_owner}' "
                f"(generation {checkpoint.lease_generation}), caller provided '{worker_id}' "
                f"(generation {lease_generation})."
            )

        expires_at = _ensure_utc(checkpoint.lease_expires_at)
        if expires_at is None or expires_at <= db_now:
            expiry_str = expires_at.isoformat() if expires_at else "None"
            raise FencedLeaseError(
                f"Cannot commit for stream '{stream_id}': lease missing or expired "
                f"(expires_at={expiry_str}, db_now={db_now.isoformat()})."
            )

        remaining = (expires_at - db_now).total_seconds()
        if remaining < min_commit_headroom_seconds:
            raise FencedLeaseError(
                f"Insufficient lease commit headroom for stream '{stream_id}': "
                f"remaining={remaining:.3f}s < required={min_commit_headroom_seconds:.3f}s."
            )

        return checkpoint, db_now, remaining

    def get(self, stream_id: str) -> IngestionCheckpointModel | None:
        """Retrieves a checkpoint by stream identifier."""
        stmt = select(IngestionCheckpointModel).where(
            IngestionCheckpointModel.stream_id == stream_id
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def get_or_create(
        self, stream_id: str, default_start_time: datetime
    ) -> IngestionCheckpointModel:
        """Retrieves an existing checkpoint or initializes a new one with the given default watermark."""
        cp = self.get(stream_id)
        if cp is not None:
            return cp

        cp = IngestionCheckpointModel(
            stream_id=stream_id,
            last_processed_timestamp=default_start_time,
            lease_generation=0,
            status="IDLE",
        )
        self._session.add(cp)
        self._session.flush()
        return cp

    def acquire_lease(
        self,
        stream_id: str,
        worker_id: str,
        lease_seconds: int = 60,
        default_start_time: datetime | None = None,
        *,
        lock_timeout_ms: int = 5000,
        statement_timeout_ms: int = 5000,
    ) -> tuple[bool, int]:
        """Atomically acquires an ingestion lease using post-lock database clock semantics.

        Implements `target-state.md` §4.1.2 combined status/ownership/expiry/cooldown predicate:
        - `FAILED` checkpoints are never automatically re-acquired.
        - `next_retry_at > db_now` blocks acquisition regardless of ownership.
        - `IDLE` / `RETRYING`: allowed iff unowned OR (`lease_expires_at IS NOT NULL` AND `<= db_now`).
        - `PROCESSING`: allowed iff `lease_expires_at IS NOT NULL` AND `<= db_now` (never steals
          an unowned `PROCESSING` row with active/NULL expiry, nor an owned active lease even for
          the same `worker_id`).
        """
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive.")

        start_time = default_start_time or datetime.now(UTC)
        is_pg = _is_postgresql_session(self._session)

        if is_pg:
            _set_local_timeout_ms(self._session, "lock_timeout", lock_timeout_ms)
            _set_local_timeout_ms(self._session, "statement_timeout", statement_timeout_ms)
            # Conflict-safe initial checkpoint creation so SELECT ... FOR UPDATE always locks
            init_stmt = (
                pg_insert(IngestionCheckpointModel)
                .values(
                    stream_id=stream_id,
                    last_processed_timestamp=start_time,
                    status="IDLE",
                    lease_generation=0,
                    retry_count=0,
                    events_processed_count=0,
                    batch_sequence=0,
                )
                .on_conflict_do_nothing(index_elements=["stream_id"])
            )
            self._session.execute(init_stmt)

        stmt = (
            select(IngestionCheckpointModel)
            .where(IngestionCheckpointModel.stream_id == stream_id)
            .with_for_update()
        )
        checkpoint = self._session.execute(stmt).scalar_one_or_none()
        # Evaluate clock strictly AFTER acquiring row lock!
        db_now = self._db_now()

        if checkpoint is None:
            # Fallback for non-PostgreSQL (e.g. SQLite / mock session)
            checkpoint = IngestionCheckpointModel(
                stream_id=stream_id,
                last_processed_timestamp=start_time,
                lease_owner=worker_id,
                lease_generation=1,
                lease_expires_at=db_now + timedelta(seconds=lease_seconds),
                status="PROCESSING",
            )
            self._session.add(checkpoint)
            self._session.flush()
            return True, 1

        # 1. Terminal FAILED rows require explicit operator recovery (never auto-acquired)
        if checkpoint.status == "FAILED":
            return False, checkpoint.lease_generation

        # 2. Enforce scheduled retry cooldown deadline against post-lock db_now
        retry_at = _ensure_utc(checkpoint.next_retry_at)
        if retry_at is not None and retry_at > db_now:
            return False, checkpoint.lease_generation

        # 3. Combined status, ownership, and expiry eligibility predicate (target-state.md §4.1.2)
        expires_at = _ensure_utc(checkpoint.lease_expires_at)
        is_expired = expires_at is not None and expires_at <= db_now
        if checkpoint.status in ("IDLE", "RETRYING"):
            eligible = checkpoint.lease_owner is None or is_expired
        elif checkpoint.status == "PROCESSING":
            eligible = is_expired
        else:
            eligible = False

        if not eligible:
            return False, checkpoint.lease_generation

        checkpoint.lease_generation = (checkpoint.lease_generation or 0) + 1
        checkpoint.lease_owner = worker_id
        checkpoint.lease_expires_at = db_now + timedelta(seconds=lease_seconds)
        checkpoint.status = "PROCESSING"
        checkpoint.updated_at = db_now
        self._session.flush()
        return True, checkpoint.lease_generation

    def renew_lease(
        self,
        stream_id: str,
        worker_id: str,
        lease_generation: int,
        lease_seconds: int = 60,
        *,
        lock_timeout_ms: int = 5000,
    ) -> bool:
        """Renews an active lease if still held by worker_id and matching lease_generation."""
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive.")

        if _is_postgresql_session(self._session):
            _set_local_timeout_ms(self._session, "lock_timeout", lock_timeout_ms)

        stmt = (
            select(IngestionCheckpointModel)
            .where(IngestionCheckpointModel.stream_id == stream_id)
            .with_for_update()
        )
        checkpoint = self._session.execute(stmt).scalar_one_or_none()
        db_now = self._db_now()
        expires_at = _ensure_utc(checkpoint.lease_expires_at) if checkpoint else None
        if (
            checkpoint is not None
            and checkpoint.status == "PROCESSING"
            and checkpoint.lease_owner == worker_id
            and checkpoint.lease_generation == lease_generation
            and expires_at is not None
            and expires_at > db_now
        ):
            checkpoint.lease_expires_at = db_now + timedelta(seconds=lease_seconds)
            checkpoint.updated_at = db_now
            self._session.flush()
            return True
        return False

    def release_lease(
        self,
        stream_id: str,
        worker_id: str,
        lease_generation: int,
    ) -> bool:
        """Releases the lease if held by worker_id with matching lease_generation, transitioning to IDLE.

        Returns True if successfully released, False if lease was already lost or generation mismatched.
        """
        stmt = (
            select(IngestionCheckpointModel)
            .where(IngestionCheckpointModel.stream_id == stream_id)
            .with_for_update()
        )
        checkpoint = self._session.execute(stmt).scalar_one_or_none()
        db_now = self._db_now()
        if (
            checkpoint is not None
            and checkpoint.lease_owner == worker_id
            and checkpoint.lease_generation == lease_generation
        ):
            checkpoint.lease_owner = None
            checkpoint.lease_expires_at = None
            checkpoint.status = "IDLE"
            checkpoint.updated_at = db_now
            self._session.flush()
            return True
        return False

    def advance_checkpoint(
        self,
        stream_id: str,
        new_timestamp: datetime,
        last_id: str | None = None,
        processed_count: int = 0,
        worker_id: str | None = None,
        lease_generation: int | None = None,
        lease_seconds: int = 60,
        *,
        min_commit_headroom_seconds: float = 0.0,
    ) -> IngestionCheckpointModel:
        """Advances the persistent checkpoint watermark monotonically under post-lock fencing."""
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive.")

        stmt = (
            select(IngestionCheckpointModel)
            .where(IngestionCheckpointModel.stream_id == stream_id)
            .with_for_update()
        )
        checkpoint = self._session.execute(stmt).scalar_one_or_none()
        if checkpoint is None:
            raise RecordNotFoundError(f"Checkpoint for stream '{stream_id}' does not exist.")

        db_now = self._db_now()

        # Validate fencing tokens
        if worker_id is None or lease_generation is None:
            raise FencedLeaseError(
                f"Cannot advance checkpoint for stream '{stream_id}': "
                "both worker_id and lease_generation are required fencing tokens."
            )

        if checkpoint.status != "PROCESSING":
            raise FencedLeaseError(
                f"Cannot advance checkpoint for stream '{stream_id}': expected status 'PROCESSING', "
                f"got '{checkpoint.status}'."
            )

        if checkpoint.lease_owner != worker_id or checkpoint.lease_generation != lease_generation:
            raise FencedLeaseError(
                f"Stale lease for stream '{stream_id}': active owner is '{checkpoint.lease_owner}' "
                f"(generation {checkpoint.lease_generation}), but caller provided owner '{worker_id}' "
                f"(generation {lease_generation})."
            )

        expires_at = _ensure_utc(checkpoint.lease_expires_at)
        if expires_at is None or expires_at <= db_now:
            expiry_str = expires_at.isoformat() if expires_at else "None"
            raise FencedLeaseError(
                f"Cannot advance checkpoint for stream '{stream_id}': "
                f"lease is missing or expired (expires_at={expiry_str}, current time {db_now.isoformat()})."
            )

        if min_commit_headroom_seconds > 0:
            remaining = (expires_at - db_now).total_seconds()
            if remaining < min_commit_headroom_seconds:
                raise FencedLeaseError(
                    f"Insufficient lease commit headroom for stream '{stream_id}': "
                    f"remaining={remaining:.3f}s < required={min_commit_headroom_seconds:.3f}s."
                )

        # Enforce monotonic compound cursor progression using canonical ES millisecond cursor semantics
        # so persisted legacy microsecond checkpoints remain compatible without global truncation.
        norm_new_ts = normalize_cursor_timestamp(new_timestamp)
        raw_cur_ts = checkpoint.last_processed_timestamp
        if raw_cur_ts is not None:
            cur_ts = normalize_cursor_timestamp(raw_cur_ts)
            if norm_new_ts < cur_ts:
                raise ValueError(
                    f"Cannot move checkpoint watermark backward for stream '{stream_id}': "
                    f"new_ts={norm_new_ts.isoformat()} < current_ts={cur_ts.isoformat()}."
                )
            if norm_new_ts == cur_ts and checkpoint.last_processed_id is not None:
                if last_id is None or last_id < checkpoint.last_processed_id:
                    raise ValueError(
                        f"Cannot move checkpoint cursor ID backward at equal timestamp for stream '{stream_id}': "
                        f"new_id={last_id!r} < current_id={checkpoint.last_processed_id!r}."
                    )

        checkpoint.last_processed_timestamp = new_timestamp
        checkpoint.last_processed_id = last_id
        checkpoint.batch_sequence = (checkpoint.batch_sequence or 0) + 1
        checkpoint.events_processed_count = (
            checkpoint.events_processed_count or 0
        ) + processed_count
        checkpoint.retry_count = 0
        checkpoint.next_retry_at = None
        checkpoint.last_error = None
        checkpoint.status = "PROCESSING"
        checkpoint.updated_at = db_now
        checkpoint.lease_expires_at = db_now + timedelta(seconds=lease_seconds)

        self._session.flush()
        return checkpoint

    def record_failure(
        self,
        stream_id: str,
        error: str,
        worker_id: str | None = None,
        lease_generation: int | None = None,
        max_retries: int = 5,
        backoff_initial_seconds: float = 2.0,
        backoff_factor: float = 2.0,
        backoff_max_seconds: float = 60.0,
        jitter_fn: Callable[[float], float] | None = None,
        now: datetime | None = None,
        backoff_seconds: float | None = None,
        is_transient: bool = True,
    ) -> IngestionCheckpointModel:
        """Records a batch ingestion failure, honoring transient vs permanent classification.

        Requires worker_id and lease_generation matching the active row.
        Raises StaleLeaseError if caller is stale, lease expired, or row already FAILED.
        """
        stmt = (
            select(IngestionCheckpointModel)
            .where(IngestionCheckpointModel.stream_id == stream_id)
            .with_for_update()
        )
        checkpoint = self._session.execute(stmt).scalar_one_or_none()
        if checkpoint is None:
            raise RecordNotFoundError(f"Checkpoint for stream '{stream_id}' does not exist.")

        current_now = now or self._db_now()

        # Validate fencing tokens
        if not worker_id or lease_generation is None:
            raise StaleLeaseError(
                f"Cannot record failure for stream '{stream_id}': "
                "both worker_id and lease_generation are required fencing tokens."
            )

        if checkpoint.lease_owner != worker_id or checkpoint.lease_generation != lease_generation:
            raise StaleLeaseError(
                f"Stale lease failure report for stream '{stream_id}': active owner is '{checkpoint.lease_owner}' "
                f"(generation {checkpoint.lease_generation}), but caller provided owner '{worker_id}' "
                f"(generation {lease_generation})."
            )

        expires_at = _ensure_utc(checkpoint.lease_expires_at)
        if expires_at is None or expires_at <= current_now:
            expiry_str = expires_at.isoformat() if expires_at else "None"
            raise StaleLeaseError(
                f"Cannot record failure for stream '{stream_id}': "
                f"lease is missing or expired (expires_at={expiry_str}, current time {current_now.isoformat()})."
            )

        if backoff_seconds is not None:
            backoff_initial_seconds = float(backoff_seconds)

        checkpoint.retry_count += 1
        checkpoint.last_error = error
        checkpoint.lease_owner = None
        checkpoint.lease_expires_at = None
        checkpoint.updated_at = current_now

        if not is_transient or checkpoint.retry_count >= max_retries:
            checkpoint.status = "FAILED"
            checkpoint.next_retry_at = None
        else:
            checkpoint.status = "RETRYING"
            attempt = checkpoint.retry_count
            base_delay = min(
                backoff_max_seconds,
                backoff_initial_seconds * (backoff_factor ** (attempt - 1)),
            )
            if jitter_fn is not None:
                delay = jitter_fn(base_delay)
            else:
                jitter_factor = random.uniform(0.8, 1.2)
                delay = min(backoff_max_seconds, base_delay * jitter_factor)

            checkpoint.next_retry_at = current_now + timedelta(seconds=delay)

        self._session.flush()
        return checkpoint

    def quarantine_events(self, stream_id: str, dead_letters: list[dict[str, Any]]) -> int:
        """Persists unprocessable or malformed events into dead_letter_events idempotently.

        Enforces 64 KiB maximum payload size per event (evaluated in UTF-8 bytes).
        Uses PostgreSQL ON CONFLICT DO NOTHING for (stream_id, event_id) deduplication.
        Returns the count of newly inserted quarantine records.
        """
        if not dead_letters:
            return 0

        records_to_insert: list[dict[str, Any]] = []
        for item in dead_letters:
            raw_payload = item.get("raw_payload", {})
            if isinstance(raw_payload, bytes):
                payload_bytes = raw_payload
                try:
                    payload_dict = json.loads(raw_payload.decode("utf-8"))
                except Exception:
                    payload_dict = {"raw": raw_payload.decode("utf-8", errors="replace")}
            elif isinstance(raw_payload, str):
                payload_bytes = raw_payload.encode("utf-8")
                try:
                    payload_dict = json.loads(raw_payload)
                except Exception:
                    payload_dict = {"raw": raw_payload}
            else:
                payload_bytes = json.dumps(raw_payload, default=str).encode("utf-8")
                payload_dict = raw_payload

            raw_hash = item.get("raw_event_hash")
            if not raw_hash:
                raw_hash = hashlib.sha256(
                    json.dumps(payload_dict, sort_keys=True, default=str).encode("utf-8")
                ).hexdigest()

            error_reason = item.get("error_reason", "UNKNOWN_ERROR")
            error_details = item.get("error_details")

            if len(payload_bytes) > MAX_DEAD_LETTER_PAYLOAD_BYTES:
                # Quarantine a bounded, redacted truncated stub with full SHA-256 instead of aborting the batch
                raw_preview = payload_bytes[:MAX_DEAD_LETTER_PREVIEW_BYTES].decode(
                    "utf-8", errors="replace"
                )
                payload_dict = {
                    "_truncated": True,
                    "original_bytes": len(payload_bytes),
                    "sha256": raw_hash,
                    "preview": sanitize_text(raw_preview, max_len=MAX_DEAD_LETTER_PREVIEW_BYTES),
                }
                error_reason = "PAYLOAD_TOO_LARGE"
                oversize_note = (
                    f"Original payload {len(payload_bytes)} bytes exceeded "
                    f"{MAX_DEAD_LETTER_PAYLOAD_BYTES} bytes; stored bounded stub."
                )
                error_details = f"{error_details}; {oversize_note}" if error_details else oversize_note

            if error_details:
                error_details = sanitize_text(str(error_details), max_len=1024)

            # NEVER trust externally supplied precomputed namespace prefixes (P10-EXIT-07).
            # Always derive `source_doc_id` and `id_provenance` authoritatively from `doc_id`
            # (falling back to `event_id` only if `doc_id` key itself was omitted by legacy caller).
            if "doc_id" in item:
                raw_doc_id = item.get("doc_id")
            else:
                raw_doc_id = item.get("event_id")

            clean_doc_str = str(raw_doc_id).strip() if raw_doc_id is not None else ""
            source_doc_id, id_provenance = derive_dlq_identity(
                doc_id=clean_doc_str or None,
                raw_hash=str(raw_hash),
            )

            records_to_insert.append(
                {
                    "stream_id": stream_id,
                    "source_doc_id": source_doc_id,
                    "id_provenance": id_provenance,
                    "legacy_source_doc_id": None,
                    "event_id": item.get("event_id"),
                    "raw_event_hash": raw_hash,
                    "raw_payload": payload_dict,
                    "error_reason": error_reason,
                    "error_details": error_details,
                    "status": item.get("status", "QUARANTINED"),
                }
            )

        # Suppress exact replay duplicates against migrated historical rows strictly when
        # the migrated row carries an explicit original document identifier (`legacy_ambiguous`
        # with non-null `legacy_source_doc_id`) that matches the incoming document ID (`doc_id`,
        # NOT merely telemetry `event_id`) AND payload hash matches verbatim. Distinct document
        # identities always coexist in disjoint namespaces.
        filtered_records: list[dict[str, Any]] = []
        for idx, rec in enumerate(records_to_insert):
            item = dead_letters[idx]
            raw_doc_id = item.get("doc_id") if "doc_id" in item else item.get("event_id")
            clean_doc_id = str(raw_doc_id).strip() if raw_doc_id is not None else ""
            if rec["id_provenance"] in ("es_doc_id", "es_doc_id_hash") and clean_doc_id:
                legacy_dup = self._session.execute(
                    select(DeadLetterEventModel.id)
                    .where(
                        DeadLetterEventModel.stream_id == stream_id,
                        DeadLetterEventModel.id_provenance == "legacy_ambiguous",
                        DeadLetterEventModel.legacy_source_doc_id.is_not(None),
                        DeadLetterEventModel.legacy_source_doc_id == clean_doc_id,
                        DeadLetterEventModel.raw_event_hash == rec["raw_event_hash"],
                    )
                    .limit(1)
                ).scalar_one_or_none()
                if legacy_dup is not None:
                    continue
            filtered_records.append(rec)

        if not filtered_records:
            return 0
        records_to_insert = filtered_records

        bind = None
        try:
            bind = self._session.get_bind()
        except Exception:
            pass
        is_pg = (
            bind is not None
            and getattr(bind, "dialect", None) is not None
            and bind.dialect.name == "postgresql"
        )

        if is_pg:
            stmt = (
                pg_insert(DeadLetterEventModel)
                .values(records_to_insert)
                .on_conflict_do_nothing(index_elements=["stream_id", "source_doc_id"])
                .returning(DeadLetterEventModel.id)
            )
            inserted_ids = self._session.execute(stmt).scalars().all()
            self._session.flush()
            return len(inserted_ids)

        # Dialect fallback (SQLite / Mock session)
        inserted_count = 0
        seen_in_batch: set[str] = set()
        for r in records_to_insert:
            src_doc_id = r["source_doc_id"]
            if src_doc_id in seen_in_batch:
                continue
            seen_in_batch.add(src_doc_id)
            exists = self._session.execute(
                select(DeadLetterEventModel).where(
                    DeadLetterEventModel.stream_id == stream_id,
                    DeadLetterEventModel.source_doc_id == src_doc_id,
                )
            ).scalar_one_or_none()
            if exists is not None:
                continue

            record = DeadLetterEventModel(**r)
            self._session.add(record)
            inserted_count += 1

        self._session.flush()
        return inserted_count

    def get_dead_letter_count(self, stream_id: str | None = None) -> int:
        """Returns the total number of quarantined dead-letter events."""
        stmt = select(func.count(DeadLetterEventModel.id))
        if stream_id is not None:
            stmt = stmt.where(DeadLetterEventModel.stream_id == stream_id)
        return int(self._session.execute(stmt).scalar() or 0)

    def get_checkpoint_lag_seconds(self, stream_id: str) -> float | None:
        """Returns elapsed seconds between now and the last processed watermark."""
        cp = self.get(stream_id)
        if cp is None:
            return None
        now = datetime.now(UTC)
        ts = cp.last_processed_timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        return max(0.0, (now - ts).total_seconds())


VALID_USER_ROLES = frozenset({"admin", "analyst", "viewer"})


class UserRepository:
    """Repository managing authoritative user identity records and RBAC state.

    All operations operate on a caller-owned session and participate in the caller's transaction.
    This repository never commits or closes the session independently.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def get_by_id(self, user_id: uuid.UUID) -> UserModel | None:
        """Retrieves a user by primary key UUID."""
        return self._session.get(UserModel, user_id)

    def get_by_username(self, username: str) -> UserModel | None:
        """Retrieves a user by canonical lowercase username (uses ix_users_username index)."""
        clean_user = username.strip().lower() if username else ""
        if not clean_user:
            return None
        stmt = select(UserModel).where(UserModel.username == clean_user)
        return self._session.execute(stmt).scalar_one_or_none()

    def create_user(
        self,
        username: str,
        hashed_password: str,
        role: str = "analyst",
        disabled: bool = False,
    ) -> UserModel:
        """Creates a user identity.

        Validates username, password hash, and allowed roles.
        Normalizes username to canonical lowercase.
        Raises ConstraintViolationError on invalid inputs or unique username collision.
        """
        clean_username = username.strip().lower() if username else ""
        if not clean_username:
            raise ConstraintViolationError("Username cannot be empty or whitespace.")

        clean_hash = hashed_password.strip() if hashed_password else ""
        if not clean_hash:
            raise ConstraintViolationError("Hashed password cannot be empty.")

        clean_role = role.strip().lower() if role else "analyst"
        if clean_role not in VALID_USER_ROLES:
            raise ConstraintViolationError(
                f"Invalid role: '{role}'. Must be one of: {sorted(VALID_USER_ROLES)}"
            )

        user_kwargs: dict[str, Any] = {
            "id": uuid.uuid4(),
            "username": clean_username,
            "hashed_password": clean_hash,
            "disabled": disabled,
            "created_at": datetime.now(UTC),
            "updated_at": datetime.now(UTC),
        }
        if clean_role != "analyst":
            user_kwargs["role"] = clean_role

        user = UserModel(**user_kwargs)
        try:
            with self._session.begin_nested():
                self._session.add(user)
                self._session.flush()
        except IntegrityError as exc:
            err_msg = str(exc.orig or exc).lower()
            if "username" in err_msg or "ix_users_username" in err_msg or "users_username_key" in err_msg:
                if "chk_users_username_lowercase" in err_msg or "chk_users_username_not_blank" in err_msg:
                    raise ConstraintViolationError(
                        f"Username '{clean_username}' violates database user constraint."
                    ) from exc
                raise ConstraintViolationError(
                    f"User with username '{clean_username}' already exists."
                ) from exc
            raise ConstraintViolationError(
                f"Integrity constraint violation during user creation ({type(exc.orig).__name__ if exc.orig else 'IntegrityError'})."
            ) from exc

        return user

    def update_disabled(self, user_id: uuid.UUID, disabled: bool) -> UserModel:
        """Enables or disables an active user account."""
        user = self.get_by_id(user_id)
        if user is None:
            raise RecordNotFoundError(f"User with id {user_id} not found.")

        user.disabled = disabled
        user.updated_at = datetime.now(UTC)
        self._session.flush()
        return user

    def update_role(self, user_id: uuid.UUID, new_role: str) -> UserModel:
        """Updates user RBAC role."""
        clean_role = new_role.strip().lower() if new_role else ""
        if clean_role not in VALID_USER_ROLES:
            raise ConstraintViolationError(
                f"Invalid role: '{new_role}'. Must be one of: {sorted(VALID_USER_ROLES)}"
            )

        user = self.get_by_id(user_id)
        if user is None:
            raise RecordNotFoundError(f"User with id {user_id} not found.")

        user.role = clean_role
        user.updated_at = datetime.now(UTC)
        self._session.flush()
        return user

    def list_users(
        self,
        include_disabled: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[UserModel]:
        """Lists users with pagination."""
        stmt = select(UserModel).order_by(UserModel.created_at.asc())
        if not include_disabled:
            stmt = stmt.where(UserModel.disabled.is_(False))
        stmt = stmt.limit(limit).offset(offset)
        return list(self._session.execute(stmt).scalars().all())


VALID_WORKER_STATUSES = frozenset(
    {"STARTING", "ACTIVE", "HEALTHY", "DEGRADED", "STOPPING", "DRAINING", "STOPPED"}
)


class WorkerInstanceRepository:
    """Repository managing worker liveness heartbeats, lifecycle states, and telemetry.

    Heartbeats and cycle telemetry are decoupled from ingestion checkpoint lease fencing.
    All operations participate in the caller-owned session and transaction.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, worker_instance_id: str) -> WorkerInstanceModel | None:
        """Retrieves a worker instance by unique identifier."""
        return self._session.get(WorkerInstanceModel, worker_instance_id.strip())

    def register_or_heartbeat(
        self,
        worker_instance_id: str,
        worker_name: str,
        hostname: str | None = None,
        status: str = "ACTIVE",
    ) -> WorkerInstanceModel:
        """Registers a new worker instance or refreshes heartbeat on an existing instance.

        Uses atomic PostgreSQL INSERT ... ON CONFLICT DO UPDATE to eliminate first-registration
        races while preserving started_at, cycle telemetry, and terminal/degraded status rules:
        - STOPPED is terminal and cannot be resurrected or mutated by delayed heartbeats.
        - STOPPING cannot revert to ACTIVE, STARTING, or DEGRADED via heartbeats.
        - DEGRADED is preserved across routine STARTING/ACTIVE heartbeats (only record_cycle_success recovers).
        """
        clean_id = worker_instance_id.strip()
        if not clean_id:
            raise ConstraintViolationError("worker_instance_id cannot be blank.")
        clean_name = worker_name.strip()
        if not clean_name:
            raise ConstraintViolationError("worker_name cannot be blank.")
        if hostname is not None and not hostname.strip():
            raise ConstraintViolationError("hostname cannot be blank.")
        clean_host = (hostname.strip() if hostname else socket.gethostname()) or "localhost"

        status_map = {"HEALTHY": "ACTIVE", "DRAINING": "STOPPING"}
        raw_status = status.strip().upper() if status else "ACTIVE"
        clean_status = status_map.get(raw_status, raw_status)
        if clean_status not in VALID_WORKER_STATUSES:
            raise ConstraintViolationError(
                f"Invalid worker status: '{status}'. Allowed: {sorted(VALID_WORKER_STATUSES)}"
            )

        now = datetime.now(UTC)

        bind = None
        try:
            bind = self._session.get_bind()
        except Exception:
            pass
        is_pg = (
            bind is not None
            and getattr(bind, "dialect", None) is not None
            and bind.dialect.name == "postgresql"
        )

        if is_pg:
            next_status_expr = case(
                (WorkerInstanceModel.status == "STOPPED", WorkerInstanceModel.status),
                (
                    WorkerInstanceModel.status == "STOPPING",
                    literal("STOPPED") if clean_status == "STOPPED" else WorkerInstanceModel.status,
                ),
                (
                    WorkerInstanceModel.status == "DEGRADED",
                    literal(clean_status)
                    if clean_status in ("STOPPING", "STOPPED", "DEGRADED")
                    else WorkerInstanceModel.status,
                ),
                (
                    (WorkerInstanceModel.status == "ACTIVE") & (literal(clean_status) == "STARTING"),
                    WorkerInstanceModel.status,
                ),
                else_=literal(clean_status),
            )
            stmt = (
                pg_insert(WorkerInstanceModel)
                .values(
                    worker_instance_id=clean_id,
                    worker_name=clean_name,
                    hostname=clean_host,
                    started_at=now,
                    last_heartbeat_at=now,
                    status=clean_status,
                )
                .on_conflict_do_update(
                    index_elements=[WorkerInstanceModel.worker_instance_id],
                    set_={
                        "worker_name": case(
                            (WorkerInstanceModel.status == "STOPPED", WorkerInstanceModel.worker_name),
                            else_=literal(clean_name),
                        ),
                        "hostname": case(
                            (WorkerInstanceModel.status == "STOPPED", WorkerInstanceModel.hostname),
                            else_=literal(clean_host),
                        ),
                        "last_heartbeat_at": case(
                            (
                                WorkerInstanceModel.status == "STOPPED",
                                WorkerInstanceModel.last_heartbeat_at,
                            ),
                            else_=literal(now),
                        ),
                        "status": next_status_expr,
                    },
                )
                .returning(WorkerInstanceModel)
            )
            worker = self._session.execute(
                stmt, execution_options={"populate_existing": True}
            ).scalar_one()
            self._session.flush()
            return worker

        worker_row = self._session.get(WorkerInstanceModel, clean_id)
        if worker_row is None:
            worker_row = WorkerInstanceModel(
                worker_instance_id=clean_id,
                worker_name=clean_name,
                hostname=clean_host,
                started_at=now,
                last_heartbeat_at=now,
                status=clean_status,
            )
            self._session.add(worker_row)
        elif worker_row.status != "STOPPED":
            worker_row.worker_name = clean_name
            worker_row.hostname = clean_host
            worker_row.last_heartbeat_at = now
            if worker_row.status == "STOPPING":
                if clean_status == "STOPPED":
                    worker_row.status = "STOPPED"
            elif worker_row.status == "DEGRADED":
                if clean_status in ("STOPPING", "STOPPED", "DEGRADED"):
                    worker_row.status = clean_status
            elif worker_row.status == "ACTIVE" and clean_status == "STARTING":
                pass
            else:
                worker_row.status = clean_status

        self._session.flush()
        return worker_row

    def _expire_cached_worker(self, clean_id: str) -> None:
        """Expires any identity-map-cached WorkerInstanceModel for clean_id after Core UPDATE."""
        for obj in list(self._session.identity_map.values()):
            if isinstance(obj, WorkerInstanceModel) and obj.worker_instance_id == clean_id:
                self._session.expire(obj)

    def record_cycle_success(self, worker_instance_id: str, processed_count: int = 0) -> None:
        """Atomically updates last_successful_cycle_at, refreshes heartbeat, and recovers DEGRADED -> ACTIVE."""
        clean_id = worker_instance_id.strip()
        now = datetime.now(UTC)
        stmt = (
            update(WorkerInstanceModel)
            .where(WorkerInstanceModel.worker_instance_id == clean_id)
            .values(
                last_heartbeat_at=case(
                    (
                        WorkerInstanceModel.status == "STOPPED",
                        WorkerInstanceModel.last_heartbeat_at,
                    ),
                    else_=literal(now),
                ),
                last_successful_cycle_at=case(
                    (
                        WorkerInstanceModel.status == "STOPPED",
                        WorkerInstanceModel.last_successful_cycle_at,
                    ),
                    else_=literal(now),
                ),
                last_error_code=case(
                    (
                        WorkerInstanceModel.status == "STOPPED",
                        WorkerInstanceModel.last_error_code,
                    ),
                    else_=literal(None),
                ),
                status=case(
                    (
                        WorkerInstanceModel.status.in_(("STOPPED", "STOPPING")),
                        WorkerInstanceModel.status,
                    ),
                    else_=literal("ACTIVE"),
                ),
            )
            .returning(WorkerInstanceModel.worker_instance_id)
        )
        updated_id = self._session.execute(
            stmt, execution_options={"synchronize_session": False}
        ).scalar_one_or_none()
        if updated_id is None:
            raise RecordNotFoundError(f"Worker instance '{worker_instance_id}' not found.")
        self._expire_cached_worker(clean_id)
        self._session.flush()

    record_successful_cycle = record_cycle_success

    def record_cycle_failure(self, worker_instance_id: str, error_code: str) -> None:
        """Atomically updates last_failed_cycle_at, sets DEGRADED status (unless draining/stopped), and records last_error_code."""
        clean_id = worker_instance_id.strip()
        now = datetime.now(UTC)
        clean_error = error_code[:64] if error_code else "UNKNOWN_ERROR"
        stmt = (
            update(WorkerInstanceModel)
            .where(WorkerInstanceModel.worker_instance_id == clean_id)
            .values(
                last_heartbeat_at=case(
                    (
                        WorkerInstanceModel.status == "STOPPED",
                        WorkerInstanceModel.last_heartbeat_at,
                    ),
                    else_=literal(now),
                ),
                last_failed_cycle_at=case(
                    (
                        WorkerInstanceModel.status == "STOPPED",
                        WorkerInstanceModel.last_failed_cycle_at,
                    ),
                    else_=literal(now),
                ),
                last_error_code=case(
                    (
                        WorkerInstanceModel.status == "STOPPED",
                        WorkerInstanceModel.last_error_code,
                    ),
                    else_=literal(clean_error),
                ),
                status=case(
                    (
                        WorkerInstanceModel.status.in_(("STOPPED", "STOPPING")),
                        WorkerInstanceModel.status,
                    ),
                    else_=literal("DEGRADED"),
                ),
            )
            .returning(WorkerInstanceModel.worker_instance_id)
        )
        updated_id = self._session.execute(
            stmt, execution_options={"synchronize_session": False}
        ).scalar_one_or_none()
        if updated_id is None:
            raise RecordNotFoundError(f"Worker instance '{worker_instance_id}' not found.")
        self._expire_cached_worker(clean_id)
        self._session.flush()

    def record_shutdown(self, worker_instance_id: str) -> None:
        """Atomically transitions worker status to terminal STOPPED during graceful shutdown."""
        clean_id = worker_instance_id.strip()
        now = datetime.now(UTC)
        stmt = (
            update(WorkerInstanceModel)
            .where(WorkerInstanceModel.worker_instance_id == clean_id)
            .values(
                last_heartbeat_at=case(
                    (
                        WorkerInstanceModel.status == "STOPPED",
                        WorkerInstanceModel.last_heartbeat_at,
                    ),
                    else_=literal(now),
                ),
                status=literal("STOPPED"),
            )
        )
        self._session.execute(stmt, execution_options={"synchronize_session": False})
        self._expire_cached_worker(clean_id)
        self._session.flush()

    def get_active_workers(
        self,
        worker_name: str | None = None,
        stale_threshold_seconds: float = 60.0,
    ) -> list[WorkerInstanceModel]:
        """Returns worker instances whose heartbeat is fresher than the threshold and not STOPPED."""
        cutoff = datetime.now(UTC) - timedelta(seconds=stale_threshold_seconds)
        stmt = (
            select(WorkerInstanceModel)
            .where(
                WorkerInstanceModel.last_heartbeat_at >= cutoff,
                WorkerInstanceModel.status != "STOPPED",
            )
            .order_by(WorkerInstanceModel.last_heartbeat_at.desc())
        )
        if worker_name is not None:
            stmt = stmt.where(WorkerInstanceModel.worker_name == worker_name.strip())

        return list(self._session.execute(stmt).scalars().all())

    def prune_stale_workers(self, older_than_seconds: float = 86400.0) -> int:
        """Deletes stopped or dead worker records older than the specified retention period."""
        cutoff = datetime.now(UTC) - timedelta(seconds=older_than_seconds)
        stmt = select(WorkerInstanceModel).where(WorkerInstanceModel.last_heartbeat_at < cutoff)
        stale_records = list(self._session.execute(stmt).scalars().all())
        count = len(stale_records)
        for r in stale_records:
            self._session.delete(r)
        if count > 0:
            self._session.flush()
        return count
