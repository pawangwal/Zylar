from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from zylar.persistence.models import IncidentModel


@dataclass(frozen=True)
class EventRefData:
    """Constituent event metadata reference linking an incident to raw events in Elasticsearch."""

    event_source: str
    source_event_id: str
    raw_event_hash: str
    event_timestamp: datetime
    source_ip: str | None = None
    destination_port: int | None = None
    user_identifier: str | None = None


@dataclass
class IncidentCreate:
    """Input payload for creating or idempotently resolving an authoritative incident."""

    incident_id: str
    idempotency_key: str
    timestamp: datetime
    attack_classification: str
    risk_score: int
    risk_category: str
    mitigation_plan: list[str] = field(default_factory=list)
    threat_intel: dict[str, Any] = field(default_factory=dict)
    anomalous_events_count: int = 0
    status: str = "NEW"
    event_refs: list[EventRefData] = field(default_factory=list)
    actor: str = "zylar-pipeline"
    correlation_id: str = ""

    def matches_existing(self, existing: IncidentModel) -> bool:
        """Determines whether an existing incident matches this creation payload.

        Compares deterministic authoritative fields using exact UTC microsecond event
        timestamps. Advisory LLM-generated fields (`mitigation_plan`, `threat_intel`)
        are intentionally excluded so harmless enrichment drift never breaks idempotent replay.
        """
        if (
            existing.anomalous_events_count != self.anomalous_events_count
            or existing.risk_score != self.risk_score
            or existing.risk_category != self.risk_category
        ):
            return False

        epoch = datetime(1970, 1, 1, tzinfo=UTC)

        def _ref_identity(
            r: Any,
        ) -> tuple[str, str, str, int, str | None, int | None, str | None]:
            ts = r.event_timestamp
            aware = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
            delta = aware - epoch
            ts_us = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
            return (
                r.event_source,
                r.source_event_id,
                r.raw_event_hash,
                ts_us,
                r.source_ip,
                r.destination_port,
                r.user_identifier,
            )

        existing_refs = sorted(_ref_identity(r) for r in (existing.event_refs or []))
        self_refs = sorted(_ref_identity(r) for r in (self.event_refs or []))
        return existing_refs == self_refs


@dataclass(frozen=True)
class PersistIncidentResult:
    """Outcome of an incident persistence operation."""

    incident: IncidentModel
    created: bool
    idempotency_key: str


@dataclass(frozen=True)
class UserDTO:
    """Read-only user identity DTO."""

    id: uuid.UUID
    username: str
    role: str
    disabled: bool
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class WorkerInstanceDTO:
    """Read-only worker instance status and heartbeat DTO."""

    worker_instance_id: str
    worker_name: str
    hostname: str
    started_at: datetime
    last_heartbeat_at: datetime
    status: str
    last_successful_cycle_at: datetime | None = None
    last_failed_cycle_at: datetime | None = None
    last_error_code: str | None = None
