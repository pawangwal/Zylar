from __future__ import annotations

import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from zylar.persistence.models import IncidentModel

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)


def _datetime_to_utc_micros(ts: datetime) -> int:
    aware = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
    delta = aware - _EPOCH_UTC
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _nfc_str(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def _nfc_opt_str(value: str | None) -> str | None:
    return unicodedata.normalize("NFC", value) if value is not None else None


def _ref_base_identity(r: Any) -> tuple[str, str, int, str | None, int | None, str | None]:
    return (
        _nfc_str(r.event_source),
        _nfc_str(r.source_event_id),
        _datetime_to_utc_micros(r.event_timestamp),
        _nfc_opt_str(r.source_ip),
        r.destination_port,
        _nfc_opt_str(r.user_identifier),
    )


def _ref_full_identity(r: Any) -> tuple[str, str, str, int, str | None, int | None, str | None]:
    return (
        _nfc_str(r.event_source),
        _nfc_str(r.source_event_id),
        str(r.raw_event_hash or "").strip().lower(),
        _datetime_to_utc_micros(r.event_timestamp),
        _nfc_opt_str(r.source_ip),
        r.destination_port,
        _nfc_opt_str(r.user_identifier),
    )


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
    enrichment_status: str = "PENDING"
    event_refs: list[EventRefData] = field(default_factory=list)
    actor: str = "zylar-pipeline"
    correlation_id: str = ""
    # `is_canonical_auto_key=True` identifies pipeline-derived `inc:v1:` keys (enables
    # drift-tolerant canonical replay and historical Phase 9 `batch:` replay). Explicit
    # caller keys enforce strict `attack_classification`, `risk_score`, `risk_category`,
    # and full event-reference matching.
    is_canonical_auto_key: bool = False
    legacy_idempotency_keys: list[str] = field(default_factory=list)
    legacy_raw_hashes_by_ref: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    primary_rule_id: str | None = None

    def matches_existing(self, existing: IncidentModel) -> bool:
        """Determines whether an existing incident matches this creation payload.

        - Explicit caller-provided keys (`is_canonical_auto_key=False`): enforce strict match on
          `attack_classification`, `risk_score`, `risk_category`, `anomalous_events_count`,
          and full constituent event references (UTC microsecond timestamps).
        - Auto-generated canonical keys (`is_canonical_auto_key=True`, `inc:v1:`): validate
          actual identity-bearing constituent event references (`event_source`, `source_event_id`,
          `raw_event_hash`, UTC microsecond `event_timestamp`, `source_ip`, `destination_port`,
          `user_identifier`) and `anomalous_events_count`. Recurrence-derived risk scores,
          scoring-policy outputs, and advisory classification outputs must NOT cause replay
          conflicts; the persisted incident remains authoritative.
        """
        if existing.anomalous_events_count != self.anomalous_events_count:
            return False

        if not self.is_canonical_auto_key:
            if existing.attack_classification != self.attack_classification:
                return False
            if (
                existing.risk_score != self.risk_score
                or existing.risk_category != self.risk_category
            ):
                return False

        existing_refs = sorted(_ref_full_identity(r) for r in (existing.event_refs or []))
        self_refs = sorted(_ref_full_identity(r) for r in (self.event_refs or []))
        return existing_refs == self_refs

    def matches_legacy_incident(self, existing: IncidentModel) -> bool:
        """Checks backward-compatible replay equality against a persisted Phase 9 `batch:` incident.

        Accepts either the canonical Phase 10 SHA-256 or the historical Phase 9 pipe-delimited
        SHA-256 per event reference while requiring exact match on `(event_source, source_event_id,
        event_timestamp_us, source_ip, destination_port, user_identifier)` and event count.
        Legitimate overlapping incidents with a different `attack_classification` or explicit
        `primary_rule_id` are NOT conflated.
        """
        if not existing.idempotency_key.startswith("batch:"):
            return False
        if existing.anomalous_events_count != self.anomalous_events_count:
            return False
        if existing.attack_classification != self.attack_classification:
            return False

        existing_threat = existing.threat_intel if isinstance(existing.threat_intel, dict) else {}
        existing_rule = existing_threat.get("primary_rule_id")
        if existing_rule and self.primary_rule_id and str(existing_rule) != str(self.primary_rule_id):
            return False

        existing_refs = list(existing.event_refs or [])
        if len(existing_refs) != len(self.event_refs):
            return False

        self_by_base = {_ref_base_identity(r): r for r in self.event_refs}
        if len(self_by_base) != len(self.event_refs):
            return False

        for ex_ref in existing_refs:
            base = _ref_base_identity(ex_ref)
            in_ref = self_by_base.get(base)
            if in_ref is None:
                return False
            ex_hash = str(ex_ref.raw_event_hash or "").strip().lower()
            allowed_hashes = {in_ref.raw_event_hash.strip().lower()}
            legacy_set = self.legacy_raw_hashes_by_ref.get(
                (in_ref.event_source, in_ref.source_event_id)
            )
            if legacy_set:
                allowed_hashes.update(h.strip().lower() for h in legacy_set)
            if ex_hash not in allowed_hashes:
                return False

        return True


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
