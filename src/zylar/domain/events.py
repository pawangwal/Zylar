from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_HEX_64_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


def _nfc_normalize_value(value: Any) -> Any:
    """Recursively applies Unicode NFC normalization to strings and dict keys.

    Raises `ValueError` on NFC dictionary-key collision (e.g. `'e\\u0301'` vs `'\\u00e9'`)
    rather than silently dropping one key's value.
    """
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            norm_k = _nfc_normalize_value(str(k))
            if norm_k in result:
                raise ValueError(
                    f"Unicode NFC dictionary key collision detected for normalized key {norm_k!r}."
                )
            result[norm_k] = _nfc_normalize_value(v)
        return result
    if isinstance(value, (list, tuple)):
        return [_nfc_normalize_value(v) for v in value]
    return value


def compute_legacy_phase9_raw_event_hash(data: dict[str, Any]) -> str:
    """Reproduces Phase 9 (`d8c9c49`) pipe-delimited raw event SHA-256 strictly for replay lookup."""
    hash_keys = sorted(k for k in data if k != "raw_event_hash")
    canonical_repr = "|".join(f"{k}:{data[k]}" for k in hash_keys)
    return hashlib.sha256(canonical_repr.encode("utf-8")).hexdigest()


def compute_legacy_phase9_event_signature(
    event_src: str,
    source_event_id: str,
    raw_hash: str,
    event_ts: datetime,
    source_ip: str | None,
    destination_port: int | None,
    user_identifier: str | None,
) -> str:
    """Reproduces Phase 9 (`d8c9c49`) colon-delimited event signature strictly for replay lookup."""
    ts_str = event_ts.isoformat()
    sip = source_ip or ""
    dport = str(destination_port) if destination_port is not None else ""
    user = user_identifier or ""
    return f"{event_src}:{source_event_id}:{raw_hash}:{ts_str}:{sip}:{dport}:{user}"


def compute_legacy_phase9_idempotency_key(
    attack_classification: str,
    canonical_signatures: Sequence[str],
) -> str:
    """Reproduces Phase 9 (`d8c9c49`) `batch:<classification>:<sha256[:24]>` key for replay lookup."""
    sorted_sigs = sorted(canonical_signatures)
    sig_digest = hashlib.sha256("||".join(sorted_sigs).encode("utf-8")).hexdigest()[:24]
    cls_val = str(attack_classification or "Unknown")
    return f"batch:{cls_val}:{sig_digest}"


def compute_raw_event_hash(data: Any) -> str:
    """Computes the single canonical deterministic SHA-256 hash from raw event data.

    Uses Unicode NFC normalization and sorted compact JSON serialization so identical
    payloads hash identically across domain, ingestion, and reporting layers.
    """
    if isinstance(data, (dict, list, tuple)):
        normalized = _nfc_normalize_value(data)
        payload = json.dumps(
            normalized,
            sort_keys=True,
            default=str,
            separators=(",", ":"),
            ensure_ascii=False,
        )
    elif isinstance(data, bytes):
        payload = unicodedata.normalize("NFC", data.decode("utf-8", errors="replace"))
    else:
        payload = unicodedata.normalize("NFC", str(data))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_incident_idempotency_key(
    event_tuples: Sequence[tuple[str, str, str, int]],
    *,
    deterministic_rule_id: str | None = None,
) -> str:
    """Derives an LLM-independent, deterministic full SHA-256 incident idempotency key.

    Each element in `event_tuples` is `(event_source, source_event_id, raw_event_hash, event_ts_us_utc)`.
    Never incorporates LLM output, classification phrasing, rule/policy version, or deploy version.
    An optional `deterministic_rule_id` distinguishes legitimate overlapping rule-based incidents
    referencing the same source events.
    """
    if not event_tuples:
        raise ValueError(
            "Cannot derive deterministic idempotency_key without constituent events."
        )
    normalized_tuples: set[tuple[str, str, str, int]] = set()
    for src, eid, h, ts_us in event_tuples:
        clean_hash = str(h).strip().lower()
        if not _HEX_64_PATTERN.fullmatch(clean_hash):
            raise ValueError(
                "Invalid raw_event_hash in idempotency key derivation: expected 64-char hex SHA-256."
            )
        normalized_tuples.add(
            (
                unicodedata.normalize("NFC", src.strip()),
                unicodedata.normalize("NFC", eid.strip()),
                clean_hash,
                int(ts_us),
            )
        )
    canonical_events = sorted(normalized_tuples)
    body: dict[str, Any] = {"events": [list(t) for t in canonical_events]}
    if deterministic_rule_id and deterministic_rule_id.strip():
        body["rule_id"] = unicodedata.normalize("NFC", deterministic_rule_id.strip())
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    digest = hashlib.sha256(encoded).hexdigest()
    return f"inc:v1:{digest}"


class NormalizedEvent(BaseModel):
    """Canonical event model for Zylar security events.

    Enforces strict field boundaries, timezone-aware UTC timestamps,
    validated IP addresses, port boundaries, and canonical user identity.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(
        ..., min_length=1, max_length=128, description="Stable, non-empty event identifier"
    )
    timestamp: datetime = Field(..., description="Timezone-aware UTC timestamp")
    event_type: str = Field(..., min_length=1, max_length=64, description="Categorical event type")
    source_ip: str | None = Field(
        default=None, max_length=45, description="Validated IPv4 or IPv6 address"
    )
    user: str | None = Field(default=None, max_length=128, description="Canonical user identity")
    status: str | None = Field(default=None, max_length=64, description="Action outcome or status")
    destination_port: int | None = Field(
        default=None, description="TCP/UDP port between 1 and 65535"
    )
    details: str | None = Field(
        default=None, max_length=2048, description="Untrusted event context/payload"
    )
    source: str = Field(
        default="unknown", min_length=1, max_length=128, description="Event producer identity"
    )
    raw_event_hash: str = Field(..., description="Deterministic SHA-256 hash of raw event payload")

    @model_validator(mode="before")
    @classmethod
    def preprocess_legacy_and_defaults(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data

        processed = dict(data)

        # Legacy compatibility: map username -> user if user is missing
        if "user" not in processed and "username" in processed:
            processed["user"] = processed.pop("username")

        # Strip whitespace for string keys
        for key in ("event_id", "event_type", "user", "status", "source"):
            val = processed.get(key)
            if isinstance(val, str):
                processed[key] = val.strip()

        # Compute raw_event_hash if omitted
        if not processed.get("raw_event_hash"):
            hash_source = {k: v for k, v in processed.items() if k != "raw_event_hash"}
            processed["raw_event_hash"] = compute_raw_event_hash(hash_source)

        return processed

    @field_validator("event_id")
    @classmethod
    def validate_event_id(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("event_id must not be empty or whitespace only")
        return s

    @field_validator("timestamp", mode="before")
    @classmethod
    def validate_and_normalize_timestamp(cls, v: Any) -> datetime:
        if isinstance(v, str):
            v_str = v.strip()
            if not v_str:
                raise ValueError("timestamp must not be empty")
            # Handle trailing 'Z' for ISO 8601
            if v_str.endswith("Z"):
                v_str = v_str[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(v_str)
            except Exception as e:
                raise ValueError(f"Malformed ISO timestamp: '{v}'") from e
        elif isinstance(v, datetime):
            dt = v
        else:
            raise ValueError(f"Unsupported timestamp type: {type(v).__name__}")

        if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
            raise ValueError("timestamp must be timezone-aware")

        return dt.astimezone(UTC)

    @field_validator("source_ip")
    @classmethod
    def validate_source_ip(cls, v: str | None) -> str | None:
        if v is None:
            return None
        s = v.strip()
        if not s:
            return None
        try:
            ip_obj = ipaddress.ip_address(s)
            return str(ip_obj)
        except ValueError as e:
            raise ValueError(f"Invalid IP address: '{v}'") from e

    @field_validator("destination_port", mode="before")
    @classmethod
    def validate_destination_port(cls, v: Any) -> int | None:
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(f"destination_port must be an integer, got {type(v).__name__}")
        if not (1 <= v <= 65535):
            raise ValueError(f"destination_port must be between 1 and 65535, got {v}")
        return v

    @field_validator("raw_event_hash")
    @classmethod
    def validate_raw_event_hash(cls, v: str) -> str:
        s = v.strip().lower()
        if not _HEX_64_PATTERN.match(s):
            raise ValueError(f"raw_event_hash must be a 64-character hex SHA-256 string, got '{v}'")
        return s


class NormalizationResult(BaseModel):
    """Result container for batch event normalization."""

    events: list[NormalizedEvent] = Field(default_factory=list)
    quarantined: list[dict[str, Any]] = Field(default_factory=list)
    total_processed: int = 0


class EventNormalizer:
    """Normalizes heterogeneous raw log records into canonical NormalizedEvent instances."""

    @classmethod
    def normalize_single(
        cls,
        raw_log: Any,
        default_source: str = "elasticsearch",
    ) -> NormalizedEvent:
        """Normalizes a single log record.

        Resolves event identity using strict 4-tier precedence:
        1. Stable source event ID, when available.
        2. Elasticsearch `_id`, scoped by index or source.
        3. Deterministic ID derived from a documented source identity (e.g. source_event_id, record_id, id, log_id).
        4. Generated UUID only when the source provides no stable identity.
           LIMITATION: Generated UUIDs cannot guarantee deduplication or idempotency
           across retries. Content hashes are deliberately avoided as event IDs because
           two distinct legitimate events can have identical payloads.
        """
        if isinstance(raw_log, NormalizedEvent):
            return raw_log

        if not isinstance(raw_log, dict):
            raise ValueError(f"Expected dict or NormalizedEvent, got {type(raw_log).__name__}")

        # If this is an Elasticsearch hit containing _source
        source_candidate = raw_log.get("_source")
        if isinstance(source_candidate, dict):
            normalized_dict = dict(source_candidate)
        else:
            normalized_dict = dict(raw_log)

        # Determine canonical source scope
        source_scope = str(
            raw_log.get("_index") or normalized_dict.get("source") or default_source
        ).strip()

        # -----------------------------------------------------------------
        # Event Identity Precedence
        # -----------------------------------------------------------------
        # 1. Stable source event ID, when available
        stable_event_id = normalized_dict.get("event_id") or raw_log.get("event_id")
        if stable_event_id is not None and str(stable_event_id).strip():
            normalized_dict["event_id"] = str(stable_event_id).strip()

        # 2. Elasticsearch _id, scoped by index or source
        elif raw_log.get("_id") is not None and str(raw_log.get("_id")).strip():
            es_id = str(raw_log["_id"]).strip()
            if es_id.startswith(f"{source_scope}:"):
                normalized_dict["event_id"] = es_id
            else:
                normalized_dict["event_id"] = f"{source_scope}:{es_id}"

        # 3. Deterministic ID derived from a documented source identity
        else:
            documented_id = None
            for key in ("source_event_id", "record_id", "id", "log_id"):
                candidate = normalized_dict.get(key)
                if candidate is None and isinstance(raw_log, dict):
                    candidate = raw_log.get(key)
                if candidate is not None and str(candidate).strip():
                    documented_id = str(candidate).strip()
                    break

            if documented_id is not None:
                if documented_id.startswith(f"{source_scope}:"):
                    normalized_dict["event_id"] = documented_id
                else:
                    normalized_dict["event_id"] = f"{source_scope}:{documented_id}"

            # 4. Generated UUID only when the source provides no stable identity.
            # Limitation: Cannot guarantee deduplication across retries.
            # Content hash is not used as event_id to prevent collision of distinct events.
            else:
                normalized_dict["event_id"] = f"gen-{uuid.uuid4().hex}"

        # Ensure source is populated
        if not normalized_dict.get("source"):
            normalized_dict["source"] = source_scope

        # Retain raw event hash computed from the outer payload if absent
        if not normalized_dict.get("raw_event_hash"):
            normalized_dict["raw_event_hash"] = compute_raw_event_hash(raw_log)

        # Legacy compatibility: map username -> user if user is missing
        if "user" not in normalized_dict and "username" in normalized_dict:
            normalized_dict["user"] = normalized_dict.pop("username")

        # Strip internal and documented source identity keys that are not part of NormalizedEvent
        for non_model_key in (
            "source_event_id",
            "record_id",
            "id",
            "log_id",
            "_id",
            "_index",
            "_type",
            "_score",
        ):
            normalized_dict.pop(non_model_key, None)

        # If extra unknown fields remain, pack them into details if details is empty, then remove
        allowed_fields = set(NormalizedEvent.model_fields.keys())
        extra_keys = set(normalized_dict.keys()) - allowed_fields
        if extra_keys:
            if not normalized_dict.get("details"):
                extra_payload = {k: normalized_dict[k] for k in sorted(extra_keys)}
                normalized_dict["details"] = json.dumps(extra_payload, default=str)[:2048]
            for k in extra_keys:
                normalized_dict.pop(k, None)

        return NormalizedEvent.model_validate(normalized_dict)

    @classmethod
    def normalize_batch(
        cls,
        raw_logs: Sequence[Any],
        default_source: str = "elasticsearch",
    ) -> NormalizationResult:
        """Normalizes a batch of log records, segregating valid events from quarantined failures."""
        events: list[NormalizedEvent] = []
        quarantined: list[dict[str, Any]] = []

        for index, item in enumerate(raw_logs):
            try:
                event = cls.normalize_single(item, default_source=default_source)
                events.append(event)
            except Exception as exc:
                quarantined.append(
                    {
                        "batch_index": index,
                        "raw_record": item,
                        "error_reason": str(exc),
                    }
                )

        return NormalizationResult(
            events=events,
            quarantined=quarantined,
            total_processed=len(raw_logs),
        )
