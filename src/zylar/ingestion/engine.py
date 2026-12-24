"""Checkpointed Ingestion Worker for Zylar.

Implements persistent watermarks, worker leasing with monotonic generation fencing,
compound cursor pagination (timestamp, event_id.keyword), poison-event quarantine,
and atomic single-transaction persistence in PostgreSQL.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from agents.anomaly_agent import detect_anomalies_node
from agents.log_analyzer import analyze_logs_node
from agents.report_agent import (
    build_report_content_from_incident,
    parse_event_timestamp,
    save_report_artifacts,
)
from agents.state import AgentState
from elasticsearch import Elasticsearch
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from elasticsearch.exceptions import ConnectionTimeout, TransportError
from orchestrator.workflow_graph import build_workflow
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from zylar.core.metrics import get_metrics_collector
from zylar.core.redaction import sanitize_exception_message
from zylar.core.security import _sanitize_string
from zylar.core.settings import Settings, get_settings
from zylar.persistence.dtos import IncidentCreate
from zylar.persistence.exceptions import FencedLeaseError, StaleLeaseError
from zylar.persistence.repositories import derive_dlq_source_doc_id
from zylar.persistence.unit_of_work import UnitOfWork

logger = logging.getLogger("ZYLAR-IngestionEngine")

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)
_MIN_VALID_EPOCH_MS = -62135596800000
_MAX_VALID_EPOCH_MS = 253402300799999


def normalize_cursor_timestamp(timestamp: datetime) -> datetime:
    """Normalizes a cursor timestamp to UTC with millisecond precision matching ES `date`."""
    if timestamp.tzinfo is None or timestamp.tzinfo.utcoffset(timestamp) is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    else:
        timestamp = timestamp.astimezone(UTC)
    return timestamp.replace(microsecond=(timestamp.microsecond // 1000) * 1000)


def _extract_sort_id(hit: dict[str, Any]) -> str | None:
    hit_sort = hit.get("sort")
    if (
        isinstance(hit_sort, list)
        and len(hit_sort) > 1
        and hit_sort[1] is not None
        and str(hit_sort[1]).strip()
    ):
        return str(hit_sort[1])
    return None


def _extract_sort_ts(hit: dict[str, Any], *, event_id: str) -> datetime | None:
    """Extracts a validated UTC millisecond timestamp from Elasticsearch `hit['sort'][0]`, if present."""
    hit_sort = hit.get("sort")
    if not isinstance(hit_sort, list) or len(hit_sort) < 1 or hit_sort[0] is None:
        return None
    raw_sort_ts = hit_sort[0]
    if isinstance(raw_sort_ts, (int, float)) and not isinstance(raw_sort_ts, bool):
        if math.isfinite(raw_sort_ts):
            ms = int(raw_sort_ts)
            if _MIN_VALID_EPOCH_MS <= ms <= _MAX_VALID_EPOCH_MS:
                return _EPOCH_UTC + timedelta(milliseconds=ms)
    elif isinstance(raw_sort_ts, str) and raw_sort_ts.strip():
        try:
            return normalize_cursor_timestamp(
                parse_event_timestamp(raw_sort_ts, event_id=event_id)
            )
        except Exception:
            return None
    return None


def _extract_authentic_sort_cursor(
    hit: dict[str, Any],
    *,
    event_id: str = "",
) -> tuple[datetime, str] | None:
    """Extracts `(sort_ts, sort_id)` strictly from Elasticsearch `hit['sort']` with no fallback."""
    sort_id = _extract_sort_id(hit)
    if sort_id is None:
        return None
    sort_ts = _extract_sort_ts(hit, event_id=sort_id or event_id)
    if sort_ts is None:
        return None
    return sort_ts, sort_id


def _extract_hit_cursor(
    hit: dict[str, Any],
    *,
    parsed_ts: datetime,
    default_id: str,
) -> tuple[datetime, str, bool]:
    """Derives `(cursor_ts, cursor_id, is_authentic_es_sort)` for a valid hit.

    Returns `is_authentic_es_sort=True` strictly when both tuple components come from
    Elasticsearch `hit['sort']`. Reconstructed `_source`/`_id` fallbacks are marked
    `is_authentic_es_sort=False`.
    """
    authentic = _extract_authentic_sort_cursor(hit, event_id=default_id)
    if authentic is not None:
        return authentic[0], authentic[1], True
    cursor_id = _extract_sort_id(hit) or default_id
    cursor_ts = _extract_sort_ts(hit, event_id=cursor_id)
    if cursor_ts is None:
        cursor_ts = normalize_cursor_timestamp(parsed_ts)
    return cursor_ts, cursor_id, False


@dataclass(frozen=True)
class IngestionBatchResult:
    """Telemetry and outcome of a single ingestion batch execution."""

    stream_id: str
    status: (
        str  # SUCCESS, IDLE, LEASE_NOT_ACQUIRED, TRANSIENT_FAILURE, PERMANENT_FAILURE, QUARANTINED
    )
    events_read: int
    events_processed: int
    dead_letters_count: int = 0
    checkpoint_timestamp: datetime | None = None
    checkpoint_id: str | None = None
    error: str | None = None
    retry_count: int = 0
    artifact_status: dict[str, str] | None = None


class CheckpointedIngestionWorker:
    """Resilient, checkpointed log ingestion engine.

    Guarantees that no checkpoint advances ahead of durable persistence,
    quarantines poison events without halting valid batches, enforces
    monotonic lease fencing tokens, and supports worker failover.
    """

    def __init__(
        self,
        stream_id: str = "elasticsearch-soc-events",
        worker_id: str | None = None,
        es_client: Elasticsearch | None = None,
        settings: Settings | None = None,
        session_factory: sessionmaker[Session] | None = None,
        workflow_invoker: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        batch_size: int = 100,
        lease_duration_seconds: int = 60,
        max_consecutive_failures: int = 5,
        backoff_initial_seconds: float = 2.0,
        backoff_max_seconds: float = 60.0,
        backoff_factor: float = 2.0,
    ) -> None:
        self.stream_id = stream_id
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
        self._settings = settings or get_settings()
        self._session_factory = session_factory
        self._es_client = es_client
        self._workflow_invoker = workflow_invoker
        if batch_size <= 0:
            raise ValueError("batch_size must be positive.")
        if lease_duration_seconds <= 0:
            raise ValueError("lease_duration_seconds must be positive.")

        self.batch_size = batch_size
        self.lease_duration_seconds = lease_duration_seconds
        self.max_consecutive_failures = max_consecutive_failures
        self.backoff_initial_seconds = backoff_initial_seconds
        self.backoff_max_seconds = backoff_max_seconds
        self.backoff_factor = backoff_factor
        self._last_poll_cycle: datetime | None = None
        self._last_successful_cycle: datetime | None = None
        self._last_failed_cycle: datetime | None = None
        self._last_error: str | None = None

    def get_worker_status(self) -> dict[str, Any]:
        """Returns live execution timestamps and error telemetry for the worker."""
        return {
            "worker_id": self.worker_id,
            "stream_id": self.stream_id,
            "last_poll_cycle": (
                self._last_poll_cycle.isoformat() if self._last_poll_cycle else None
            ),
            "last_successful_cycle": (
                self._last_successful_cycle.isoformat()
                if self._last_successful_cycle
                else None
            ),
            "last_failed_cycle": (
                self._last_failed_cycle.isoformat() if self._last_failed_cycle else None
            ),
            "last_error": self._last_error,
        }

    def get_watermark(self) -> tuple[datetime | None, str | None]:
        """Returns the current committed checkpoint watermark (timestamp, last_id)."""
        with UnitOfWork(self._session_factory) as uow:
            assert uow.checkpoints is not None
            cp = uow.checkpoints.get(self.stream_id)
            if cp is None:
                return None, None
            return cp.last_processed_timestamp, cp.last_processed_id

    def _get_es_client(self) -> Elasticsearch:
        if self._es_client is None:
            self._es_client = Elasticsearch(
                **self._settings.elasticsearch_client_kwargs
            )
        return self._es_client

    def _invoke_workflow(
        self,
        raw_logs: list[dict[str, Any]],
        defer_persistence: bool = True,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "raw_logs": raw_logs,
            "defer_persistence": defer_persistence,
            "defer_enrichment": True,
        }
        if self._workflow_invoker is not None:
            return self._workflow_invoker(payload)
        graph: Any = build_workflow()
        return cast(dict[str, Any], graph.invoke(payload))

    def poll_and_process_batch(self) -> IngestionBatchResult:
        """Executes a single checkpointed poll and process cycle."""
        # 1. Acquire lease with monotonic fencing token
        with UnitOfWork(self._session_factory) as uow:
            assert uow.checkpoints is not None
            acquired, lease_generation = uow.checkpoints.acquire_lease(
                stream_id=self.stream_id,
                worker_id=self.worker_id,
                lease_seconds=self.lease_duration_seconds,
                default_start_time=datetime.now(UTC) - timedelta(minutes=15),
            )
            uow.commit()

        if not acquired:
            logger.info(
                "Lease for stream '%s' is held by another active worker. Skipping cycle.",
                self.stream_id,
            )
            return IngestionBatchResult(
                stream_id=self.stream_id,
                status="LEASE_NOT_ACQUIRED",
                events_read=0,
                events_processed=0,
            )

        # 2. Read current committed checkpoint and align cursor to ES millisecond granularity
        with UnitOfWork(self._session_factory) as uow:
            assert uow.checkpoints is not None
            cp = uow.checkpoints.get(self.stream_id)
            if cp is None:
                raw_watermark_ts = datetime.now(UTC) - timedelta(minutes=15)
                watermark_id = None
            else:
                raw_watermark_ts = cp.last_processed_timestamp
                watermark_id = cp.last_processed_id

        watermark_ts = normalize_cursor_timestamp(raw_watermark_ts)

        # 3. Query Elasticsearch with stable ascending order and search_after cursor
        es = self._get_es_client()
        query: dict[str, Any] = {
            "query": {
                "range": {
                    "timestamp": {
                        "gte": watermark_ts.isoformat(),
                    }
                }
            },
            "sort": [
                {"timestamp": {"order": "asc"}},
                {"event_id.keyword": {"order": "asc", "unmapped_type": "keyword"}},
            ],
            "size": self.batch_size,
        }
        if watermark_id is not None:
            query["search_after"] = [watermark_ts.isoformat(), watermark_id]

        try:
            res = es.search(index=self._settings.elasticsearch_index, body=query)
            hits = res.get("hits", {}).get("hits", [])
            collector = get_metrics_collector()
            collector.record_events_received(len(hits))
        except (ESConnectionError, ConnectionTimeout, TransportError, OSError) as exc:
            logger.error(
                "Transient error fetching events from Elasticsearch [%s]: %s",
                type(exc).__name__,
                sanitize_exception_message(exc),
            )
            return self._handle_failure(exc, lease_generation=lease_generation, is_transient=True)
        except Exception as exc:
            logger.error(
                "Fatal or unclassified error connecting to Elasticsearch [%s]: %s",
                type(exc).__name__,
                sanitize_exception_message(exc),
            )
            return self._handle_failure(exc, lease_generation=lease_generation, is_transient=False)

        if not hits:
            # Nothing new to process; release lease to IDLE
            with UnitOfWork(self._session_factory) as uow:
                assert uow.checkpoints is not None
                uow.checkpoints.release_lease(self.stream_id, self.worker_id, lease_generation)
                uow.commit()
            return IngestionBatchResult(
                stream_id=self.stream_id,
                status="IDLE",
                events_read=0,
                events_processed=0,
                checkpoint_timestamp=watermark_ts,
                checkpoint_id=watermark_id,
            )

        # 4. Tie-breaker deduplication and poison event extraction
        eligible_hits: list[dict[str, Any]] = []
        for hit in hits:
            doc_id = str(hit.get("_id", ""))
            src = hit.get("_source") or {}
            event_id = str(src.get("event_id") or doc_id) if isinstance(src, dict) else doc_id
            raw_ts = src.get("timestamp") if isinstance(src, dict) else None

            try:
                event_ts = parse_event_timestamp(raw_ts, event_id=event_id)
            except Exception:
                # Malformed timestamp or _source; still deduplicate if authentic ES sort tuple exists
                authentic_sort = _extract_authentic_sort_cursor(hit, event_id=event_id)
                if authentic_sort is not None:
                    sort_ts, sort_id = authentic_sort
                    if sort_ts < watermark_ts:
                        continue
                    if (
                        sort_ts == watermark_ts
                        and watermark_id is not None
                        and sort_id <= watermark_id
                    ):
                        continue
                eligible_hits.append(hit)
                continue

            cursor_ts, cursor_id, _ = _extract_hit_cursor(
                hit, parsed_ts=event_ts, default_id=event_id
            )

            # Defensive tie-breaker skip for records already committed in previous batches
            if cursor_ts < watermark_ts:
                continue
            if cursor_ts == watermark_ts and watermark_id is not None and cursor_id <= watermark_id:
                continue

            eligible_hits.append(hit)

        dup_count = len(hits) - len(eligible_hits)
        if dup_count > 0:
            collector.record_events_deduplicated(dup_count)

        if not eligible_hits:
            # All returned records were duplicates at the watermark boundary
            with UnitOfWork(self._session_factory) as uow:
                assert uow.checkpoints is not None
                uow.checkpoints.release_lease(self.stream_id, self.worker_id, lease_generation)
                uow.commit()
            return IngestionBatchResult(
                stream_id=self.stream_id,
                status="IDLE",
                events_read=len(hits),
                events_processed=0,
                checkpoint_timestamp=watermark_ts,
                checkpoint_id=watermark_id,
            )

        # 5. Quarantine poison events and extract valid records
        valid_records: list[dict[str, Any]] = []
        dead_letters: list[dict[str, Any]] = []
        latest_event_ts: datetime = watermark_ts
        latest_event_id: str | None = watermark_id
        has_authentic_es_sort = False
        has_reconstructed_valid_cursor = False
        unverifiable_malformed_reasons: list[str] = []
        seen_dead_letter_ids: set[str] = set()

        for hit in eligible_hits:
            doc_id = str(hit.get("_id", ""))
            src = hit.get("_source")
            event_id = (
                str(src.get("event_id") or doc_id) if isinstance(src, dict) else doc_id
            )

            poison_entry: dict[str, Any] | None = None
            parsed_ts: datetime | None = None
            if not isinstance(src, dict):
                poison_payload = {"raw": str(src)}
                poison_hash = hashlib.sha256(
                    json.dumps(poison_payload, sort_keys=True, default=str).encode("utf-8")
                ).hexdigest()
                poison_entry = {
                    "doc_id": doc_id.strip() or None,
                    "source_doc_id": derive_dlq_source_doc_id(
                        doc_id=doc_id, raw_hash=poison_hash
                    ),
                    "event_id": doc_id or None,
                    "raw_event_hash": poison_hash,
                    "raw_payload": poison_payload,
                    "error_reason": "INVALID_EVENT_FORMAT",
                    "error_details": f"Expected dict for _source, got {type(src).__name__}",
                }
            else:
                try:
                    parsed_ts = parse_event_timestamp(src.get("timestamp"), event_id=event_id)
                except Exception as exc:
                    poison_hash = hashlib.sha256(
                        json.dumps(src, sort_keys=True, default=str).encode("utf-8")
                    ).hexdigest()
                    poison_entry = {
                        "doc_id": doc_id.strip() or None,
                        "source_doc_id": derive_dlq_source_doc_id(
                            doc_id=doc_id, raw_hash=poison_hash
                        ),
                        "event_id": event_id or None,
                        "raw_event_hash": poison_hash,
                        "raw_payload": src,
                        "error_reason": "MALFORMED_TIMESTAMP",
                        "error_details": _sanitize_string(str(exc)),
                    }

            if poison_entry is not None:
                dl_doc_id = str(poison_entry.get("source_doc_id") or "").strip()
                dl_event_id = str(poison_entry.get("event_id") or "").strip()
                if not dl_doc_id:
                    unverifiable_malformed_reasons.append(
                        "malformed hit lacks a non-empty quarantine source_doc_id"
                    )
                elif dl_doc_id in seen_dead_letter_ids:
                    unverifiable_malformed_reasons.append(
                        f"duplicate quarantine source_doc_id '{dl_doc_id}' in batch"
                    )
                else:
                    seen_dead_letter_ids.add(dl_doc_id)

                authentic = _extract_authentic_sort_cursor(hit, event_id=dl_event_id or dl_doc_id)
                if authentic is None:
                    unverifiable_malformed_reasons.append(
                        f"malformed hit '{dl_doc_id}' lacks authentic ES (sort_ts, sort_id)"
                    )
                else:
                    sort_ts, es_sort_id = authentic
                    has_authentic_es_sort = True
                    if sort_ts > latest_event_ts or (
                        sort_ts == latest_event_ts
                        and (latest_event_id is None or es_sort_id > latest_event_id)
                    ):
                        latest_event_ts = sort_ts
                        latest_event_id = es_sort_id
                dead_letters.append(poison_entry)
                continue

            assert parsed_ts is not None
            assert isinstance(src, dict)
            # Preserve full-precision original event timestamp in record for downstream incidents/reports
            record = dict(src)
            if "_id" not in record:
                record["_id"] = doc_id
            if "event_id" not in record:
                record["event_id"] = event_id

            valid_records.append(record)

            cursor_ts, cursor_id, is_authentic_sort = _extract_hit_cursor(
                hit, parsed_ts=parsed_ts, default_id=event_id
            )
            if is_authentic_sort:
                has_authentic_es_sort = True
                norm_parsed_ts = normalize_cursor_timestamp(parsed_ts)
                if cursor_ts != norm_parsed_ts or cursor_id != event_id:
                    logger.warning(
                        "Source/sort cursor discrepancy on hit '%s' for stream '%s': "
                        "source=(%s, %s), sort=(%s, %s); using ES sort tuple for pagination.",
                        doc_id,
                        self.stream_id,
                        norm_parsed_ts.isoformat(),
                        event_id,
                        cursor_ts.isoformat(),
                        cursor_id,
                    )
            else:
                has_reconstructed_valid_cursor = True
            if cursor_ts > latest_event_ts or (
                cursor_ts == latest_event_ts
                and (latest_event_id is None or cursor_id > latest_event_id)
            ):
                latest_event_ts = cursor_ts
                latest_event_id = cursor_id

        # 6. Preserve checkpoint whenever malformed-hit pagination integrity or batch quarantine
        # uniqueness cannot be verified from authentic ES sort tuples.
        if unverifiable_malformed_reasons:
            reason_summary = "; ".join(unverifiable_malformed_reasons[:3])
            if len(unverifiable_malformed_reasons) > 3:
                reason_summary += f" (+{len(unverifiable_malformed_reasons) - 3} more)"
            err = ValueError(
                f"Cannot advance checkpoint for stream '{self.stream_id}': {reason_summary}."
            )
            logger.error("%s", err)
            return self._handle_failure(
                err,
                lease_generation=lease_generation,
                is_transient=False,
            )

        if has_reconstructed_valid_cursor:
            logger.warning(
                "Stream '%s' advancing valid batch cursor from reconstructed _source/_id fallback "
                "(has_authentic_es_sort=%s); complete ES sort tuple absent on at least one hit.",
                self.stream_id,
                has_authentic_es_sort,
            )

        # If all hits were poisoned (no valid records), advance checkpoint strictly when
        # authentic ES sort cursor tuples were observed; otherwise fail safely.
        if not valid_records:
            if not has_authentic_es_sort:
                err = ValueError(
                    f"Cannot advance checkpoint for stream '{self.stream_id}': "
                    "malformed batch has no verified Elasticsearch sort cursor tuple."
                )
                logger.error("%s", err)
                return self._handle_failure(
                    err,
                    lease_generation=lease_generation,
                    is_transient=False,
                )
            poison_commit_attempted = False
            poison_commit_succeeded = False
            expected_poison_batch_seq: int | None = None
            try:
                with UnitOfWork(self._session_factory) as uow:
                    assert uow.checkpoints is not None
                    # Canonical lock ordering: lock & verify checkpoint row FIRST before DLQ writes
                    _, _, remaining_budget = uow.checkpoints.verify_write_lease(
                        stream_id=self.stream_id,
                        worker_id=self.worker_id,
                        lease_generation=lease_generation,
                        min_commit_headroom_seconds=min(2.0, self.lease_duration_seconds / 4.0),
                    )
                    deadline = time.monotonic() + remaining_budget
                    if dead_letters:
                        uow.checkpoints.tighten_statement_timeout(deadline - time.monotonic())
                        uow.checkpoints.quarantine_events(self.stream_id, dead_letters)
                    uow.checkpoints.tighten_statement_timeout(deadline - time.monotonic())
                    advanced_poison_cp = uow.checkpoints.advance_checkpoint(
                        stream_id=self.stream_id,
                        new_timestamp=latest_event_ts,
                        last_id=latest_event_id,
                        processed_count=0,
                        worker_id=self.worker_id,
                        lease_generation=lease_generation,
                        lease_seconds=self.lease_duration_seconds,
                    )
                    expected_poison_batch_seq = int(advanced_poison_cp.batch_sequence)
                    released = uow.checkpoints.release_lease(
                        self.stream_id, self.worker_id, lease_generation
                    )
                    if not released:
                        raise FencedLeaseError(
                            f"Worker '{self.worker_id}' (gen={lease_generation}) could not release "
                            f"lease for stream '{self.stream_id}' prior to quarantine commit."
                        )
                    poison_commit_attempted = True
                    uow.commit()
                    poison_commit_succeeded = True
            except StaleLeaseError as exc:
                logger.warning(
                    "Worker '%s' (gen=%d) lost lease committing quarantined batch for stream '%s': %s",
                    self.worker_id,
                    lease_generation,
                    self.stream_id,
                    _sanitize_string(str(exc)),
                )
                return IngestionBatchResult(
                    stream_id=self.stream_id,
                    status="LEASE_LOST",
                    events_read=len(hits),
                    events_processed=0,
                    checkpoint_timestamp=watermark_ts,
                    checkpoint_id=watermark_id,
                )
            except Exception as exc:
                if poison_commit_attempted and not poison_commit_succeeded and isinstance(
                    exc, (OperationalError, InterfaceError, TimeoutError, OSError)
                ):
                    reconcile_status, _ = self._reconcile_uncertain_commit(
                        expected_batch_sequence=expected_poison_batch_seq,
                        expected_watermark_ts=latest_event_ts,
                        expected_watermark_id=latest_event_id,
                        expected_idempotency_key=None,
                    )
                    if reconcile_status == "OUTCOME_OBSERVED":
                        poison_commit_succeeded = True
                        logger.warning(
                            "Uncertain quarantine commit acknowledgment for stream '%s' reconciled as "
                            "OUTCOME_OBSERVED (durable outcome verified in authoritative DB state; "
                            "original worker transaction authorship is not claimed).",
                            self.stream_id,
                        )
                    elif reconcile_status in ("STREAM_ADVANCED", "UNKNOWN"):
                        safe_err = sanitize_exception_message(exc)
                        logger.error(
                            "Quarantine commit acknowledgment for stream '%s' is %s [%s]: %s",
                            self.stream_id,
                            reconcile_status,
                            type(exc).__name__,
                            safe_err,
                        )
                        return IngestionBatchResult(
                            stream_id=self.stream_id,
                            status="COMMIT_UNCERTAIN",
                            events_read=len(hits),
                            events_processed=0,
                            error=safe_err,
                            checkpoint_timestamp=watermark_ts,
                            checkpoint_id=watermark_id,
                        )
                if not poison_commit_succeeded:
                    logger.error(
                        "Error committing quarantined poison batch for stream '%s'; watermark will NOT advance (%s): %s",
                        self.stream_id,
                        type(exc).__name__,
                        _sanitize_string(str(exc)),
                    )
                    return self._handle_failure(
                        exc,
                        lease_generation=lease_generation,
                        is_transient=not isinstance(exc, ValueError),
                    )

            collector.record_checkpoint_advance()
            if dead_letters:
                collector.record_events_quarantined(len(dead_letters))

            return IngestionBatchResult(
                stream_id=self.stream_id,
                status="QUARANTINED",
                events_read=len(hits),
                events_processed=0,
                dead_letters_count=len(dead_letters),
                checkpoint_timestamp=latest_event_ts,
                checkpoint_id=latest_event_id,
            )

        # 7. Process valid events through anomaly detection and workflow (with defer_persistence=True)
        persisted_incident_result: Any = None
        confirmed_incident_obj: Any = None
        incident_dto: IncidentCreate | None = None
        expected_batch_seq: int | None = None
        active_sf: Any = self._session_factory
        commit_succeeded = False
        commit_attempted = False
        try:
            # Pre-screen for anomalies before invoking LLM workflow
            analyzed_state: AgentState = cast(
                AgentState, analyze_logs_node({"raw_logs": valid_records})
            )
            state = detect_anomalies_node(analyzed_state)

            workflow_result: dict[str, Any] = {}
            if state.get("anomalies") or self._workflow_invoker is not None:
                # Renew lease before long-running workflow/inference execution
                with UnitOfWork(self._session_factory) as uow:
                    assert uow.checkpoints is not None
                    renewed = uow.checkpoints.renew_lease(
                        stream_id=self.stream_id,
                        worker_id=self.worker_id,
                        lease_generation=lease_generation,
                        lease_seconds=self.lease_duration_seconds,
                    )
                    uow.commit()
                if not renewed:
                    logger.warning(
                        "Worker '%s' lost lease for stream '%s' (generation %d) prior to workflow execution.",
                        self.worker_id,
                        self.stream_id,
                        lease_generation,
                    )
                    return IngestionBatchResult(
                        stream_id=self.stream_id,
                        status="LEASE_LOST",
                        events_read=len(hits),
                        events_processed=0,
                        checkpoint_timestamp=watermark_ts,
                        checkpoint_id=watermark_id,
                    )

                logger.warning(
                    "Executing workflow for stream '%s' (anomalies=%d, custom_invoker=%s)...",
                    self.stream_id,
                    len(state.get("anomalies", [])),
                    self._workflow_invoker is not None,
                )
                t_wf0 = time.perf_counter()
                try:
                    workflow_result = self._invoke_workflow(
                        valid_records, defer_persistence=True
                    )
                    wf_dur = time.perf_counter() - t_wf0
                    collector.record_workflow_execution("success", wf_dur)
                except Exception:
                    wf_dur = time.perf_counter() - t_wf0
                    collector.record_workflow_execution("failed", wf_dur)
                    raise

                rule_matches = workflow_result.get("rule_matches") or []
                if isinstance(rule_matches, (list, tuple)):
                    for rm in rule_matches:
                        r_id = (
                            rm.get("rule_id")
                            if isinstance(rm, dict)
                            else getattr(rm, "rule_id", None)
                        )
                        if r_id:
                            collector.record_detection_rule_fired(str(r_id))
            else:
                logger.info(
                    "Processed %d events from stream '%s'; 0 statistical anomalies.",
                    len(valid_records),
                    self.stream_id,
                )

            incident_dto = workflow_result.get("incident_dto")
            contributing_ips = workflow_result.get("contributing_ips")
            contributing_users = workflow_result.get("contributing_users")

            # 8. Single atomic PostgreSQL transaction:
            # Canonical lock ordering: verify & lock checkpoint row FIRST, then persist incident
            # lifecycle, dead-letter events, advance checkpoint, and release lease.
            # If ANY operation fails or StaleLeaseError fires, the entire transaction rolls back.
            with UnitOfWork(self._session_factory) as uow:
                active_sf = uow.session_factory
                assert uow.checkpoints is not None
                _, _, remaining_budget = uow.checkpoints.verify_write_lease(
                    stream_id=self.stream_id,
                    worker_id=self.worker_id,
                    lease_generation=lease_generation,
                    min_commit_headroom_seconds=min(2.0, self.lease_duration_seconds / 4.0),
                )
                deadline = time.monotonic() + remaining_budget

                if incident_dto is not None:
                    uow.checkpoints.tighten_statement_timeout(deadline - time.monotonic())
                    persisted_incident_result = uow.persist_incident_lifecycle(
                        incident_dto,
                        source_ips=contributing_ips,
                        user_identifiers=contributing_users,
                    )

                if dead_letters:
                    uow.checkpoints.tighten_statement_timeout(deadline - time.monotonic())
                    uow.checkpoints.quarantine_events(self.stream_id, dead_letters)

                uow.checkpoints.tighten_statement_timeout(deadline - time.monotonic())
                advanced_cp = uow.checkpoints.advance_checkpoint(
                    stream_id=self.stream_id,
                    new_timestamp=latest_event_ts,
                    last_id=latest_event_id,
                    processed_count=len(valid_records),
                    worker_id=self.worker_id,
                    lease_generation=lease_generation,
                    lease_seconds=self.lease_duration_seconds,
                )
                expected_batch_seq = int(advanced_cp.batch_sequence)
                released = uow.checkpoints.release_lease(
                    self.stream_id, self.worker_id, lease_generation
                )
                if not released:
                    raise FencedLeaseError(
                        f"Worker '{self.worker_id}' (gen={lease_generation}) could not release "
                        f"lease for stream '{self.stream_id}' prior to commit."
                    )

                # Register transaction-bound metrics to execute strictly post-commit
                processed_len = len(valid_records)
                uow.add_post_commit_action(
                    lambda: collector.record_events_processed(processed_len)
                )
                uow.add_post_commit_action(
                    lambda: collector.record_checkpoint_advance()
                )
                if dead_letters:
                    dl_len = len(dead_letters)
                    uow.add_post_commit_action(
                        lambda: collector.record_events_quarantined(dl_len)
                    )

                commit_attempted = True
                uow.commit()
                commit_succeeded = True

        except StaleLeaseError as exc:
            logger.warning(
                "Worker '%s' (gen=%d) lost lease for stream '%s' prior to commit: %s",
                self.worker_id,
                lease_generation,
                self.stream_id,
                sanitize_exception_message(exc),
            )
            return IngestionBatchResult(
                stream_id=self.stream_id,
                status="LEASE_LOST",
                events_read=len(hits),
                events_processed=0,
                checkpoint_timestamp=watermark_ts,
                checkpoint_id=watermark_id,
            )
        except Exception as exc:
            if commit_attempted and not commit_succeeded and isinstance(
                exc, (OperationalError, InterfaceError, TimeoutError, OSError)
            ):
                reconcile_status, reconciled_inc = self._reconcile_uncertain_commit(
                    expected_batch_sequence=expected_batch_seq,
                    expected_watermark_ts=latest_event_ts,
                    expected_watermark_id=latest_event_id,
                    expected_idempotency_key=(
                        incident_dto.idempotency_key if incident_dto is not None else None
                    ),
                )
                if reconcile_status == "OUTCOME_OBSERVED":
                    commit_succeeded = True
                    confirmed_incident_obj = reconciled_inc
                    logger.warning(
                        "Uncertain commit acknowledgment for stream '%s' reconciled as "
                        "OUTCOME_OBSERVED (durable outcome verified in authoritative DB state; "
                        "original worker transaction authorship is not claimed).",
                        self.stream_id,
                    )
                elif reconcile_status in ("STREAM_ADVANCED", "UNKNOWN"):
                    safe_err = sanitize_exception_message(exc)
                    logger.error(
                        "Commit acknowledgment for stream '%s' is %s [%s]: %s",
                        self.stream_id,
                        reconcile_status,
                        type(exc).__name__,
                        safe_err,
                    )
                    return IngestionBatchResult(
                        stream_id=self.stream_id,
                        status="COMMIT_UNCERTAIN",
                        events_read=len(hits),
                        events_processed=0,
                        error=safe_err,
                        checkpoint_timestamp=watermark_ts,
                        checkpoint_id=watermark_id,
                    )

            if not commit_succeeded:
                logger.error(
                    "Error processing batch for stream '%s'; watermark will NOT advance (%s): %s",
                    self.stream_id,
                    type(exc).__name__,
                    sanitize_exception_message(exc),
                )
                return self._handle_failure(
                    exc, lease_generation=lease_generation, is_transient=True
                )

        # 9. POST-COMMIT ONLY: artifact publication failures NEVER affect ingestion outcome
        #    or record checkpoint failure (P10-EXIT-03 & P10-EXIT-12).
        #    Only publish from an authoritative persisted IncidentModel (never unconfirmed local DTO).
        artifact_statuses: dict[str, str] | None = None
        if incident_dto is not None:
            persisted_inc = confirmed_incident_obj or getattr(
                persisted_incident_result, "incident", None
            )
            if persisted_inc is not None and isinstance(
                getattr(persisted_inc, "incident_id", None), str
            ):
                try:
                    report_content = build_report_content_from_incident(persisted_inc)
                    mitigation_plan = list(persisted_inc.mitigation_plan or [])
                    content_version = int(
                        getattr(persisted_inc, "report_content_version", 1) or 1
                    )
                    artifact_statuses = save_report_artifacts(
                        report_content,
                        mitigation_plan,
                        content_version=content_version,
                        session_factory=active_sf,
                    )
                except Exception as exc:
                    logger.error(
                        "Post-commit report artifact publication failed for stream '%s' "
                        "(ingestion commit already succeeded) [%s]: %s",
                        self.stream_id,
                        type(exc).__name__,
                        sanitize_exception_message(exc),
                    )
                    artifact_statuses = {"json": "FAILED", "pdf": "FAILED"}
            else:
                logger.warning(
                    "Skipping post-commit report publication for stream '%s': "
                    "no authoritative persisted incident available.",
                    self.stream_id,
                )
                artifact_statuses = {"json": "DEFERRED_UNCONFIRMED", "pdf": "DEFERRED_UNCONFIRMED"}

        return IngestionBatchResult(
            stream_id=self.stream_id,
            status="SUCCESS",
            events_read=len(hits),
            events_processed=len(valid_records),
            dead_letters_count=len(dead_letters),
            checkpoint_timestamp=latest_event_ts,
            checkpoint_id=latest_event_id,
            artifact_status=artifact_statuses,
        )

    def _reconcile_uncertain_commit(
        self,
        *,
        expected_batch_sequence: int | None,
        expected_watermark_ts: datetime,
        expected_watermark_id: str | None,
        expected_idempotency_key: str | None = None,
    ) -> tuple[str, Any]:
        """Queries authoritative DB state after an uncertain commit acknowledgment.

        Returns `(status, persisted_incident_or_none)` where `status` is one of:
        - `"OUTCOME_OBSERVED"`: authoritative DB state reflects the expected durable checkpoint
          outcome (and matching incident row when expected). This confirms the durable outcome
          for safe replay handling, but does **not** prove that this worker's specific uncertain
          transaction committed (another worker may have committed the same batch).
        - `"STREAM_ADVANCED"`: checkpoint moved strictly beyond this batch's expected sequence
          or watermark, proving stream progress by another commit but NOT confirming this batch's
          expected outcome or this worker's transaction authorship.
        - `"NOT_COMMITTED"`: checkpoint remains strictly behind the expected batch sequence/watermark
          and no matching incident was persisted.
        - `"UNKNOWN"`: reconciliation query itself failed or returned ambiguous state.
        """
        try:
            with UnitOfWork(self._session_factory) as uow:
                assert uow.checkpoints is not None
                cp = uow.checkpoints.get(self.stream_id)
                if cp is None:
                    return "NOT_COMMITTED", None

                matched_inc: Any = None
                if expected_idempotency_key is not None and uow.incidents is not None:
                    matched_inc = uow.incidents.get_by_idempotency_key(expected_idempotency_key)

                cp_ts = normalize_cursor_timestamp(cp.last_processed_timestamp)
                exp_ts = normalize_cursor_timestamp(expected_watermark_ts)
                cp_seq = int(cp.batch_sequence)

                exact_seq = (
                    expected_batch_sequence is not None and cp_seq == expected_batch_sequence
                )
                exact_wm = cp_ts == exp_ts and cp.last_processed_id == expected_watermark_id

                # Exact durable outcome match on checkpoint (and incident if one was expected).
                # Does NOT prove authorship by this specific worker's uncertain transaction.
                if exact_seq and exact_wm:
                    if expected_idempotency_key is not None and matched_inc is None:
                        return "STREAM_ADVANCED", None
                    if matched_inc is not None and uow._session is not None:
                        uow._session.expunge(matched_inc)
                    return "OUTCOME_OBSERVED", matched_inc

                # Stream has progressed past this batch (possibly another worker's commit)
                seq_advanced = (
                    expected_batch_sequence is not None and cp_seq > expected_batch_sequence
                )
                wm_advanced = cp_ts > exp_ts or (
                    cp_ts == exp_ts
                    and expected_watermark_id is not None
                    and cp.last_processed_id is not None
                    and cp.last_processed_id > expected_watermark_id
                )
                if seq_advanced or wm_advanced:
                    if expected_idempotency_key is not None and matched_inc is not None:
                        if uow._session is not None:
                            uow._session.expunge(matched_inc)
                        return "OUTCOME_OBSERVED", matched_inc
                    return "STREAM_ADVANCED", None

                if expected_idempotency_key is not None and matched_inc is not None:
                    if uow._session is not None:
                        uow._session.expunge(matched_inc)
                    return "UNKNOWN", matched_inc
                return "NOT_COMMITTED", None
        except Exception as exc:
            logger.warning(
                "Authoritative commit reconciliation query failed for stream '%s' [%s]: %s",
                self.stream_id,
                type(exc).__name__,
                sanitize_exception_message(exc),
            )
            return "UNKNOWN", None

    def _handle_failure(
        self,
        exc: Exception,
        lease_generation: int,
        is_transient: bool,
    ) -> IngestionBatchResult:
        safe_error = _sanitize_string(str(exc))
        try:
            with UnitOfWork(self._session_factory) as uow:
                assert uow.checkpoints is not None
                cp = uow.checkpoints.record_failure(
                    stream_id=self.stream_id,
                    error=safe_error,
                    worker_id=self.worker_id,
                    lease_generation=lease_generation,
                    max_retries=self.max_consecutive_failures,
                    backoff_initial_seconds=self.backoff_initial_seconds,
                    backoff_factor=self.backoff_factor,
                    backoff_max_seconds=self.backoff_max_seconds,
                    is_transient=is_transient,
                )
                uow.commit()
                status_code = "TRANSIENT_FAILURE" if cp.status == "RETRYING" else "PERMANENT_FAILURE"
                retry_count = cp.retry_count
                last_ts = cp.last_processed_timestamp
                last_id = cp.last_processed_id
        except StaleLeaseError:
            logger.warning(
                "Worker '%s' with generation %d is stale; cannot record failure for stream '%s'",
                self.worker_id,
                lease_generation,
                self.stream_id,
            )
            status_code = "LEASE_LOST"
            retry_count = 0
            last_ts = None
            last_id = None

        return IngestionBatchResult(
            stream_id=self.stream_id,
            status=status_code,
            events_read=0,
            events_processed=0,
            error=safe_error,
            retry_count=retry_count,
            checkpoint_timestamp=last_ts,
            checkpoint_id=last_id,
        )

    def run_poll_cycle(self) -> IngestionBatchResult:
        """Top-level invocation designed for standalone runners and BackgroundScheduler jobs."""
        self._last_poll_cycle = datetime.now(UTC)
        try:
            res = self.poll_and_process_batch()
            if res.status in ("SUCCESS", "IDLE"):
                self._last_successful_cycle = datetime.now(UTC)
                self._last_error = None
            elif "FAILURE" in res.status:
                self._last_failed_cycle = datetime.now(UTC)
                self._last_error = res.error
            if res.status not in ("IDLE", "LEASE_NOT_ACQUIRED"):
                logger.info(
                    "Ingestion cycle completed for '%s': status=%s, processed=%d, dead_letters=%d",
                    self.stream_id,
                    res.status,
                    res.events_processed,
                    res.dead_letters_count,
                )
            return res
        except Exception as exc:
            safe_err = sanitize_exception_message(exc)
            self._last_failed_cycle = datetime.now(UTC)
            self._last_error = safe_err
            logger.error(
                "Unhandled exception in ingestion worker cycle [%s]: %s",
                type(exc).__name__,
                safe_err,
            )
            return IngestionBatchResult(
                stream_id=self.stream_id,
                status="PERMANENT_FAILURE",
                events_read=0,
                events_processed=0,
                error=safe_err,
            )
