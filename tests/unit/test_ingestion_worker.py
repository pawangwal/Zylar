from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from agents.report_agent import generate_report_node
from elasticsearch.exceptions import ConnectionError as ESConnectionError

from zylar.core.settings import Settings
from zylar.ingestion.engine import CheckpointedIngestionWorker
from zylar.persistence.dtos import IncidentCreate
from zylar.persistence.exceptions import StaleLeaseError
from zylar.persistence.models import IngestionCheckpointModel


@pytest.fixture
def mock_uow_ctx():
    """Mocks UnitOfWork context manager and checkpoint repository."""
    with patch("zylar.ingestion.engine.UnitOfWork") as mock_uow_cls:
        mock_uow = MagicMock()
        mock_uow.checkpoints.verify_write_lease.return_value = (
            MagicMock(),
            datetime.now(UTC),
            30.0,
        )
        mock_uow.checkpoints.release_lease.return_value = True
        mock_uow_cls.return_value.__enter__.return_value = mock_uow
        yield mock_uow


def test_worker_lease_not_acquired(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (False, 0)
    mock_es = MagicMock()

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "LEASE_NOT_ACQUIRED"
    assert result.events_read == 0
    mock_es.search.assert_not_called()


def test_worker_lease_not_acquired_causes_zero_es_calls(mock_uow_ctx):
    # Even with non-zero generation (e.g. held by another worker), (False, 5) must prevent ES calls
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (False, 5)
    mock_es = MagicMock()

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "LEASE_NOT_ACQUIRED"
    assert result.events_read == 0
    mock_es.search.assert_not_called()


def test_worker_idle_no_hits(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    now = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=now,
        last_processed_id="doc-100",
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {"hits": {"hits": []}}

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "IDLE"
    assert result.events_read == 0
    mock_uow_ctx.checkpoints.release_lease.assert_called_once_with("test-stream", "test-worker", 1)
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()


def test_worker_search_after_pagination(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 2)
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id="doc-previous-last",
        lease_generation=2,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {"hits": {"hits": []}}

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    worker.poll_and_process_batch()
    mock_es.search.assert_called_once()
    _, kwargs = mock_es.search.call_args
    body = kwargs.get("body", {})

    # Compound sort and search_after cursor check
    assert body.get("sort") == [
        {"timestamp": {"order": "asc"}},
        {"event_id.keyword": {"order": "asc", "unmapped_type": "keyword"}},
    ]
    assert body.get("search_after") == [watermark_time.isoformat(), "doc-previous-last"]


def test_worker_tie_breaker_skips_processed_events(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id="doc-002",
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-001",
                    "_source": {"timestamp": (watermark_time - timedelta(seconds=1)).isoformat()},
                },
                {
                    "_id": "doc-002",
                    "_source": {"timestamp": watermark_time.isoformat()},
                },
                {
                    "_id": "doc-003",
                    "_source": {
                        "timestamp": watermark_time.isoformat(),
                        "event_type": "ssh_login",
                        "source_ip": "10.0.0.1",
                    },
                },
            ]
        }
    }

    mock_invoker = MagicMock(return_value={"incident_id": "INC-123"})
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.events_read == 3
    assert result.events_processed == 1
    assert result.checkpoint_id == "doc-003"
    assert result.checkpoint_timestamp == watermark_time

    mock_uow_ctx.checkpoints.advance_checkpoint.assert_called_once_with(
        stream_id="test-stream",
        new_timestamp=watermark_time,
        last_id="doc-003",
        processed_count=1,
        worker_id="test-worker",
        lease_generation=1,
        lease_seconds=60,
    )
    mock_uow_ctx.checkpoints.release_lease.assert_called_once_with("test-stream", "test-worker", 1)


def test_worker_quarantines_poison_events(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id=None,
        lease_generation=1,
    )

    valid_time = watermark_time + timedelta(seconds=10)
    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-poison-1",
                    "_source": {"timestamp": "NOT_A_VALID_ISO_TIMESTAMP"},
                    "sort": [int(watermark_time.timestamp() * 1000), "doc-poison-1"],
                },
                {
                    "_id": "doc-valid-1",
                    "_source": {
                        "timestamp": valid_time.isoformat(),
                        "source": "suricata",
                        "source_ip": "192.168.1.100",
                    },
                    "sort": [int(valid_time.timestamp() * 1000), "doc-valid-1"],
                },
            ]
        }
    }

    mock_invoker = MagicMock(return_value={})
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.events_read == 2
    assert result.events_processed == 1
    assert result.dead_letters_count == 1
    assert result.checkpoint_id == "doc-valid-1"

    # Dead letters quarantined
    mock_uow_ctx.checkpoints.quarantine_events.assert_called_once()
    # Checkpoint advanced with generation token
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_called_once_with(
        stream_id="test-stream",
        new_timestamp=valid_time,
        last_id="doc-valid-1",
        processed_count=1,
        worker_id="test-worker",
        lease_generation=1,
        lease_seconds=60,
    )
    mock_uow_ctx.checkpoints.release_lease.assert_called_once_with("test-stream", "test-worker", 1)


def test_worker_poison_event_at_boundary_advances_cursor(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 3)
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id=None,
        lease_generation=3,
    )

    mock_es = MagicMock()
    # Only a poison event exists in this batch, carrying its authentic ES sort tuple
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-poison-boundary",
                    "_source": {"timestamp": "CORRUPT_TIMESTAMP", "data": "bad"},
                    "sort": [int(watermark_time.timestamp() * 1000), "doc-poison-boundary"],
                }
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "QUARANTINED"
    assert result.dead_letters_count == 1
    assert result.events_processed == 0
    # Cursor advances past poison ID to prevent infinite replay
    assert result.checkpoint_id == "doc-poison-boundary"

    mock_uow_ctx.checkpoints.quarantine_events.assert_called_once()
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_called_once_with(
        stream_id="test-stream",
        new_timestamp=watermark_time,
        last_id="doc-poison-boundary",
        processed_count=0,
        worker_id="test-worker",
        lease_generation=3,
        lease_seconds=60,
    )
    mock_uow_ctx.checkpoints.release_lease.assert_called_once_with("test-stream", "test-worker", 3)


def test_worker_atomic_transaction_persists_incident_and_checkpoint(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id=None,
        lease_generation=1,
    )

    valid_time = watermark_time + timedelta(seconds=10)
    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-incident-1",
                    "_source": {
                        "timestamp": valid_time.isoformat(),
                        "event_type": "brute_force",
                        "source_ip": "10.0.0.5",
                        "username": "admin",
                    },
                }
            ]
        }
    }

    sample_dto = IncidentCreate(
        incident_id="ZYLAR-INC-12345",
        idempotency_key="batch:brute_force:12345",
        timestamp=valid_time,
        attack_classification="Brute Force",
        risk_score=80,
        risk_category="High",
        mitigation_plan=["Block IP 10.0.0.5"],
        threat_intel={},
        anomalous_events_count=1,
        status="NEW",
        event_refs=[],
        actor="zylar-pipeline",
        correlation_id="corr-123",
    )

    mock_invoker = MagicMock(
        return_value={
            "incident_dto": sample_dto,
            "contributing_ips": ["10.0.0.5"],
            "contributing_users": ["admin"],
            "report_content": {"incident_id": "ZYLAR-INC-12345"},
        }
    )

    from types import SimpleNamespace

    mock_uow_ctx.persist_incident_lifecycle.return_value = SimpleNamespace(
        created=True,
        idempotency_key=sample_dto.idempotency_key,
        incident=SimpleNamespace(
            incident_id=sample_dto.incident_id,
            idempotency_key=sample_dto.idempotency_key,
            timestamp=sample_dto.timestamp,
            attack_classification=sample_dto.attack_classification,
            risk_category=sample_dto.risk_category,
            risk_score=sample_dto.risk_score,
            threat_intel=sample_dto.threat_intel,
            mitigation_plan=sample_dto.mitigation_plan,
            anomalous_events_count=sample_dto.anomalous_events_count,
            report_content_version=1,
        ),
    )

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    with patch("zylar.ingestion.engine.save_report_artifacts") as mock_save_artifacts:
        result = worker.poll_and_process_batch()

    assert result.status == "SUCCESS"
    # Single UoW persists incident lifecycle AND advances checkpoint
    mock_uow_ctx.persist_incident_lifecycle.assert_called_once_with(
        sample_dto,
        source_ips=["10.0.0.5"],
        user_identifiers=["admin"],
    )
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_called_once_with(
        stream_id="test-stream",
        new_timestamp=valid_time,
        last_id="doc-incident-1",
        processed_count=1,
        worker_id="test-worker",
        lease_generation=1,
        lease_seconds=60,
    )
    mock_uow_ctx.checkpoints.release_lease.assert_called_once_with("test-stream", "test-worker", 1)
    mock_save_artifacts.assert_called_once()


def test_worker_transient_es_error_records_failure(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    now = datetime.now(UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=now,
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.side_effect = ESConnectionError("Connection to ES timed out")

    mock_uow_ctx.checkpoints.record_failure.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=now,
        retry_count=1,
        status="RETRYING",
    )

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "TRANSIENT_FAILURE"
    assert result.retry_count == 1
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()
    mock_uow_ctx.checkpoints.record_failure.assert_called_once_with(
        stream_id="test-stream",
        error="Connection error",
        worker_id="test-worker",
        lease_generation=1,
        max_retries=5,
        backoff_initial_seconds=2.0,
        backoff_factor=2.0,
        backoff_max_seconds=60.0,
        is_transient=True,
    )


def test_worker_stale_lease_failure_handling(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    now = datetime.now(UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=now,
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.side_effect = ESConnectionError("ES timeout")

    # Another worker already bumped generation, so record_failure raises StaleLeaseError
    mock_uow_ctx.checkpoints.record_failure.side_effect = StaleLeaseError("Stale generation")

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "LEASE_LOST"
    assert "Connection error" in (result.error or "")


def test_worker_workflow_exception_does_not_advance_checkpoint(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-crash",
                    "_source": {
                        "timestamp": (watermark_time + timedelta(seconds=5)).isoformat(),
                        "event_type": "anomalous_login",
                    },
                }
            ]
        }
    }

    def crashing_workflow(raw_logs, defer_persistence=True):
        raise RuntimeError("Workflow failed during graph execution")

    mock_uow_ctx.checkpoints.record_failure.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        retry_count=1,
        status="RETRYING",
    )

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=crashing_workflow,
    )

    with patch(
        "zylar.ingestion.engine.detect_anomalies_node",
        return_value={"anomalies": [{"src_ip": "1.1.1.1"}]},
    ):
        result = worker.poll_and_process_batch()

    assert result.status == "TRANSIENT_FAILURE"
    # Checkpoint must NOT advance on workflow failure
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()
    mock_uow_ctx.checkpoints.record_failure.assert_called_once()


def test_report_agent_deferred_mode_does_not_open_unit_of_work():
    """Verifies defer_persistence=True returns validated IncidentCreate without touching DB."""
    anomalous_event = {
        "event_id": "test-evt-001",
        "timestamp": "2026-10-28T12:00:00Z",
        "source": "suricata",
        "source_ip": "192.168.1.50",
        "user": "test_admin",
        "raw_event_hash": "b" * 64,
    }
    state = {
        "candidate_incident_id": "ZYLAR-INC-TEST-DEFER",
        "anomalies": [anomalous_event],
        "attack_classification": "Privilege Escalation",
        "risk_score": 90,
        "risk_category": "Critical",
        "mitigation_plan": ["Revoke admin tokens"],
        "threat_intel": {"reputation": "malicious"},
        "contributing_ips": ["192.168.1.50"],
        "contributing_users": ["test_admin"],
        "defer_persistence": True,
    }

    with patch("agents.report_agent.UnitOfWork") as mock_uow_cls:
        result = generate_report_node(state)  # type: ignore[arg-type]

        mock_uow_cls.assert_not_called()
        assert result["incident_id"].startswith("ZYLAR-INC-")
        assert result["incident_dto"] is not None
        assert isinstance(result["incident_dto"], IncidentCreate)
        assert result["incident_dto"].incident_id == result["incident_id"]
        assert result["incident_dto"].risk_category == "Critical"
        assert "192.168.1.50" in result["contributing_ips"]
        assert "test_admin" in result["contributing_users"]


def test_report_agent_legacy_caller_persists_immediately():
    """Verifies default defer_persistence=False continues to persist via UnitOfWork."""
    anomalous_event = {
        "event_id": "test-evt-002",
        "timestamp": "2026-10-28T12:00:00Z",
        "source": "suricata",
        "source_ip": "192.168.1.51",
        "user": "test_user",
        "raw_event_hash": "c" * 64,
    }
    state = {
        "candidate_incident_id": "ZYLAR-INC-TEST-LEGACY",
        "anomalies": [anomalous_event],
        "attack_classification": "Lateral Movement",
        "risk_score": 70,
        "risk_category": "High",
        "mitigation_plan": ["Isolate host"],
        "threat_intel": {},
        "defer_persistence": False,
    }

    mock_lifecycle_result = MagicMock()
    mock_lifecycle_result.incident.incident_id = "ZYLAR-INC-SAVED-123"
    mock_lifecycle_result.incident.timestamp = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
    mock_lifecycle_result.incident.attack_classification = "Lateral Movement"
    mock_lifecycle_result.incident.risk_category = "High"
    mock_lifecycle_result.incident.risk_score = 70
    mock_lifecycle_result.incident.threat_intel = {}
    mock_lifecycle_result.incident.mitigation_plan = ["Isolate host"]
    mock_lifecycle_result.incident.anomalous_events_count = 1
    mock_lifecycle_result.created = True

    with patch("agents.report_agent.UnitOfWork") as mock_uow_cls:
        mock_uow = MagicMock()
        mock_uow.persist_incident_lifecycle.return_value = mock_lifecycle_result
        mock_uow_cls.return_value.__enter__.return_value = mock_uow

        with patch("agents.report_agent.save_report_artifacts"):
            result = generate_report_node(state)  # type: ignore[arg-type]

        mock_uow_cls.assert_called_once()
        mock_uow.persist_incident_lifecycle.assert_called_once()
        assert result["incident_id"] == "ZYLAR-INC-SAVED-123"
        assert "incident_dto" not in result


def test_worker_rejects_non_positive_lease_duration_or_batch_size():
    with pytest.raises(ValueError, match="lease_duration_seconds must be positive"):
        CheckpointedIngestionWorker(lease_duration_seconds=0)

    with pytest.raises(ValueError, match="lease_duration_seconds must be positive"):
        CheckpointedIngestionWorker(lease_duration_seconds=-10)

    with pytest.raises(ValueError, match="batch_size must be positive"):
        CheckpointedIngestionWorker(batch_size=0)


def test_worker_cursor_uses_hit_sort_values_when_available(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id="doc-000",
        lease_generation=1,
    )

    mock_es = MagicMock()
    # Hit returns authoritative sort values from Elasticsearch
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "elastic-doc-id-99",
                    "_source": {
                        "timestamp": (watermark_time + timedelta(seconds=1)).isoformat(),
                        "event_type": "ssh_login",
                        "source_ip": "10.0.0.1",
                    },
                    "sort": [1793198401000, "es-authoritative-tiebreaker-token"],
                }
            ]
        }
    }

    mock_invoker = MagicMock(return_value={"incident_id": "INC-SORT-TEST"})
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.checkpoint_id == "es-authoritative-tiebreaker-token"
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_called_once()
    _, kwargs = mock_uow_ctx.checkpoints.advance_checkpoint.call_args
    assert kwargs.get("last_id") == "es-authoritative-tiebreaker-token"


def test_worker_lease_lost_prior_to_workflow_aborts_safely(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    # Simulate lease lost/expired during initial steps
    mock_uow_ctx.checkpoints.renew_lease.return_value = False
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id=None,
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-1",
                    "_source": {
                        "event_id": "evt-1",
                        "timestamp": (watermark_time + timedelta(seconds=1)).isoformat(),
                        "event_type": "ssh_login",
                        "source_ip": "10.0.0.1",
                    },
                }
            ]
        }
    }

    mock_invoker = MagicMock()
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "LEASE_LOST"
    mock_invoker.assert_not_called()
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()


def test_worker_poison_matrix_valid_then_malformed_same_timestamp(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id=None,
        lease_generation=1,
    )

    event_time = watermark_time + timedelta(seconds=5)
    ts = event_time.isoformat()
    ts_ms = int(event_time.timestamp() * 1000)
    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-valid",
                    "_source": {
                        "event_id": "evt-01-valid",
                        "timestamp": ts,
                        "event_type": "ssh_login",
                        "source_ip": "10.0.0.1",
                    },
                    "sort": [ts_ms, "evt-01-valid"],
                },
                {
                    "_id": "doc-poison",
                    "_source": {
                        "event_id": "evt-02-poison",
                        "timestamp": "MALFORMED_TIMESTAMP",
                    },
                    "sort": [ts_ms, "evt-02-poison"],
                },
            ]
        }
    }

    mock_invoker = MagicMock(return_value={"incident_id": "INC-TEST"})
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.events_processed == 1
    assert result.dead_letters_count == 1
    assert result.checkpoint_id == "evt-02-poison"


def test_worker_poison_matrix_malformed_then_valid_same_timestamp(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id=None,
        lease_generation=1,
    )

    ts = watermark_time + timedelta(seconds=5)
    ts_ms = int(ts.timestamp() * 1000)
    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-poison",
                    "_source": {
                        "event_id": "evt-01-poison",
                        "timestamp": "INVALID_TIMESTAMP",
                    },
                    "sort": [ts_ms, "evt-01-poison"],
                },
                {
                    "_id": "doc-valid",
                    "_source": {
                        "event_id": "evt-02-valid",
                        "timestamp": ts.isoformat(),
                        "event_type": "ssh_login",
                        "source_ip": "10.0.0.1",
                    },
                    "sort": [ts_ms, "evt-02-valid"],
                },
            ]
        }
    }

    mock_invoker = MagicMock(return_value={"incident_id": "INC-TEST"})
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.events_processed == 1
    assert result.dead_letters_count == 1
    assert result.checkpoint_id == "evt-02-valid"


def test_worker_poison_matrix_missing_event_id_with_distinct_doc_id(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    watermark_time = datetime(2026, 10, 28, 12, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark_time,
        last_processed_id=None,
        lease_generation=1,
    )

    ts = (watermark_time + timedelta(seconds=5)).isoformat()
    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "es-doc-distinct-12345",
                    "_source": {
                        # No event_id in _source
                        "timestamp": ts,
                        "event_type": "ssh_login",
                        "source_ip": "10.0.0.2",
                    },
                }
            ]
        }
    }

    mock_invoker = MagicMock(return_value={"incident_id": "INC-TEST"})
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.checkpoint_id == "es-doc-distinct-12345"


def test_worker_default_es_client_uses_settings_kwargs():
    settings = Settings(
        elasticsearch_url="http://127.0.0.1:9200",
        elasticsearch_username="test_user",
        elasticsearch_password="test_password",
    )
    with patch("zylar.ingestion.engine.Elasticsearch") as mock_es_cls:
        worker = CheckpointedIngestionWorker(settings=settings)
        client = worker._get_es_client()
        mock_es_cls.assert_called_once_with(**settings.elasticsearch_client_kwargs)
        assert client == mock_es_cls.return_value


def test_normalize_cursor_timestamp_aligns_to_utc_milliseconds():
    from datetime import timezone

    from zylar.ingestion.engine import normalize_cursor_timestamp

    aware_utc = datetime(2026, 12, 21, 18, 10, 0, 123900, tzinfo=UTC)
    assert normalize_cursor_timestamp(aware_utc) == datetime(
        2026, 12, 21, 18, 10, 0, 123000, tzinfo=UTC
    )

    naive = datetime(2026, 12, 21, 18, 10, 0, 999999)
    assert normalize_cursor_timestamp(naive) == datetime(
        2026, 12, 21, 18, 10, 0, 999000, tzinfo=UTC
    )

    ist = timezone(timedelta(hours=5, minutes=30))
    non_utc = datetime(2026, 12, 21, 23, 40, 0, 456789, tzinfo=ist)
    assert normalize_cursor_timestamp(non_utc) == datetime(
        2026, 12, 21, 18, 10, 0, 456000, tzinfo=UTC
    )


def test_worker_normalizes_microsecond_checkpoint_across_query_and_comparison(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    # Legacy microsecond checkpoint: 18:10:00.123900, id="ev-a"
    micro_watermark = datetime(2026, 12, 21, 18, 10, 0, 123900, tzinfo=UTC)
    expected_ms_watermark = datetime(2026, 12, 21, 18, 10, 0, 123000, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=micro_watermark,
        last_processed_id="ev-a",
        lease_generation=1,
    )

    es_epoch_ms = int(expected_ms_watermark.timestamp() * 1000)
    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "es-doc-a",
                    "_source": {
                        "event_id": "ev-a",
                        "timestamp": "2026-12-21T18:10:00.123900Z",
                        "event_type": "authentication",
                        "source_ip": "198.51.100.10",
                    },
                    "sort": [es_epoch_ms, "ev-a"],
                },
                {
                    "_id": "es-doc-b",
                    "_source": {
                        "event_id": "ev-b",
                        "timestamp": "2026-12-21T18:10:00.123100Z",
                        "event_type": "authentication",
                        "source_ip": "198.51.100.10",
                    },
                    "sort": [es_epoch_ms, "ev-b"],
                },
            ]
        }
    }

    captured_batches: list[list[dict]] = []

    def _invoker(payload: dict) -> dict:
        captured_batches.append(payload["raw_logs"])
        return {}

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.events_processed == 1
    assert result.checkpoint_id == "ev-b"
    assert result.checkpoint_timestamp == expected_ms_watermark

    # Verify ES query used normalized millisecond cursor in both range and search_after
    _, kwargs = mock_es.search.call_args
    body = kwargs["body"]
    assert body["query"]["range"]["timestamp"]["gte"] == expected_ms_watermark.isoformat()
    assert body["search_after"] == [expected_ms_watermark.isoformat(), "ev-a"]

    # Verify original microsecond precision preserved in downstream payload
    assert len(captured_batches) == 1
    assert captured_batches[0][0]["event_id"] == "ev-b"
    assert captured_batches[0][0]["timestamp"] == "2026-12-21T18:10:00.123100Z"

    mock_uow_ctx.checkpoints.advance_checkpoint.assert_called_once_with(
        stream_id="test-stream",
        new_timestamp=expected_ms_watermark,
        last_id="ev-b",
        processed_count=1,
        worker_id="test-worker",
        lease_generation=1,
        lease_seconds=60,
    )


def test_worker_ignores_out_of_range_sort_sentinel_and_uses_normalized_source_ts(mock_uow_ctx):
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    watermark = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=watermark,
        last_processed_id=None,
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-sentinel",
                    "_source": {
                        "event_id": "ev-sentinel",
                        "timestamp": "2026-12-21T18:10:00.456789Z",
                        "event_type": "authentication",
                        "source_ip": "198.51.100.11",
                    },
                    "sort": [9223372036854775807, "ev-sentinel"],
                }
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=lambda payload: {},
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.checkpoint_timestamp == datetime(2026, 12, 21, 18, 10, 0, 456000, tzinfo=UTC)
    assert result.checkpoint_id == "ev-sentinel"


def test_worker_does_not_combine_valid_event_ts_with_unrelated_poison_id(mock_uow_ctx):
    """Poison hits with earlier sort timestamps and higher IDs must not corrupt later valid event cursors."""
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t_later = datetime(2026, 12, 21, 18, 10, 5, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id=None,
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-valid-later",
                    "_source": {
                        "event_id": "ev-01",
                        "timestamp": t_later.isoformat(),
                        "event_type": "authentication",
                        "source_ip": "198.51.100.12",
                    },
                    "sort": [int(t_later.timestamp() * 1000), "ev-01"],
                },
                {
                    "_id": "doc-poison-earlier",
                    "_source": {
                        "event_id": "ev-zz-poison",
                        "timestamp": "CORRUPT",
                    },
                    "sort": [int(t0.timestamp() * 1000), "ev-zz-poison"],
                },
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=lambda payload: {},
    )

    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.events_processed == 1
    assert result.dead_letters_count == 1
    assert result.checkpoint_timestamp == t_later
    assert result.checkpoint_id == "ev-01"


@pytest.mark.parametrize(
    "poison_hit",
    [
        {
            "_id": "doc-poison-no-sort",
            "_source": {"event_id": "ev-zz-poison", "timestamp": "CORRUPT"},
        },
        {
            "_id": "doc-poison-bad-sort-ts",
            "_source": {"event_id": "ev-zz-poison", "timestamp": "CORRUPT"},
            "sort": ["not-a-timestamp", "ev-zz-poison"],
        },
        {
            "_id": "doc-poison-missing-sort-id",
            "_source": {"event_id": "ev-zz-poison", "timestamp": "CORRUPT"},
            "sort": [1797876600000, None],
        },
        {
            "_id": "doc-poison-non-dict-no-sort",
            "_source": "unparseable",
        },
    ],
)
def test_worker_pure_poison_without_verified_sort_tuple_fails_safely_without_fabricating_cursor(
    mock_uow_ctx, poison_hit
):
    """Pure poison batches lacking a verified ES (sort_ts, sort_id) tuple must fail safely."""
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 2)
    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id="ev-00",
        lease_generation=2,
    )
    mock_uow_ctx.checkpoints.record_failure.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id="ev-00",
        status="RETRYING",
        retry_count=1,
        lease_generation=2,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {"hits": {"hits": [poison_hit]}}

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "TRANSIENT_FAILURE"
    assert result.checkpoint_timestamp == t0
    assert result.checkpoint_id == "ev-00"
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()
    mock_uow_ctx.checkpoints.record_failure.assert_called_once()
    assert mock_uow_ctx.checkpoints.record_failure.call_args.kwargs["is_transient"] is True


@pytest.mark.parametrize(
    "poison_hit",
    [
        {
            "_id": "doc-poison-no-sort",
            "_source": {"event_id": "ev-zz-poison", "timestamp": "CORRUPT"},
        },
        {
            "_id": "doc-poison-bad-sort-ts",
            "_source": {"event_id": "ev-zz-poison", "timestamp": "CORRUPT"},
            "sort": ["not-a-timestamp", "ev-zz-poison"],
        },
        {
            "_id": "doc-poison-missing-sort-id",
            "_source": {"event_id": "ev-zz-poison", "timestamp": "CORRUPT"},
            "sort": [1797876600000, None],
        },
        {
            "_id": "doc-poison-non-dict-no-sort",
            "_source": "unparseable",
        },
    ],
)
@pytest.mark.parametrize("poison_position", ["before", "after"])
def test_worker_mixed_batch_with_unverifiable_malformed_hit_preserves_checkpoint(
    mock_uow_ctx,
    poison_hit,
    poison_position,
):
    """Mixed batches containing any malformed hit without an authentic ES (sort_ts, sort_id) must fail safely."""
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t_valid = datetime(2026, 12, 21, 18, 10, 5, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id="ev-00",
        lease_generation=1,
    )
    mock_uow_ctx.checkpoints.record_failure.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id="ev-00",
        status="RETRYING",
        retry_count=1,
        lease_generation=1,
    )

    valid_hit = {
        "_id": "doc-valid-01",
        "_source": {
            "event_id": "ev-01-valid",
            "timestamp": t_valid.isoformat(),
            "event_type": "authentication",
            "source_ip": "198.51.100.12",
        },
        "sort": [int(t_valid.timestamp() * 1000), "ev-01-valid"],
    }
    hits = [poison_hit, valid_hit] if poison_position == "before" else [valid_hit, poison_hit]

    mock_es = MagicMock()
    mock_es.search.return_value = {"hits": {"hits": hits}}

    mock_invoker = MagicMock(return_value={})
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=mock_invoker,
    )

    result = worker.poll_and_process_batch()
    assert result.status == "TRANSIENT_FAILURE"
    assert result.checkpoint_timestamp == t0
    assert result.checkpoint_id == "ev-00"
    mock_invoker.assert_not_called()
    mock_uow_ctx.persist_incident_lifecycle.assert_not_called()
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()
    mock_uow_ctx.checkpoints.quarantine_events.assert_not_called()
    mock_uow_ctx.checkpoints.record_failure.assert_called_once()
    assert mock_uow_ctx.checkpoints.record_failure.call_args.kwargs["is_transient"] is True


def test_worker_mixed_batch_duplicate_or_empty_poison_id_preserves_checkpoint(mock_uow_ctx):
    """Mixed batch with empty or duplicate poison event_id must fail safely without unquarantined advance."""
    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 21, 18, 10, 5, 0, tzinfo=UTC)
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id="ev-00",
        lease_generation=1,
    )
    mock_uow_ctx.checkpoints.record_failure.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id="ev-00",
        status="RETRYING",
        retry_count=1,
        lease_generation=1,
    )

    # 1. Distinct ES _id values sharing raw _source.event_id MUST both quarantine and NOT stall batch (0006)
    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-p1",
                    "_source": {"event_id": "dup-poison", "timestamp": "BAD_1"},
                    "sort": [int(t1.timestamp() * 1000), "dup-poison-1"],
                },
                {
                    "_id": "doc-p2",
                    "_source": {"event_id": "dup-poison", "timestamp": "BAD_2"},
                    "sort": [int(t1.timestamp() * 1000), "dup-poison-2"],
                },
                {
                    "_id": "doc-v1",
                    "_source": {
                        "event_id": "ev-valid",
                        "timestamp": t1.isoformat(),
                        "source_ip": "10.0.0.1",
                    },
                    "sort": [int(t1.timestamp() * 1000), "ev-valid"],
                },
            ]
        }
    }
    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=MagicMock(return_value={}),
    )
    res_distinct = worker.poll_and_process_batch()
    assert res_distinct.status == "SUCCESS"
    assert res_distinct.dead_letters_count == 2
    assert res_distinct.events_processed == 1
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_called_once()
    mock_uow_ctx.checkpoints.advance_checkpoint.reset_mock()

    # 2. Duplicate quarantine source_doc_id (identical ES _id) MUST still fail closed
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-same",
                    "_source": {"event_id": "dup-poison-a", "timestamp": "BAD_1"},
                    "sort": [int(t1.timestamp() * 1000), "dup-poison-1"],
                },
                {
                    "_id": "doc-same",
                    "_source": {"event_id": "dup-poison-b", "timestamp": "BAD_2"},
                    "sort": [int(t1.timestamp() * 1000), "dup-poison-2"],
                },
            ]
        }
    }
    res_dup = worker.poll_and_process_batch()
    assert res_dup.status == "TRANSIENT_FAILURE"
    assert res_dup.checkpoint_timestamp == t0
    assert res_dup.checkpoint_id == "ev-00"
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()
    assert mock_uow_ctx.checkpoints.record_failure.call_args.kwargs["is_transient"] is True

    # 3. Missing ES _id uses deterministic hash:<sha256> source_doc_id fallback without stalling
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "",
                    "_source": {"timestamp": "BAD_EMPTY"},
                    "sort": [int(t1.timestamp() * 1000), "es-sort-id"],
                }
            ]
        }
    }
    res_hash = worker.poll_and_process_batch()
    assert res_hash.status == "QUARANTINED"
    assert res_hash.dead_letters_count == 1
    q_entries = mock_uow_ctx.checkpoints.quarantine_events.call_args.args[1]
    assert q_entries[0]["source_doc_id"].startswith("payload_hash:")


def test_authentic_sort_cursor_and_fallback_contract_matrix():
    """Verifies _extract_authentic_sort_cursor vs _extract_hit_cursor across missing, invalid, and mismatched ES sort fields."""
    from zylar.ingestion.engine import _extract_authentic_sort_cursor, _extract_hit_cursor

    t_src = datetime(2026, 12, 21, 18, 10, 0, 456789, tzinfo=UTC)
    t_sort = datetime(2026, 12, 21, 18, 10, 1, 123000, tzinfo=UTC)
    t_src_norm = datetime(2026, 12, 21, 18, 10, 0, 456000, tzinfo=UTC)

    # 1. Missing sort array -> authentic is None, hit cursor is reconstructed
    hit_no_sort = {"_id": "doc-1", "_source": {"event_id": "ev-1", "timestamp": t_src.isoformat()}}
    assert _extract_authentic_sort_cursor(hit_no_sort, event_id="ev-1") is None
    ts, cid, is_auth = _extract_hit_cursor(hit_no_sort, parsed_ts=t_src, default_id="ev-1")
    assert (ts, cid, is_auth) == (t_src_norm, "ev-1", False)

    # 2. Invalid sort[0] timestamp -> authentic is None, hit cursor reconstructs normalized _source ts
    hit_bad_ts = {"_id": "doc-2", "sort": ["bad-ts", "sort-2"]}
    assert _extract_authentic_sort_cursor(hit_bad_ts, event_id="ev-2") is None
    ts, cid, is_auth = _extract_hit_cursor(hit_bad_ts, parsed_ts=t_src, default_id="ev-2")
    assert (ts, cid, is_auth) == (t_src_norm, "sort-2", False)

    # 3. Missing sort[1] ID -> authentic is None, hit cursor reconstructs ID fallback
    hit_missing_id = {"_id": "doc-3", "sort": [int(t_sort.timestamp() * 1000), None]}
    assert _extract_authentic_sort_cursor(hit_missing_id, event_id="doc-3") is None
    ts, cid, is_auth = _extract_hit_cursor(hit_missing_id, parsed_ts=t_src, default_id="doc-3")
    assert (ts, cid, is_auth) == (t_sort, "doc-3", False)

    # 4. Source/sort ID mismatch & source/sort timestamp mismatch -> authentic ES tuple wins for pagination
    hit_mismatch = {"_id": "doc-4", "sort": [int(t_sort.timestamp() * 1000), "sort-4"]}
    assert _extract_authentic_sort_cursor(hit_mismatch, event_id="src-4") == (t_sort, "sort-4")
    ts, cid, is_auth = _extract_hit_cursor(hit_mismatch, parsed_ts=t_src, default_id="src-4")
    assert (ts, cid, is_auth) == (t_sort, "sort-4", True)


def test_worker_valid_source_sort_mismatch_preserves_source_data_and_paginates_by_sort(
    mock_uow_ctx,
):
    """Source/sort ID & timestamp mismatch uses authentic ES sort tuple for cursor while preserving _source fields."""
    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t_src = datetime(2026, 12, 21, 18, 10, 2, 789123, tzinfo=UTC)
    t_sort = datetime(2026, 12, 21, 18, 10, 3, 250000, tzinfo=UTC)
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id=None,
        lease_generation=1,
    )

    seen_records: list[dict] = []

    def _capture_invoker(payload: dict) -> dict:
        seen_records.extend(payload.get("raw_logs", []))
        return {}

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "es-doc-mismatch",
                    "_source": {
                        "event_id": "src-ev-id",
                        "timestamp": t_src.isoformat(),
                        "event_type": "authentication",
                        "source_ip": "198.51.100.44",
                    },
                    "sort": [int(t_sort.timestamp() * 1000), "sort-ev-id"],
                }
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=_capture_invoker,
    )
    result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.checkpoint_timestamp == t_sort
    assert result.checkpoint_id == "sort-ev-id"
    assert len(seen_records) == 1
    assert seen_records[0]["event_id"] == "src-ev-id"
    assert seen_records[0]["timestamp"] == t_src.isoformat()


def test_worker_valid_hit_without_sort_does_not_claim_authentic_es_sort(mock_uow_ctx, caplog):
    """Valid hit using reconstructed _source cursor must log reconstruction fallback rather than claiming authentic ES sort."""
    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t_valid = datetime(2026, 12, 21, 18, 10, 5, 123456, tzinfo=UTC)
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.renew_lease.return_value = True
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id=None,
        lease_generation=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-no-sort-valid",
                    "_source": {
                        "event_id": "ev-no-sort",
                        "timestamp": t_valid.isoformat(),
                        "event_type": "authentication",
                        "source_ip": "198.51.100.55",
                    },
                }
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        workflow_invoker=lambda payload: {},
    )
    with caplog.at_level("WARNING", logger="ZYLAR-IngestionEngine"):
        result = worker.poll_and_process_batch()
    assert result.status == "SUCCESS"
    assert result.checkpoint_timestamp == datetime(2026, 12, 21, 18, 10, 5, 123000, tzinfo=UTC)
    assert result.checkpoint_id == "ev-no-sort"
    assert any("reconstructed _source/_id fallback" in rec.message for rec in caplog.records)


def test_worker_pure_poison_commit_failure_routes_through_handle_failure(mock_uow_ctx):
    """DB/validation failure while committing a pure-poison batch must route through _handle_failure."""
    from zylar.core.metrics import get_metrics_collector

    collector = get_metrics_collector()
    collector.reset()

    t0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
    t_poison = t0 + timedelta(seconds=5)
    mock_uow_ctx.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow_ctx.checkpoints.get.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id=None,
        lease_generation=1,
    )
    mock_uow_ctx.checkpoints.quarantine_events.side_effect = ValueError(
        "Dead-letter payload exceeds 64 KiB limit"
    )
    mock_uow_ctx.checkpoints.record_failure.return_value = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id=None,
        status="RETRYING",
        retry_count=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-poison-oversized",
                    "_source": {"timestamp": "BAD_TS", "blob": "X" * 100},
                    "sort": [int(t_poison.timestamp() * 1000), "doc-poison-oversized"],
                }
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
    )
    result = worker.poll_and_process_batch()

    assert result.status == "TRANSIENT_FAILURE"
    assert result.retry_count == 1
    assert "64 KiB" in (result.error or "")
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()
    mock_uow_ctx.checkpoints.record_failure.assert_called_once()
    assert collector._checkpoint_advances == 0
    assert collector._events_quarantined == 0


def test_worker_unverifiable_cursor_retries_then_exhausts_to_permanent_failure(mock_uow_ctx):
    """Unverifiable cursor errors retry with backoff via CheckpointRepository and reach FAILED on exhaustion."""
    from zylar.persistence.repositories import CheckpointRepository

    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    cp_state = IngestionCheckpointModel(
        stream_id="test-stream",
        last_processed_timestamp=t0,
        last_processed_id=None,
        lease_owner="test-worker",
        lease_generation=1,
        lease_expires_at=datetime.now(UTC) + timedelta(seconds=60),
        status="PROCESSING",
        retry_count=0,
    )
    mock_session = MagicMock()
    mock_exec = MagicMock()
    mock_exec.scalar_one_or_none.return_value = cp_state
    mock_session.execute.return_value = mock_exec
    real_repo = CheckpointRepository(mock_session)

    def _acquire(**_kwargs):
        cp_state.lease_generation = (cp_state.lease_generation or 0) + 1
        cp_state.lease_owner = "test-worker"
        cp_state.lease_expires_at = datetime.now(UTC) + timedelta(seconds=60)
        cp_state.status = "PROCESSING"
        return True, cp_state.lease_generation

    mock_uow_ctx.checkpoints.acquire_lease.side_effect = _acquire
    mock_uow_ctx.checkpoints.get.side_effect = lambda _stream: cp_state
    mock_uow_ctx.checkpoints.record_failure.side_effect = real_repo.record_failure

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "es-doc-missing-eid",
                    "_source": {"timestamp": int(t0.timestamp() * 1000)},
                    "sort": [int(t0.timestamp() * 1000), None],
                }
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        stream_id="test-stream",
        worker_id="test-worker",
        es_client=mock_es,
        max_consecutive_failures=2,
    )

    r1 = worker.poll_and_process_batch()
    assert r1.status == "TRANSIENT_FAILURE"
    assert r1.retry_count == 1
    assert cp_state.status == "RETRYING"
    assert cp_state.next_retry_at is not None
    assert cp_state.last_processed_timestamp == t0
    assert cp_state.last_processed_id is None

    r2 = worker.poll_and_process_batch()
    assert r2.status == "PERMANENT_FAILURE"
    assert r2.retry_count == 2
    assert cp_state.status == "FAILED"
    assert cp_state.next_retry_at is None
    assert cp_state.last_processed_timestamp == t0
    assert cp_state.last_processed_id is None
    mock_uow_ctx.checkpoints.advance_checkpoint.assert_not_called()
    mock_uow_ctx.checkpoints.quarantine_events.assert_not_called()
