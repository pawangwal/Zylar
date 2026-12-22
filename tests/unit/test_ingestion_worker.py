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
                },
                {
                    "_id": "doc-valid-1",
                    "_source": {
                        "timestamp": valid_time.isoformat(),
                        "source": "suricata",
                        "source_ip": "192.168.1.100",
                    },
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
    # Only a poison event exists in this batch
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-poison-boundary",
                    "_source": {"timestamp": "CORRUPT_TIMESTAMP", "data": "bad"},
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
    assert result.status == "PERMANENT_FAILURE"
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

    ts = (watermark_time + timedelta(seconds=5)).isoformat()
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
                },
                {
                    "_id": "doc-valid",
                    "_source": {
                        "event_id": "evt-02-valid",
                        "timestamp": ts,
                        "event_type": "ssh_login",
                        "source_ip": "10.0.0.1",
                    },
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
    """Poison hits with earlier sort timestamps or missing sort must not corrupt valid event cursors."""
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
                {
                    "_id": "doc-poison-no-sort",
                    "_source": "unparseable-non-dict",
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
    assert result.dead_letters_count == 2
    assert result.checkpoint_timestamp == t_later
    assert result.checkpoint_id == "ev-01"


