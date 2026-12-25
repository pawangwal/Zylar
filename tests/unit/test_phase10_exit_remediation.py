"""Comprehensive unit/integration tests covering Phase 10 Final Remediation (P10-EXIT-01..14)."""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from agents import report_agent
from agents.report_agent import (
    build_report_content_from_incident,
    extract_or_compute_raw_hash,
    generate_report_node,
)
from scripts.drills import backup_and_restore_drill as dr_drill
from sqlalchemy import create_engine, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker

from zylar.core.llm_resilience import (
    CircuitBreaker,
    reset_llm_circuit_breaker,
    run_with_deadline,
)
from zylar.core.metrics import get_metrics_collector
from zylar.core.redaction import sanitize_exception_message, sanitize_text
from zylar.core.settings import Settings
from zylar.domain.events import (
    compute_legacy_phase9_idempotency_key,
    compute_legacy_phase9_raw_event_hash,
    compute_raw_event_hash,
)
from zylar.ingestion.engine import CheckpointedIngestionWorker, IngestionBatchResult
from zylar.ingestion.enrichment import (
    _persist_enrichment_failure,
    enrich_incident_post_commit,
)
from zylar.ingestion.runner import IngestionRunner
from zylar.persistence.dtos import EventRefData, IncidentCreate
from zylar.persistence.exceptions import FencedLeaseError, IdempotencyConflictError
from zylar.persistence.models import (
    IncidentEventRefModel,
    IncidentModel,
    ReportArtifactModel,
)
from zylar.persistence.repositories import IncidentRepository
from zylar.persistence.unit_of_work import UnitOfWork


@compiles(JSONB, "sqlite")
def _compile_jsonb(_element, _compiler, **_kw) -> str:
    return "JSON"


@compiles(PGUUID, "sqlite")
def _compile_uuid(_element, _compiler, **_kw) -> str:
    return "CHAR(36)"


def _make_full_sqlite_sf(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'p10_exit.db'}", future=True)
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE incidents (
                    id CHAR(36) PRIMARY KEY,
                    incident_id VARCHAR(64) NOT NULL UNIQUE,
                    idempotency_key VARCHAR(128) NOT NULL UNIQUE,
                    timestamp DATETIME NOT NULL,
                    attack_classification VARCHAR(64) NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_category VARCHAR(32) NOT NULL,
                    mitigation_plan JSON NOT NULL DEFAULT '[]',
                    threat_intel JSON NOT NULL DEFAULT '{}',
                    anomalous_events_count INTEGER NOT NULL DEFAULT 0,
                    status VARCHAR(32) NOT NULL DEFAULT 'NEW',
                    enrichment_status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
                    enrichment_attempts INTEGER NOT NULL DEFAULT 0,
                    enrichment_generation INTEGER NOT NULL DEFAULT 0,
                    enrichment_next_retry_at DATETIME,
                    enrichment_owner VARCHAR(128),
                    enrichment_lease_expires_at DATETIME,
                    enrichment_last_error VARCHAR(256),
                    report_content_version INTEGER NOT NULL DEFAULT 1,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE incident_event_refs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id CHAR(36) NOT NULL,
                    event_source VARCHAR(128) NOT NULL,
                    source_event_id VARCHAR(128) NOT NULL,
                    raw_event_hash VARCHAR(64) NOT NULL,
                    source_ip VARCHAR(45),
                    destination_port INTEGER,
                    user_identifier VARCHAR(128),
                    event_timestamp DATETIME NOT NULL,
                    UNIQUE (incident_id, event_source, source_event_id)
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE risk_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id CHAR(36) NOT NULL,
                    timestamp DATETIME NOT NULL,
                    risk_score INTEGER NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    actor VARCHAR(128) NOT NULL,
                    action VARCHAR(64) NOT NULL,
                    incident_id CHAR(36),
                    correlation_id VARCHAR(64) NOT NULL,
                    details JSON NOT NULL DEFAULT '{}'
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE ip_history (
                    ip_address VARCHAR(45) PRIMARY KEY,
                    offense_count INTEGER NOT NULL DEFAULT 0,
                    last_seen DATETIME NOT NULL,
                    last_risk_score INTEGER NOT NULL,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE user_history (
                    username VARCHAR(128) PRIMARY KEY,
                    offense_count INTEGER NOT NULL DEFAULT 0,
                    last_seen DATETIME NOT NULL,
                    last_risk_score INTEGER NOT NULL,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE worker_instances (
                    worker_instance_id VARCHAR(128) PRIMARY KEY,
                    worker_name VARCHAR(128) NOT NULL,
                    hostname VARCHAR(255) NOT NULL,
                    started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_heartbeat_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_successful_cycle_at DATETIME,
                    last_failed_cycle_at DATETIME,
                    status VARCHAR(32) NOT NULL DEFAULT 'STARTING',
                    last_error_code VARCHAR(64)
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE report_artifacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id VARCHAR(64) NOT NULL,
                    format VARCHAR(16) NOT NULL,
                    status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
                    current_version INTEGER NOT NULL DEFAULT 0,
                    artifact_relpath VARCHAR(256),
                    content_sha256 VARCHAR(64),
                    artifact_schema_version INTEGER NOT NULL DEFAULT 1,
                    error_code VARCHAR(64),
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (incident_id, format)
                )
                """
            )
        )
    return sessionmaker(bind=engine, expire_on_commit=False), engine


def test_runner_drains_enrichment_on_idle_and_regenerates_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P10-EXIT-01 + P10-EXIT-03: normal IngestionRunner drains pending enrichment even on IDLE."""
    reset_llm_circuit_breaker()
    get_metrics_collector().reset()
    sf, engine = _make_full_sqlite_sf(tmp_path)
    monkeypatch.setattr(report_agent, "REPORTS_DIR", tmp_path / "reports")
    try:
        inc_ids = []
        for idx in range(3):
            u = uuid.uuid4()
            iid = f"ZYLAR-INC-RUN{idx:04d}"
            inc_ids.append((u, iid))
            with sf() as s:
                s.add(
                    IncidentModel(
                        id=u,
                        incident_id=iid,
                        idempotency_key=f"inc:v1:{hashlib.sha256(iid.encode()).hexdigest()}",
                        timestamp=datetime.now(UTC) - timedelta(seconds=10 - idx),
                        attack_classification="Brute Force",
                        risk_score=65,
                        risk_category="Medium",
                        enrichment_status="PENDING",
                        enrichment_attempts=0,
                    )
                )
                s.commit()

        idle_worker = MagicMock(spec=CheckpointedIngestionWorker)
        idle_worker.run_poll_cycle.return_value = IngestionBatchResult(
            stream_id="elasticsearch-soc-events",
            status="IDLE",
            events_read=0,
            events_processed=0,
        )
        cfg = Settings(
            enrichment_enabled=True,
            enrichment_max_per_cycle=2,
            enrichment_cycle_budget_seconds=10.0,
        )
        runner = IngestionRunner(
            worker_name="runner-enr-test",
            session_factory=sf,
            ingestion_worker=idle_worker,
            settings=cfg,
        )

        with (
            patch(
                "zylar.ingestion.enrichment.extract_threat_intel_node",
                return_value={"threat_intel": {"summary": "enriched ok"}, "_llm_status": "ok"},
            ),
            patch(
                "zylar.ingestion.enrichment.generate_mitigation_node",
                return_value={"mitigation_plan": ["Rotate SSH keys"], "_llm_status": "ok"},
            ),
        ):
            res = runner.run_poll_cycle()

        assert res.status == "IDLE"
        with sf() as s:
            rows = s.execute(select(IncidentModel).order_by(IncidentModel.incident_id)).scalars().all()
            statuses = [r.enrichment_status for r in rows]
            # Bounded to max 2 per cycle — 3rd stays PENDING to avoid ingestion starvation!
            assert statuses.count("COMPLETE") == 2
            assert statuses.count("PENDING") == 1
            for r in rows[:2]:
                assert r.report_content_version == 2
                assert r.enrichment_generation == 1
            # Regenerated version-2 JSON report pointer committed in DB
            art = s.execute(
                select(ReportArtifactModel).where(
                    ReportArtifactModel.incident_id == "ZYLAR-INC-RUN0000",
                    ReportArtifactModel.format == "json",
                )
            ).scalar_one()
            assert art.status == "AVAILABLE"
            assert art.current_version == 2
            doc = json.loads((tmp_path / "reports" / art.artifact_relpath).read_text(encoding="utf-8"))
            assert doc["mitigation_plan"] == ["Rotate SSH keys"]
            assert doc["report_content_version"] == 2

        # Draining runner performs zero enrichment
        runner.request_drain()
        assert runner.run_enrichment_cycle() == []
    finally:
        engine.dispose()


def test_enrichment_fencing_same_owner_aba_and_reaper_persists_on_empty_queue(
    tmp_path: Path,
) -> None:
    """P10-EXIT-02: same-owner reclaim generation fence + reaper commits even with NONE_ELIGIBLE."""
    reset_llm_circuit_breaker()
    sf, engine = _make_full_sqlite_sf(tmp_path)
    try:
        inc_uuid = uuid.uuid4()
        with sf() as s:
            s.add(
                IncidentModel(
                    id=inc_uuid,
                    incident_id="ZYLAR-INC-ABA1",
                    idempotency_key="inc:v1:" + "1" * 64,
                    timestamp=datetime.now(UTC),
                    attack_classification="Port Scan",
                    risk_score=40,
                    risk_category="Medium",
                    enrichment_status="IN_PROGRESS",
                    enrichment_owner="same-worker",
                    enrichment_attempts=2,
                    enrichment_generation=2,
                    enrichment_lease_expires_at=datetime.now(UTC) + timedelta(seconds=30),
                )
            )
            s.commit()

        # Stale attempt from SAME owner with generation=1 MUST be fenced on failure writeback!
        outcome = _persist_enrichment_failure(
            sf,
            claimed_uuid=inc_uuid,
            claimed_inc_id="ZYLAR-INC-ABA1",
            owner_id="same-worker",
            claim_generation=1,
            claimed_attempts=1,
            max_attempts=3,
            safe_err="stale failure",
        )
        assert outcome == "FENCED"

        # Expire row at max attempts and call enrich_incident_post_commit with NO other eligible row
        with sf() as s:
            row = s.execute(select(IncidentModel).where(IncidentModel.id == inc_uuid)).scalar_one()
            row.enrichment_attempts = 3
            row.enrichment_lease_expires_at = datetime.now(UTC) - timedelta(seconds=5)
            s.commit()

        res = enrich_incident_post_commit(sf, "reaper-worker", max_attempts=3)
        assert res["status"] == "NONE_ELIGIBLE"
        assert res["reaped"] == 1

        # Terminal FAILED transition MUST have been committed (not rolled back!)
        with sf() as s:
            row = s.execute(select(IncidentModel).where(IncidentModel.id == inc_uuid)).scalar_one()
            assert row.enrichment_status == "FAILED"
            assert row.enrichment_owner is None
            assert row.enrichment_lease_expires_at is None
    finally:
        engine.dispose()


def test_enrichment_fallback_never_marks_complete_and_probe_token_prevents_stale_release(
    tmp_path: Path,
) -> None:
    """P10-EXIT-05: fallback output fails attempt; HALF_OPEN probe token fences stale release."""
    reset_llm_circuit_breaker()
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=0.05)
    assert cb.acquire_probe() == (True, None)
    cb.record_failure()
    assert cb.state == "OPEN"
    time.sleep(0.06)

    allowed1, tok1 = cb.acquire_probe()
    assert allowed1 is True and tok1 is not None
    # Stale token cannot release active probe
    cb.release_half_open_probe(tok1 - 1)
    assert cb.acquire_probe() == (False, None)
    # Matching token releases cleanly
    cb.release_half_open_probe(tok1)
    allowed2, tok2 = cb.acquire_probe()
    assert allowed2 is True and tok2 != tok1

    # Fallback output from threat-intel node must NOT mark incident COMPLETE
    reset_llm_circuit_breaker()
    sf, engine = _make_full_sqlite_sf(tmp_path)
    try:
        inc_uuid = uuid.uuid4()
        with sf() as s:
            s.add(
                IncidentModel(
                    id=inc_uuid,
                    incident_id="ZYLAR-INC-FB1",
                    idempotency_key="inc:v1:" + "2" * 64,
                    timestamp=datetime.now(UTC),
                    attack_classification="Brute Force",
                    risk_score=60,
                    risk_category="Medium",
                    enrichment_status="PENDING",
                    enrichment_attempts=0,
                )
            )
            s.commit()

        with patch(
            "zylar.ingestion.enrichment.extract_threat_intel_node",
            return_value={
                "threat_intel": {"summary": "fallback"},
                "_llm_status": "fallback_validation",
            },
        ):
            res = enrich_incident_post_commit(sf, "w1", incident_uuid=inc_uuid, max_attempts=2)
        assert res["status"] == "FAILED_ATTEMPT"
        with sf() as s:
            row = s.execute(select(IncidentModel).where(IncidentModel.id == inc_uuid)).scalar_one()
            assert row.enrichment_status == "PENDING"
            assert row.enrichment_attempts == 1
            assert row.enrichment_last_error == "THREAT_INTEL_FALLBACK_VALIDATION"
    finally:
        engine.dispose()

    # Overall deadline helper rejects stalled callable promptly
    with pytest.raises(TimeoutError, match="Overall LLM execution deadline"):
        run_with_deadline(lambda: time.sleep(0.5), time.monotonic() + 0.05)


def test_historical_phase9_replay_and_nfc_collision_and_hex_validation(tmp_path: Path) -> None:
    """P10-EXIT-06: Phase 9 batch: replay returns persisted ID; NFC dict collision fails loudly."""
    with pytest.raises(ValueError, match="NFC dictionary key collision"):
        compute_raw_event_hash({"e\u0301": 1, "\u00e9": 2})

    with pytest.raises(ValueError, match="64-character hex SHA-256"):
        extract_or_compute_raw_hash({"raw_event_hash": "z" * 64})

    sf, engine = _make_full_sqlite_sf(tmp_path)
    try:
        ev = {
            "event_id": "p9-ev-1",
            "source": "zeek",
            "timestamp": "2026-12-20T12:00:00Z",
            "source_ip": "198.51.100.5",
            "destination_port": 22,
            "user": "admin",
        }
        legacy_hash = compute_legacy_phase9_raw_event_hash(ev)
        ev_ts = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
        sig = report_agent.compute_canonical_event_signature(
            event_src="zeek",
            source_event_id="p9-ev-1",
            raw_hash=legacy_hash,
            event_ts=ev_ts,
            source_ip="198.51.100.5",
            destination_port=22,
            user_identifier="admin",
        )
        legacy_key = compute_legacy_phase9_idempotency_key("Brute Force", [sig])

        # Persist historical Phase 9 incident
        with sf() as s:
            inc = IncidentModel(
                id=uuid.uuid4(),
                incident_id="ZYLAR-INC-P9HIST01",
                idempotency_key=legacy_key,
                timestamp=ev_ts,
                attack_classification="Brute Force",
                risk_score=50,
                risk_category="Medium",
                mitigation_plan=["Original P9 step"],
                threat_intel={"summary": "original p9"},
                anomalous_events_count=1,
            )
            s.add(inc)
            s.flush()
            s.add(
                IncidentEventRefModel(
                    incident_id=inc.id,
                    event_source="zeek",
                    source_event_id="p9-ev-1",
                    raw_event_hash=legacy_hash,
                    source_ip="198.51.100.5",
                    destination_port=22,
                    user_identifier="admin",
                    event_timestamp=ev_ts,
                )
            )
            s.commit()

        # Replay via actual Phase 10 generate_report_node(defer_persistence=True) + UnitOfWork
        out = generate_report_node(
            {
                "anomalies": [ev],
                "attack_classification": "Brute Force",
                "risk_score": 85,  # drifted recurrence-adjusted score
                "risk_category": "Critical",
                "mitigation_plan": ["Conflicting fresh step"],
                "defer_persistence": True,
            }
        )
        with UnitOfWork(sf) as uow:
            res = uow.persist_incident_lifecycle(out["incident_dto"])
            uow.commit()
            assert res.created is False
            assert res.incident.incident_id == "ZYLAR-INC-P9HIST01"
            rebuilt = build_report_content_from_incident(res.incident)
            assert rebuilt["risk_score"] == 50
            assert rebuilt["mitigation_plan"] == ["Original P9 step"]

        # Zero duplicate incidents created!
        with sf() as s:
            assert s.query(IncidentModel).count() == 1

        # Explicit caller-provided keys KEEP strict conflict checking
        with sf() as s:
            repo = IncidentRepository(s)
            ref = EventRefData(
                event_source="zeek",
                source_event_id="ex-1",
                raw_event_hash="a" * 64,
                event_timestamp=ev_ts,
            )
            dto1 = IncidentCreate(
                incident_id="ZYLAR-INC-EXP1",
                idempotency_key="explicit:key:1",
                timestamp=ev_ts,
                attack_classification="Port Scan",
                risk_score=40,
                risk_category="Medium",
                anomalous_events_count=1,
                event_refs=[ref],
                is_canonical_auto_key=False,
            )
            repo.create_incident(dto1)
            s.commit()
            dto2 = IncidentCreate(
                incident_id="ZYLAR-INC-EXP2",
                idempotency_key="explicit:key:1",
                timestamp=ev_ts,
                attack_classification="Port Scan",
                risk_score=90,  # conflict!
                risk_category="Critical",
                anomalous_events_count=1,
                event_refs=[ref],
                is_canonical_auto_key=False,
            )
            with pytest.raises(IdempotencyConflictError):
                repo.create_incident(dto2)
    finally:
        engine.dispose()


def test_post_commit_report_failure_does_not_fail_ingestion_and_uow_clears_repos_on_commit(
    tmp_path: Path,
) -> None:
    """P10-EXIT-12 + UoW post-commit safety + release_lease false rollback."""
    sf, engine = _make_full_sqlite_sf(tmp_path)
    try:
        with UnitOfWork(sf) as uow:
            uow.commit()
            # Repos cleared IMMEDIATELY on commit so silent post-commit writes are impossible!
            assert uow.incidents is None
            assert uow.checkpoints is None
            assert uow.offenders is None
            assert uow.users is None
            assert uow.workers is None
    finally:
        engine.dispose()

    # CheckpointedIngestionWorker: post-commit save_report_artifacts failure must return SUCCESS
    fake_cp = MagicMock()
    fake_cp.last_processed_timestamp = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
    fake_cp.last_processed_id = "ev-0"
    fake_cp.batch_sequence = 2

    fake_persisted = MagicMock()
    fake_persisted.incident = MagicMock(
        incident_id="ZYLAR-INC-PC1",
        timestamp=datetime(2026, 12, 24, 10, 0, tzinfo=UTC),
        attack_classification="Brute Force",
        risk_category="Medium",
        risk_score=50,
        threat_intel={},
        mitigation_plan=["Step 1"],
        anomalous_events_count=1,
        idempotency_key="inc:v1:" + "3" * 64,
        report_content_version=1,
    )
    dto = IncidentCreate(
        incident_id="ZYLAR-INC-PC1",
        idempotency_key="inc:v1:" + "3" * 64,
        timestamp=datetime(2026, 12, 24, 10, 0, tzinfo=UTC),
        attack_classification="Brute Force",
        risk_score=50,
        risk_category="Medium",
        mitigation_plan=["Step 1"],
        anomalous_events_count=1,
    )

    mock_es = MagicMock()
    mock_es.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "doc-1",
                    "_source": {
                        "event_id": "ev-1",
                        "timestamp": "2026-12-24T10:01:00Z",
                        "event_type": "authentication",
                        "status": "failed",
                        "source_ip": "198.51.100.9",
                    },
                    "sort": [1798106460000, "ev-1"],
                }
            ]
        }
    }

    worker = CheckpointedIngestionWorker(
        es_client=mock_es,
        workflow_invoker=lambda _p: {"incident_dto": dto, "report_content": {}},
    )
    mock_uow = MagicMock()
    mock_uow.__enter__.return_value = mock_uow
    mock_uow.__exit__.return_value = None
    mock_uow.checkpoints.acquire_lease.return_value = (True, 1)
    mock_uow.checkpoints.get.return_value = fake_cp
    mock_uow.checkpoints.renew_lease.return_value = True
    mock_uow.checkpoints.verify_write_lease.return_value = (fake_cp, datetime.now(UTC), 10.0)
    mock_uow.checkpoints.advance_checkpoint.return_value = fake_cp
    mock_uow.checkpoints.release_lease.return_value = True
    mock_uow.persist_incident_lifecycle.return_value = fake_persisted

    with (
        patch("zylar.ingestion.engine.UnitOfWork", return_value=mock_uow),
        patch(
            "zylar.ingestion.engine.save_report_artifacts",
            side_effect=OSError("disk full"),
        ),
        patch.object(worker, "_handle_failure") as mock_fail,
    ):
        result = worker.poll_and_process_batch()

    assert result.status == "SUCCESS"
    assert result.artifact_status == {"json": "FAILED", "pdf": "FAILED"}
    mock_fail.assert_not_called()

    # Lease-contract: release_lease returning False inside commit path MUST raise/rollback -> LEASE_LOST
    mock_uow.checkpoints.release_lease.return_value = False
    with (
        patch("zylar.ingestion.engine.UnitOfWork", return_value=mock_uow),
        patch("zylar.ingestion.engine.save_report_artifacts") as mock_save,
    ):
        result_lost = worker.poll_and_process_batch()
    assert result_lost.status == "LEASE_LOST"
    mock_save.assert_not_called()


def test_backup_drill_cleanup_failure_fails_closed_and_preserves_primary_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P10-EXIT-13: mandatory cleanup failures fail closed without masking primary errors."""
    import types

    real_os = dr_drill.os
    fake_os = types.SimpleNamespace(
        name="posix",
        O_WRONLY=real_os.O_WRONLY,
        O_CREAT=real_os.O_CREAT,
        O_EXCL=real_os.O_EXCL,
        O_NOFOLLOW=getattr(real_os, "O_NOFOLLOW", 0),
        chmod=lambda *_a, **_k: None,
        open=lambda p, *_a: os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC),
        fdopen=real_os.fdopen,
    )
    monkeypatch.setattr(dr_drill, "os", fake_os)
    monkeypatch.setattr(dr_drill, "verify_owned_docker_container", lambda *_a, **_k: None)
    monkeypatch.setattr(dr_drill.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(dr_drill, "write_pgpass_file", lambda p, _e: p.write_text("pgpass", encoding="utf-8"))
    monkeypatch.setattr(dr_drill, "collect_table_counts", lambda *_a, **_k: {"users": 1})
    monkeypatch.setattr(dr_drill, "collect_table_digests", lambda *_a, **_k: {"users": "a" * 64})
    monkeypatch.setattr(dr_drill, "collect_sequence_states", lambda *_a, **_k: {})
    monkeypatch.setattr(dr_drill, "collect_schema_snapshot", lambda *_a, **_k: {"alembic_versions": []})
    monkeypatch.setattr(dr_drill, "verify_database_parity", lambda *_a, **_k: True)
    monkeypatch.setattr(dr_drill, "run_data_smoke_test", lambda *_a, **_k: None)

    fake_conn = MagicMock()
    fake_conn.__enter__.return_value = fake_conn
    fake_conn.__exit__.return_value = None
    fake_cur = MagicMock()
    fake_cur.__enter__.return_value = fake_cur
    fake_cur.__exit__.return_value = None
    fake_cur.fetchone.return_value = None
    fake_conn.cursor.return_value = fake_cur
    monkeypatch.setattr(dr_drill, "_psycopg_connect_via_pgpass", lambda **_k: fake_conn)
    monkeypatch.setattr(dr_drill.subprocess, "run", lambda *_a, **_k: MagicMock(returncode=0, stderr=""))

    def _mkdtemp_real(prefix=""):
        d = tmp_path / f"{prefix}{uuid.uuid4().hex[:6]}"
        d.mkdir(parents=True, exist_ok=True)
        return str(d)

    monkeypatch.setattr(dr_drill.tempfile, "mkdtemp", _mkdtemp_real)
    # Simulate stubborn pgpass file remaining after unlink
    orig_unlink = Path.unlink

    def _fail_pgpass_unlink(self: Path, missing_ok: bool = False):
        if self.name == "pgpass":
            raise PermissionError("locked")
        return orig_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _fail_pgpass_unlink)

    with pytest.raises(RuntimeError, match="mandatory cleanup failed"):
        dr_drill.run_drill(
            source_url="postgresql://zylar_drill:SecretPw123@127.0.0.1:5432/zylar_ephemeral_test",
            expected_container_id="abc123def456",
            expected_run_id="run-1234",
        )

    # Primary error MUST be preserved even when cleanup also fails!
    monkeypatch.setattr(dr_drill, "verify_database_parity", lambda *_a, **_k: (_ for _ in ()).throw(ValueError("PRIMARY_PARITY_BOOM")))
    with pytest.raises(ValueError, match="PRIMARY_PARITY_BOOM"):
        dr_drill.run_drill(
            source_url="postgresql://zylar_drill:SecretPw123@127.0.0.1:5432/zylar_ephemeral_test",
            expected_container_id="abc123def456",
            expected_run_id="run-1234",
        )


def test_consolidated_redaction_strips_sql_params_encoded_creds_and_query_secrets() -> None:
    """P10-EXIT-14: single redaction module strips SQL/params/URL/encoded/query secrets."""
    raw = (
        "Failed postgresql+psycopg://admin:p%40ssword99@db.local:5432/zylar"
        "?sslpassword=topsecret&sig=abc123 "
        "[SQL: INSERT INTO users VALUES (%(pw)s)] "
        "[parameters: ('p@ssword99', 'secret-token')] "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
    )
    cleaned = sanitize_text(raw, extra_secrets=("p@ssword99",), max_len=2000)
    assert "p%40ssword99" not in cleaned
    assert "p@ssword99" not in cleaned
    assert "topsecret" not in cleaned
    assert "abc123" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "INSERT INTO users" not in cleaned
    assert "[SQL: <redacted>]" in cleaned
    assert "[parameters: <redacted>]" in cleaned

    exc = RuntimeError(raw)
    exc_cleaned = sanitize_exception_message(
        exc, raw_url="postgresql+psycopg://admin:p%40ssword99@db.local:5432/zylar"
    )
    assert "p@ssword99" not in exc_cleaned
    assert "p%40ssword99" not in exc_cleaned


def test_unicode_pdf_glyph_coverage_check_fails_explicitly_on_missing_glyph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P10-EXIT-11: real TTF cmap check passes Latin/Cyrillic and rejects missing CJK glyph."""
    arial = Path(r"C:\Windows\Fonts\arial.ttf")
    if not arial.is_file():
        pytest.skip("Test-only system TTF font unavailable on this host")

    sha = hashlib.sha256(arial.read_bytes()).hexdigest()
    monkeypatch.setenv("ZYLAR_PDF_FONT_PATH", str(arial))
    monkeypatch.setenv("ZYLAR_PDF_FONT_SHA256", sha)

    # Supported glyph set renders real PDF bytes
    pdf_bytes = report_agent.render_incident_pdf_bytes(
        {
            "incident_id": "ZYLAR-INC-UNI-OK",
            "timestamp": "2026-12-24T00:00:00Z",
            "attack_classification": "Brute Force — Привет",
            "risk_score": 60,
            "risk_category": "Medium",
            "mitigation_plan": ["überprüfen"],
        }
    )
    assert pdf_bytes.startswith(b"%PDF-")

    # Unsupported emoji/CJK glyph MUST fail explicitly rather than silently emitting tofu
    with pytest.raises(UnicodeEncodeError, match="UNICODE_GLYPH_UNSUPPORTED"):
        report_agent.render_incident_pdf_bytes(
            {
                "incident_id": "ZYLAR-INC-UNI-MISS",
                "timestamp": "2026-12-24T00:00:00Z",
                "attack_classification": "Alert 🛡️ 日本語",
                "risk_score": 60,
                "risk_category": "Medium",
                "mitigation_plan": ["ok"],
            }
        )


def test_fenced_lease_error_is_stale_lease_error() -> None:
    assert issubclass(FencedLeaseError, Exception)
    from zylar.persistence.exceptions import StaleLeaseError

    assert issubclass(FencedLeaseError, StaleLeaseError)


def test_review_must_fix_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Covers DB-MF1..MF4 and SEC-MF1..MF3 regression assertions."""
    # SEC-MF1: stale HALF_OPEN token cannot close OPEN or trip CLOSED; None token ignored in HALF_OPEN
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=0.05)
    cb.record_failure(None)  # CLOSED -> OPEN
    assert cb.state == "OPEN"
    time.sleep(0.06)
    allowed, tok = cb.acquire_probe()
    assert allowed is True and tok is not None
    # None token from slow CLOSED call cannot close/trip/release active HALF_OPEN probe
    cb.record_success(None)
    assert cb.state == "HALF_OPEN"
    cb.record_failure(None)
    assert cb.state == "HALF_OPEN"
    cb.release_half_open_probe(None)
    assert cb.acquire_probe() == (False, None)
    # Matching token closes HALF_OPEN -> CLOSED
    cb.record_success(tok)
    assert cb.state == "CLOSED"
    # Stale HALF_OPEN token arriving after recovery CANNOT trip CLOSED breaker
    cb.record_failure(tok)
    assert cb.state == "CLOSED"

    # SEC-MF3: nested brackets in SQLAlchemy [SQL: ...] / [parameters: ...] and DETAIL Failing row
    nested = (
        "ProgrammingError [SQL: SELECT data['secret_col'] FROM users] "
        "[parameters: ({'mitigation_plan': ['step1'], 'password': 'UltraNestedSecret99'})] "
        "(Background on this error at: https://sqlalche.me/e/20/f405)"
    )
    redacted_nested = sanitize_text(nested, max_len=2000)
    assert "UltraNestedSecret99" not in redacted_nested
    assert "secret_col" not in redacted_nested
    assert "[SQL: <redacted>]" in redacted_nested
    assert "[parameters: <redacted>]" in redacted_nested
    detail_leak = "DETAIL: Failing row contains (1, admin, $2b$12$secretHashValueHere)."
    assert "secretHashValueHere" not in sanitize_text(detail_leak, max_len=500)

    # DB-MF3: JSON report bytes are deterministic (sort_keys=True) across dict key orderings
    sf, engine = _make_full_sqlite_sf(tmp_path)
    monkeypatch.setattr(report_agent, "REPORTS_DIR", tmp_path / "reports")
    try:
        r1 = report_agent.save_report_artifacts(
            {"incident_id": "ZYLAR-INC-DET1", "b": 2, "a": 1, "threat_intel": {"z": 1, "y": 2}},
            ["step"],
            content_version=1,
            session_factory=sf,
        )
        r2 = report_agent.save_report_artifacts(
            {"incident_id": "ZYLAR-INC-DET1", "a": 1, "b": 2, "threat_intel": {"y": 2, "z": 1}},
            ["step"],
            content_version=1,
            session_factory=sf,
        )
        assert r1["json"] == "AVAILABLE"
        assert r2["json"] == "IDEMPOTENT_NOOP"

        # DB-MF1: explicit caller-provided key rejects attack_classification mismatch
        ev_ts = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
        ref = EventRefData(
            event_source="zeek",
            source_event_id="mf1-1",
            raw_event_hash="a" * 64,
            event_timestamp=ev_ts,
        )
        with sf() as s:
            repo = IncidentRepository(s)
            repo.create_incident(
                IncidentCreate(
                    incident_id="ZYLAR-INC-MF1A",
                    idempotency_key="explicit:mf1:1",
                    timestamp=ev_ts,
                    attack_classification="Brute Force",
                    risk_score=50,
                    risk_category="Medium",
                    anomalous_events_count=1,
                    event_refs=[ref],
                    is_canonical_auto_key=False,
                )
            )
            s.commit()
            with pytest.raises(IdempotencyConflictError):
                repo.create_incident(
                    IncidentCreate(
                        incident_id="ZYLAR-INC-MF1B",
                        idempotency_key="explicit:mf1:1",
                        timestamp=ev_ts,
                        attack_classification="Port Scan",
                        risk_score=50,
                        risk_category="Medium",
                        anomalous_events_count=1,
                        event_refs=[ref],
                        is_canonical_auto_key=False,
                    )
                )
    finally:
        engine.dispose()

    # DB-MF4: legacy pipe-delimited hash is still included when raw_event_hash is already set
    ev_with_hash = {
        "event_id": "p9-norm-1",
        "source": "zeek",
        "timestamp": "2026-12-20T12:00:00Z",
        "raw_event_hash": "c" * 64,
    }
    expected_pipe = compute_legacy_phase9_raw_event_hash(ev_with_hash)
    out = generate_report_node(
        {
            "anomalies": [ev_with_hash],
            "attack_classification": "Brute Force",
            "risk_score": 50,
            "risk_category": "Medium",
            "defer_persistence": True,
        }
    )
    assert expected_pipe in out["incident_dto"].legacy_raw_hashes_by_ref[("zeek", "p9-norm-1")]

    # SEC-MF2: get_reports_dir() must NOT pre-resolve root symlinks
    monkeypatch.setattr(report_agent, "REPORTS_DIR", tmp_path / "raw_root_link")
    assert report_agent.get_reports_dir() == tmp_path / "raw_root_link"


def test_pdf_output_is_byte_deterministic_across_clock_advances() -> None:
    """Same persisted report_content produces identical PDF bytes even after the clock advances."""
    import time as _time

    payload = {
        "incident_id": "ZYLAR-INC-PDFDET1",
        "timestamp": "2026-12-21T18:10:00+00:00",
        "attack_classification": "Brute Force",
        "risk_score": 65,
        "risk_category": "Medium",
        "mitigation_plan": ["Monitor IP"],
    }
    b1 = report_agent.render_incident_pdf_bytes(payload, ["Monitor IP"])
    _time.sleep(1.1)
    b2 = report_agent.render_incident_pdf_bytes(payload, ["Monitor IP"])
    assert b1 == b2


def test_generate_report_node_supports_expire_on_commit_true_session_factory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Immediate persistence path works with default SQLAlchemy sessionmaker(expire_on_commit=True)."""
    sf_base, engine = _make_full_sqlite_sf(tmp_path)
    sf_expire = sessionmaker(bind=engine, expire_on_commit=True)
    monkeypatch.setattr(report_agent, "REPORTS_DIR", tmp_path / "reports_exp")
    try:
        res = generate_report_node(
            {
                "anomalies": [
                    {
                        "event_id": "exp-ev-1",
                        "source": "ssh-auth",
                        "timestamp": "2026-12-24T12:00:00Z",
                        "source_ip": "198.51.100.1",
                    }
                ],
                "attack_classification": "Brute Force",
                "risk_score": 55,
                "risk_category": "Medium",
                "mitigation_plan": ["Block IP"],
                "defer_persistence": False,
                "session_factory": sf_expire,
            }
        )
        assert res["incident_id"].startswith("ZYLAR-INC-")
    finally:
        engine.dispose()
        del sf_base


def test_event_ref_identity_nfc_matches_decomposed_unicode(tmp_path: Path) -> None:
    """Equivalent NFC and NFD event_source strings resolve as an idempotent replay."""
    sf, engine = _make_full_sqlite_sf(tmp_path)
    ev_ts = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    ref_nfc = EventRefData(
        event_source="caf\u00e9",
        source_event_id="ev-uni-1",
        raw_event_hash="f" * 64,
        event_timestamp=ev_ts,
    )
    ref_nfd = EventRefData(
        event_source="cafe\u0301",
        source_event_id="ev-uni-1",
        raw_event_hash="f" * 64,
        event_timestamp=ev_ts,
    )
    try:
        with sf() as s:
            repo = IncidentRepository(s)
            r1 = repo.create_incident(
                IncidentCreate(
                    incident_id="ZYLAR-INC-UNI1",
                    idempotency_key=f"inc:v1:{'9' * 64}",
                    timestamp=ev_ts,
                    attack_classification="Brute Force",
                    risk_score=50,
                    risk_category="Medium",
                    anomalous_events_count=1,
                    event_refs=[ref_nfc],
                    is_canonical_auto_key=True,
                )
            )
            s.commit()
            assert r1.created is True
            r2 = repo.create_incident(
                IncidentCreate(
                    incident_id="ZYLAR-INC-UNI2",
                    idempotency_key=f"inc:v1:{'9' * 64}",
                    timestamp=ev_ts,
                    attack_classification="Brute Force",
                    risk_score=50,
                    risk_category="Medium",
                    anomalous_events_count=1,
                    event_refs=[ref_nfd],
                    is_canonical_auto_key=True,
                )
            )
            assert r2.created is False
            assert r2.incident.incident_id == "ZYLAR-INC-UNI1"
    finally:
        engine.dispose()


def test_find_legacy_phase9_replay_combines_exact_and_fallback_matches_for_ambiguity(
    tmp_path: Path,
) -> None:
    """Exact legacy key match must NOT hide a second distinct fallback-only `batch:` match."""
    sf, engine = _make_full_sqlite_sf(tmp_path)
    ev_ts = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    ref = EventRefData(
        event_source="zeek",
        source_event_id="ambig-1",
        raw_event_hash="a" * 64,
        event_timestamp=ev_ts,
    )
    try:
        with sf() as s:
            s.add(
                IncidentModel(
                    id=uuid.uuid4(),
                    incident_id="ZYLAR-INC-EXACT1",
                    idempotency_key="batch:Brute Force:exactkey123",
                    timestamp=ev_ts,
                    attack_classification="Brute Force",
                    risk_score=50,
                    risk_category="Medium",
                    anomalous_events_count=1,
                )
            )
            s.flush()
            inc_exact = s.execute(
                select(IncidentModel).where(IncidentModel.incident_id == "ZYLAR-INC-EXACT1")
            ).scalar_one()
            s.add(
                IncidentEventRefModel(
                    incident_id=inc_exact.id,
                    event_source="zeek",
                    source_event_id="ambig-1",
                    raw_event_hash="a" * 64,
                    event_timestamp=ev_ts,
                )
            )
            inc_fb = IncidentModel(
                id=uuid.uuid4(),
                incident_id="ZYLAR-INC-FALLBACK1",
                idempotency_key="batch:Brute Force:fallbackkey456",
                timestamp=ev_ts,
                attack_classification="Brute Force",
                risk_score=50,
                risk_category="Medium",
                anomalous_events_count=1,
            )
            s.add(inc_fb)
            s.flush()
            s.add(
                IncidentEventRefModel(
                    incident_id=inc_fb.id,
                    event_source="zeek",
                    source_event_id="ambig-1",
                    raw_event_hash="a" * 64,
                    event_timestamp=ev_ts,
                )
            )
            s.commit()

            repo = IncidentRepository(s)
            dto = IncidentCreate(
                incident_id="ZYLAR-INC-NEW1",
                idempotency_key=f"inc:v1:{'c' * 64}",
                timestamp=ev_ts,
                attack_classification="Brute Force",
                risk_score=50,
                risk_category="Medium",
                anomalous_events_count=1,
                event_refs=[ref],
                is_canonical_auto_key=True,
                legacy_idempotency_keys=["batch:Brute Force:exactkey123"],
            )
            with pytest.raises(IdempotencyConflictError, match="Ambiguous historical Phase 9"):
                repo._find_legacy_phase9_replay(dto)
    finally:
        engine.dispose()


def test_reconcile_pending_reports_preserves_forward_and_missing_file_cursors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Periodic oldest probe keeps forward cursor; missing-file scan retains deferred rows."""
    import zylar.ingestion.enrichment as enr

    sf, engine = _make_full_sqlite_sf(tmp_path)
    reports_root = tmp_path / "reports_fair"
    monkeypatch.setattr(report_agent, "REPORTS_DIR", reports_root)
    base_ts = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    created_ids: list[str] = []
    try:
        with sf() as s:
            for i in range(6):
                inc_id = f"ZYLAR-INC-MISS-{i:02d}"
                created_ids.append(inc_id)
                s.add(
                    IncidentModel(
                        id=uuid.uuid4(),
                        incident_id=inc_id,
                        idempotency_key=f"inc:v1:{hashlib.sha256(inc_id.encode()).hexdigest()}",
                        timestamp=base_ts + timedelta(seconds=i),
                        updated_at=base_ts + timedelta(seconds=i),
                        attack_classification="Brute Force",
                        risk_score=50,
                        risk_category="Medium",
                        mitigation_plan=["Review"],
                        enrichment_status="SKIPPED",
                        report_content_version=1,
                    )
                )
                s.add(
                    ReportArtifactModel(
                        incident_id=inc_id,
                        format="json",
                        status="AVAILABLE",
                        current_version=1,
                        artifact_relpath=f"{inc_id}/v1.{'a' * 64}.json",
                        content_sha256="a" * 64,
                        artifact_schema_version="report-artifact-v1",
                    )
                )
                s.add(
                    ReportArtifactModel(
                        incident_id=inc_id,
                        format="pdf",
                        status="FAILED",
                        current_version=1,
                        error_code="UNICODE_FONT_UNAVAILABLE",
                    )
                )
            s.commit()

        enr.reset_report_reconciliation_state()
        attempted: list[str] = []
        orig_save = enr.save_report_artifacts

        def _always_fail_save(content: dict[str, Any], *_a: Any, **_k: Any) -> dict[str, str]:
            attempted.append(str(content["incident_id"]))
            return {"json": "FAILED", "pdf": "FAILED"}

        monkeypatch.setattr(enr, "save_report_artifacts", _always_fail_save)
        try:
            enr.reconcile_pending_reports(
                sf, max_per_cycle=2, base_dir=reports_root, failure_cooldown_seconds=60.0
            )
            enr.reconcile_pending_reports(
                sf, max_per_cycle=2, base_dir=reports_root, failure_cooldown_seconds=60.0
            )
            enr.reconcile_pending_reports(
                sf, max_per_cycle=2, base_dir=reports_root, failure_cooldown_seconds=60.0
            )
        finally:
            monkeypatch.setattr(enr, "save_report_artifacts", orig_save)

        assert set(created_ids) == set(attempted), f"Starved incidents: {set(created_ids) - set(attempted)}"

        # Confirm periodic oldest-first probe does NOT discard forward DB cursor when DB backlog exists
        with sf() as s:
            db_inc_1 = "ZYLAR-INC-DBCUR-01"
            db_inc_2 = "ZYLAR-INC-DBCUR-02"
            t_cur1 = base_ts + timedelta(seconds=50)
            t_cur2 = base_ts + timedelta(seconds=60)
            id_cur1 = uuid.uuid4()
            id_cur2 = uuid.uuid4()
            for uid, inc_id, ts_val in ((id_cur1, db_inc_1, t_cur1), (id_cur2, db_inc_2, t_cur2)):
                s.add(
                    IncidentModel(
                        id=uid,
                        incident_id=inc_id,
                        idempotency_key=f"inc:v1:{hashlib.sha256(inc_id.encode()).hexdigest()}",
                        timestamp=ts_val,
                        updated_at=ts_val,
                        attack_classification="Brute Force",
                        risk_score=50,
                        risk_category="Medium",
                        mitigation_plan=["Review"],
                        enrichment_status="SKIPPED",
                        report_content_version=1,
                    )
                )
            s.commit()

        enr.reset_report_reconciliation_state()
        enr._DB_RECONCILE_CYCLE_COUNT = enr._DB_RECONCILE_RESET_INTERVAL - 1
        saved_cursor = (t_cur1, id_cur1)
        enr._DB_RECONCILE_CURSOR = saved_cursor
        enr.reconcile_pending_reports(
            sf, max_per_cycle=2, base_dir=reports_root, failure_cooldown_seconds=60.0
        )
        assert enr._DB_RECONCILE_CURSOR == saved_cursor
    finally:
        enr.reset_report_reconciliation_state()
        engine.dispose()
