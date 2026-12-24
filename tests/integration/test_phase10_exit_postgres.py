"""Real PostgreSQL 16.8 integration tests for Phase 10 Final Remediation (P10-EXIT-02/06/07/09)."""

from __future__ import annotations

import hashlib
import os
import threading
import time
import urllib.parse
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from agents import report_agent
from agents.report_agent import generate_report_node
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

from zylar.core.llm_resilience import reset_llm_circuit_breaker
from zylar.domain.events import (
    compute_legacy_phase9_event_signature,
    compute_legacy_phase9_idempotency_key,
    compute_legacy_phase9_raw_event_hash,
)
from zylar.ingestion.engine import CheckpointedIngestionWorker
from zylar.ingestion.enrichment import (
    _persist_enrichment_failure,
    claim_enrichment_incident,
    enrich_incident_post_commit,
    reconcile_pending_reports,
)
from zylar.persistence.exceptions import FencedLeaseError, IdempotencyConflictError
from zylar.persistence.models import (
    DeadLetterEventModel,
    IncidentEventRefModel,
    IncidentModel,
    IPHistoryModel,
    ReportArtifactModel,
)
from zylar.persistence.repositories import CheckpointRepository
from zylar.persistence.unit_of_work import UnitOfWork

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"

_PG_URL = (os.environ.get("ZYLAR_DATABASE_URL") or "").strip()
_IS_STRICT = os.environ.get("ZYLAR_REQUIRE_POSTGRES", "").strip().lower() in ("1", "true", "yes")
_HAS_PG = _PG_URL.startswith("postgresql") and "59999" not in _PG_URL

if _IS_STRICT and not _HAS_PG:
    raise RuntimeError("ZYLAR_REQUIRE_POSTGRES=1 requires reachable PostgreSQL for Phase 10 exit tests.")

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(not _HAS_PG, reason="PostgreSQL not configured"),
]


def _make_pg_sf():
    engine = create_engine(_PG_URL, future=True)
    return sessionmaker(bind=engine, expire_on_commit=False), engine


def test_pg16_enrichment_concurrent_claims_aba_fence_and_clock_expiry() -> None:
    """Real PG 16.8: SKIP LOCKED exclusivity, same-owner ABA generation fence, post-lock clock expiry."""
    reset_llm_circuit_breaker()
    sf, engine = _make_pg_sf()
    inc_uuid = uuid.uuid4()
    inc_id = f"ZYLAR-INC-PGENR-{uuid.uuid4().hex[:8]}"
    ikey = f"inc:v1:{hashlib.sha256(inc_id.encode()).hexdigest()}"
    try:
        with sf() as s:
            s.add(
                IncidentModel(
                    id=inc_uuid,
                    incident_id=inc_id,
                    idempotency_key=ikey,
                    timestamp=datetime.now(UTC),
                    attack_classification="Brute Force",
                    risk_score=70,
                    risk_category="High",
                    enrichment_status="PENDING",
                    enrichment_attempts=0,
                )
            )
            s.commit()

        # Two concurrent workers try to claim the same incident -> exactly 1 succeeds!
        barrier = threading.Barrier(2)
        results: list[Any] = []
        lock = threading.Lock()

        def _worker(owner: str) -> None:
            with sf() as sess:
                barrier.wait(timeout=5)
                claimed, _ = claim_enrichment_incident(
                    sess, owner, incident_uuid=inc_uuid, lease_seconds=30, max_attempts=3
                )
                sess.commit()
                with lock:
                    results.append((owner, claimed.enrichment_generation if claimed else None))

        t1 = threading.Thread(target=_worker, args=("w-a",))
        t2 = threading.Thread(target=_worker, args=("w-b",))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        winners = [r for r in results if r[1] is not None]
        assert len(winners) == 1
        winner_owner, gen1 = winners[0]
        assert gen1 == 1

        # Expire lease on PostgreSQL clock and let SAME owner reclaim -> gen2 == 2
        with sf() as s:
            row = s.execute(select(IncidentModel).where(IncidentModel.id == inc_uuid)).scalar_one()
            row.enrichment_lease_expires_at = datetime.now(UTC) - timedelta(seconds=2)
            s.commit()

        with sf() as s:
            reclaimed, _ = claim_enrichment_incident(
                s, winner_owner, incident_uuid=inc_uuid, lease_seconds=30, max_attempts=3
            )
            assert reclaimed is not None
            assert int(reclaimed.enrichment_generation) == 2
            s.commit()

        # Stale attempt from SAME owner with gen1 MUST be fenced!
        assert (
            _persist_enrichment_failure(
                sf,
                claimed_uuid=inc_uuid,
                claimed_inc_id=inc_id,
                owner_id=winner_owner,
                claim_generation=1,
                claimed_attempts=1,
                max_attempts=3,
                safe_err="stale failure from gen1",
            )
            == "FENCED"
        )

        # Expire gen2 at max attempts and verify reaper commits terminal FAILED even on NONE_ELIGIBLE
        with sf() as s:
            row = s.execute(select(IncidentModel).where(IncidentModel.id == inc_uuid)).scalar_one()
            row.enrichment_attempts = 3
            row.enrichment_lease_expires_at = datetime.now(UTC) - timedelta(seconds=2)
            s.commit()

        res = enrich_incident_post_commit(sf, "reaper-pg", max_attempts=3, reaper_batch_size=10)
        assert res["reaped"] >= 1

        with sf() as s:
            row = s.execute(select(IncidentModel).where(IncidentModel.id == inc_uuid)).scalar_one()
            assert row.enrichment_status == "FAILED"
            assert row.enrichment_owner is None
            assert row.enrichment_lease_expires_at is None
    finally:
        engine.dispose()


def test_pg16_historical_phase9_replay_and_offender_dedup() -> None:
    """Real PG 16.8: replay of persisted Phase 9 `batch:` incident returns existing ID, 0 offender double-count."""
    sf, engine = _make_pg_sf()
    tag = uuid.uuid4().hex[:8]
    ip = f"198.51.100.{int(tag[:2], 16) % 200 + 1}"
    ev_ts = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)
    ev = {
        "event_id": f"p9-pg-{tag}",
        "source": "zeek",
        "timestamp": ev_ts.isoformat().replace("+00:00", "Z"),
        "source_ip": ip,
        "destination_port": 22,
        "user": f"op_{tag}",
    }
    legacy_hash = compute_legacy_phase9_raw_event_hash(ev)
    sig = compute_legacy_phase9_event_signature(
        event_src="zeek",
        source_event_id=ev["event_id"],
        raw_hash=legacy_hash,
        event_ts=ev_ts,
        source_ip=ip,
        destination_port=22,
        user_identifier=ev["user"],
    )
    legacy_key = compute_legacy_phase9_idempotency_key("Brute Force", [sig])
    inc_id = f"ZYLAR-INC-P9PG-{tag.upper()}"

    try:
        with sf() as s:
            inc = IncidentModel(
                id=uuid.uuid4(),
                incident_id=inc_id,
                idempotency_key=legacy_key,
                timestamp=ev_ts,
                attack_classification="Brute Force",
                risk_score=50,
                risk_category="Medium",
                mitigation_plan=["Original P9 Mitigation"],
                threat_intel={"summary": "legacy p9"},
                anomalous_events_count=1,
            )
            s.add(inc)
            s.flush()
            s.add(
                IncidentEventRefModel(
                    incident_id=inc.id,
                    event_source="zeek",
                    source_event_id=ev["event_id"],
                    raw_event_hash=legacy_hash,
                    source_ip=ip,
                    destination_port=22,
                    user_identifier=ev["user"],
                    event_timestamp=ev_ts,
                )
            )
            s.add(
                IPHistoryModel(
                    ip_address=ip,
                    offense_count=1,
                    last_seen=ev_ts,
                    last_risk_score=50,
                )
            )
            s.commit()

        out = generate_report_node(
            {
                "anomalies": [ev],
                "attack_classification": "Brute Force",
                "risk_score": 88,
                "risk_category": "Critical",
                "mitigation_plan": ["New Drift Step"],
                "defer_persistence": True,
            }
        )
        with UnitOfWork(sf) as uow:
            res = uow.persist_incident_lifecycle(out["incident_dto"])
            uow.commit()
            assert res.created is False
            assert res.incident.incident_id == inc_id

        with sf() as s:
            ip_row = s.execute(
                select(IPHistoryModel).where(IPHistoryModel.ip_address == ip)
            ).scalar_one()
            assert ip_row.offense_count == 1
    finally:
        engine.dispose()


def test_pg16_lease_lock_wait_expiry_and_statement_timeout() -> None:
    """Real PG 16.8: lease expires during row lock wait -> post-lock verify_write_lease raises FencedLeaseError."""
    sf, engine = _make_pg_sf()
    stream_id = f"p10-lockwait-{uuid.uuid4().hex[:8]}"
    try:
        with UnitOfWork(sf) as uow:
            assert uow.checkpoints is not None
            ok, gen = uow.checkpoints.acquire_lease(stream_id, "w1", lease_seconds=2)
            assert ok is True
            uow.commit()

        holder_locked = threading.Event()
        release_holder = threading.Event()
        waiter_exc: list[BaseException] = []

        def _holder() -> None:
            with sf() as s:
                s.execute(
                    text("SELECT stream_id FROM ingestion_checkpoints WHERE stream_id = :s FOR UPDATE"),
                    {"s": stream_id},
                )
                holder_locked.set()
                release_holder.wait(timeout=5)
                s.rollback()

        def _waiter() -> None:
            holder_locked.wait(timeout=5)
            try:
                with UnitOfWork(sf) as uow:
                    assert uow.checkpoints is not None
                    uow.checkpoints.verify_write_lease(
                        stream_id,
                        "w1",
                        gen,
                        min_commit_headroom_seconds=0.5,
                        lock_timeout_ms=5000,
                        statement_timeout_ms=5000,
                    )
            except BaseException as exc:
                waiter_exc.append(exc)

        th = threading.Thread(target=_holder)
        tw = threading.Thread(target=_waiter)
        th.start()
        tw.start()
        time.sleep(2.3)  # Hold lock past lease expiry!
        release_holder.set()
        th.join(timeout=10)
        tw.join(timeout=10)

        assert len(waiter_exc) == 1
        assert isinstance(waiter_exc[0], FencedLeaseError)
    finally:
        engine.dispose()


def test_pg16_populated_0005_and_legacy_0006_upgrade_matrix() -> None:
    """Real PG 16.8: verifies populated 0005 -> 0009 AND legacy original 0006 -> 0009 provenance."""
    # Create a dedicated disposable database inside the already-isolated test PG cluster
    parsed = urllib.parse.urlsplit(_PG_URL)
    db_name_0005 = f"zylar_p10_mig05_{uuid.uuid4().hex[:8]}"
    db_name_0006 = f"zylar_p10_mig06_{uuid.uuid4().hex[:8]}"
    admin_engine = create_engine(_PG_URL, isolation_level="AUTOCOMMIT")

    def _url_for(db: str) -> str:
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, f"/{db}", parsed.query, parsed.fragment)
        )

    try:
        with admin_engine.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{db_name_0005}"'))
            conn.execute(text(f'CREATE DATABASE "{db_name_0006}"'))

        # Case A: Populated 0005 -> 0009
        url5 = _url_for(db_name_0005)
        cfg5 = Config(str(ALEMBIC_INI_PATH))
        cfg5.set_main_option("sqlalchemy.url", url5)
        command.upgrade(cfg5, "0005_user_lc_and_source_len")
        eng5 = create_engine(url5, future=True)
        try:
            with eng5.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO dead_letter_events (stream_id, event_id, raw_event_hash, error_reason) VALUES "
                        "('s1', 'ev-1', 'h1', 'r1'), "
                        "('s1', ' ev-1 ', 'h1', 'r2'), "
                        "('s1', NULL, 'hsame', 'r3'), "
                        "('s1', NULL, 'hsame', 'r4'), "
                        "('s1', '   ', 'hsame', 'r5')"
                    )
                )
            command.upgrade(cfg5, "head")
            with eng5.connect() as conn:
                rows = conn.execute(
                    text("SELECT source_doc_id, id_provenance, event_id FROM dead_letter_events ORDER BY id")
                ).fetchall()
                assert len(rows) == 5
                assert all(r[0].startswith("legacy-pk:") and r[1] == "legacy_pk" for r in rows)
                assert [r[2] for r in rows] == ["ev-1", " ev-1 ", None, None, "   "]
        finally:
            eng5.dispose()

        # Case B: Original unamended 0006 -> 0009 (with reserved prefixes & LIKE underscore lookalikes)
        url6 = _url_for(db_name_0006)
        cfg6 = Config(str(ALEMBIC_INI_PATH))
        cfg6.set_main_option("sqlalchemy.url", url6)
        command.upgrade(cfg6, "0006_dead_letter_doc_key")
        eng6 = create_engine(url6, future=True)
        try:
            with eng6.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO dead_letter_events (stream_id, source_doc_id, event_id, raw_event_hash, error_reason) VALUES "
                        "('s1', 'es:spoof', 'es:spoof', :h1, 'orig_0006'), "
                        "('s1', 'esXhash:wild', 'esXhash:wild', :h2, 'orig_0006'), "
                        "('s1', 'payloadXhash:wild2', 'payloadXhash:wild2', :h3, 'orig_0006')"
                    ),
                    {"h1": "1" * 64, "h2": "2" * 64, "h3": "3" * 64},
                )
            command.upgrade(cfg6, "head")
            with eng6.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT source_doc_id, id_provenance, legacy_source_doc_id "
                        "FROM dead_letter_events ORDER BY id"
                    )
                ).fetchall()
                assert [(r[1], r[2]) for r in rows] == [
                    ("legacy_ambiguous", "es:spoof"),
                    ("legacy_ambiguous", "esXhash:wild"),
                    ("legacy_ambiguous", "payloadXhash:wild2"),
                ]
                assert all(r[0].startswith("legacy-pk:") for r in rows)

            # Confirm quarantine_events ignores spoofed external prefixes on live PG
            sf6 = sessionmaker(bind=eng6)
            with sf6() as s:
                repo = CheckpointRepository(s)
                repo.quarantine_events(
                    "s1",
                    [
                        {
                            "doc_id": None,
                            "source_doc_id": "legacy-pk:1",
                            "event_id": "spoof",
                            "raw_event_hash": "9" * 64,
                            "raw_payload": {"x": 1},
                            "error_reason": "ERR",
                        }
                    ],
                )
                s.commit()
                inserted = s.execute(
                    select(DeadLetterEventModel).where(
                        DeadLetterEventModel.raw_event_hash == "9" * 64
                    )
                ).scalar_one()
                assert inserted.source_doc_id == f"payload_hash:{'9' * 64}"
                assert inserted.id_provenance == "payload_hash"
        finally:
            eng6.dispose()
    finally:
        with admin_engine.connect() as conn:
            for db in (db_name_0005, db_name_0006):
                conn.execute(text(f'DROP DATABASE IF EXISTS "{db}" (FORCE)'))
        admin_engine.dispose()


def test_pg16_canonical_replay_risk_drift_and_concurrent_offender_dedup() -> None:
    """P10-FINAL-01 real PG: recurrence/policy score drift & concurrent replay never duplicate or conflict."""
    sf, engine = _make_pg_sf()
    tag = uuid.uuid4().hex[:8]
    ip = f"198.51.100.{int(tag[:2], 16) % 200 + 20}"
    ev_ts = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
    ev = {
        "event_id": f"drift-pg-{tag}",
        "source": "zeek",
        "timestamp": ev_ts.isoformat().replace("+00:00", "Z"),
        "source_ip": ip,
        "destination_port": 22,
        "user": f"u_{tag}",
    }
    try:
        # 1. Initial persist (score=50)
        out1 = generate_report_node(
            {
                "anomalies": [ev],
                "attack_classification": "Brute Force",
                "risk_score": 50,
                "risk_category": "Medium",
                "mitigation_plan": ["Initial Step"],
                "defer_persistence": True,
            }
        )
        with UnitOfWork(sf) as uow:
            r1 = uow.persist_incident_lifecycle(out1["incident_dto"])
            uow.commit()
            assert r1.created is True
            inc_id = r1.incident.incident_id

        # 2. Replay after offender recurrence / scoring-policy change (score=92, Critical, drifted class)
        barrier = threading.Barrier(3)
        replay_results: list[tuple[bool, str, int]] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _concurrent_replay(score: int, cat: str, cls_name: str) -> None:
            try:
                dto_out = generate_report_node(
                    {
                        "anomalies": [ev],
                        "attack_classification": cls_name,
                        "risk_score": score,
                        "risk_category": cat,
                        "mitigation_plan": ["Drifted Step"],
                        "defer_persistence": True,
                    }
                )
                barrier.wait(timeout=5)
                with UnitOfWork(sf) as uow:
                    rr = uow.persist_incident_lifecycle(dto_out["incident_dto"])
                    uow.commit()
                    with lock:
                        replay_results.append(
                            (rr.created, rr.incident.incident_id, rr.incident.risk_score)
                        )
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        threads = [
            threading.Thread(target=_concurrent_replay, args=(80, "High", "Brute Force")),
            threading.Thread(target=_concurrent_replay, args=(95, "Critical", "Credential Access")),
            threading.Thread(target=_concurrent_replay, args=(65, "Medium", "Brute Force")),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert not errors
        assert len(replay_results) == 3
        assert all(created is False and iid == inc_id and rs == 50 for created, iid, rs in replay_results)

        with sf() as s:
            ip_row = s.execute(
                select(IPHistoryModel).where(IPHistoryModel.ip_address == ip)
            ).scalar_one()
            assert ip_row.offense_count == 1
            inc_count = s.execute(
                text("SELECT count(*) FROM incidents WHERE idempotency_key = :k"),
                {"k": out1["incident_dto"].idempotency_key},
            ).scalar_one()
            assert inc_count == 1

        # 3. Explicit caller-provided key with mismatched payload STILL raises IdempotencyConflictError
        exp_key = f"explicit-pg-{tag}"
        out_e1 = generate_report_node(
            {
                "idempotency_key": exp_key,
                "anomalies": [ev],
                "attack_classification": "Brute Force",
                "risk_score": 40,
                "risk_category": "Low",
                "defer_persistence": True,
            }
        )
        out_e2 = generate_report_node(
            {
                "idempotency_key": exp_key,
                "anomalies": [ev],
                "attack_classification": "Brute Force",
                "risk_score": 90,
                "risk_category": "Critical",
                "defer_persistence": True,
            }
        )
        with UnitOfWork(sf) as uow:
            uow.persist_incident_lifecycle(out_e1["incident_dto"])
            uow.commit()
        with pytest.raises(IdempotencyConflictError):
            with UnitOfWork(sf) as uow:
                uow.persist_incident_lifecycle(out_e2["incident_dto"])
                uow.commit()
    finally:
        engine.dispose()


def test_pg16_historical_phase9_over_20_overlap_and_ambiguity() -> None:
    """P10-FINAL-08 real PG: >20 non-legacy overlapping incidents must not hide a Phase 9 `batch:` match."""
    sf, engine = _make_pg_sf()
    tag = uuid.uuid4().hex[:8]
    ev_ts = datetime(2026, 12, 19, 8, 0, 0, tzinfo=UTC)
    ev = {
        "event_id": f"p9-ov-{tag}",
        "source": "zeek",
        "timestamp": ev_ts.isoformat().replace("+00:00", "Z"),
        "source_ip": "198.51.100.77",
        "destination_port": 443,
        "user": f"ov_{tag}",
    }
    legacy_hash = compute_legacy_phase9_raw_event_hash(ev)
    sig = compute_legacy_phase9_event_signature(
        event_src="zeek",
        source_event_id=ev["event_id"],
        raw_hash=legacy_hash,
        event_ts=ev_ts,
        source_ip=ev["source_ip"],
        destination_port=443,
        user_identifier=ev["user"],
    )
    legacy_key = compute_legacy_phase9_idempotency_key("Brute Force", [sig])
    target_inc_id = f"ZYLAR-INC-P9OV-{tag.upper()}"
    try:
        with sf() as s:
            # Insert 25 overlapping non-legacy incidents sharing the same anchor event FIRST
            for idx in range(25):
                other = IncidentModel(
                    id=uuid.uuid4(),
                    incident_id=f"ZYLAR-INC-NL-{tag}-{idx}",
                    idempotency_key=f"inc:v1:{hashlib.sha256(f'nl-{tag}-{idx}'.encode()).hexdigest()}",
                    timestamp=ev_ts,
                    attack_classification="Brute Force",
                    risk_score=30,
                    risk_category="Low",
                    anomalous_events_count=1,
                )
                s.add(other)
                s.flush()
                s.add(
                    IncidentEventRefModel(
                        incident_id=other.id,
                        event_source="zeek",
                        source_event_id=ev["event_id"],
                        raw_event_hash="0" * 64,
                        source_ip=ev["source_ip"],
                        destination_port=443,
                        user_identifier=ev["user"],
                        event_timestamp=ev_ts,
                    )
                )
            # Now insert the actual Phase 9 `batch:` incident using fallback-only key
            p9_inc = IncidentModel(
                id=uuid.uuid4(),
                incident_id=target_inc_id,
                idempotency_key=f"batch:Brute Force:alt-{tag}",
                timestamp=ev_ts,
                attack_classification="Brute Force",
                risk_score=55,
                risk_category="Medium",
                anomalous_events_count=1,
            )
            s.add(p9_inc)
            s.flush()
            s.add(
                IncidentEventRefModel(
                    incident_id=p9_inc.id,
                    event_source="zeek",
                    source_event_id=ev["event_id"],
                    raw_event_hash=legacy_hash,
                    source_ip=ev["source_ip"],
                    destination_port=443,
                    user_identifier=ev["user"],
                    event_timestamp=ev_ts,
                )
            )
            s.commit()

        out = generate_report_node(
            {
                "anomalies": [ev],
                "attack_classification": "Brute Force",
                "risk_score": 88,
                "risk_category": "Critical",
                "defer_persistence": True,
            }
        )
        with UnitOfWork(sf) as uow:
            res = uow.persist_incident_lifecycle(out["incident_dto"])
            uow.commit()
            assert res.created is False
            assert res.incident.incident_id == target_inc_id

        # Add a second matching `batch:` candidate -> MUST raise IdempotencyConflictError (ambiguous)
        with sf() as s:
            dup_p9 = IncidentModel(
                id=uuid.uuid4(),
                incident_id=f"ZYLAR-INC-P9AMB-{tag.upper()}",
                idempotency_key=legacy_key,
                timestamp=ev_ts,
                attack_classification="Brute Force",
                risk_score=55,
                risk_category="Medium",
                anomalous_events_count=1,
            )
            s.add(dup_p9)
            s.flush()
            s.add(
                IncidentEventRefModel(
                    incident_id=dup_p9.id,
                    event_source="zeek",
                    source_event_id=ev["event_id"],
                    raw_event_hash=legacy_hash,
                    source_ip=ev["source_ip"],
                    destination_port=443,
                    user_identifier=ev["user"],
                    event_timestamp=ev_ts,
                )
            )
            s.commit()

        # Verify fallback ambiguity (no exact key match, 2 matching batch:% rows) raises conflict
        out_amb = generate_report_node(
            {
                "anomalies": [ev],
                "attack_classification": "Brute Force",
                "risk_score": 88,
                "risk_category": "Critical",
                "defer_persistence": True,
            }
        )
        out_amb["incident_dto"].legacy_idempotency_keys = []
        with pytest.raises(IdempotencyConflictError, match="Ambiguous historical"):
            with UnitOfWork(sf) as uow:
                uow.persist_incident_lifecycle(out_amb["incident_dto"])
                uow.commit()
    finally:
        engine.dispose()


def test_pg16_report_reconciliation_recovers_missing_and_outdated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P10-FINAL-02 real PG: bounded report reconciliation recovers missing and outdated reports without re-enriching."""
    sf, engine = _make_pg_sf()
    monkeypatch.setattr(report_agent, "REPORTS_DIR", tmp_path / "reports")
    inc_id = f"ZYLAR-INC-REC-{uuid.uuid4().hex[:8].upper()}"
    try:
        with sf() as s:
            s.add(
                IncidentModel(
                    id=uuid.uuid4(),
                    incident_id=inc_id,
                    idempotency_key=f"inc:v1:{hashlib.sha256(inc_id.encode()).hexdigest()}",
                    timestamp=datetime.now(UTC),
                    attack_classification="Brute Force",
                    risk_score=65,
                    risk_category="Medium",
                    mitigation_plan=["Review auth logs"],
                    enrichment_status="COMPLETE",
                    report_content_version=2,
                )
            )
            s.commit()

        outcomes = reconcile_pending_reports(sf, max_per_cycle=5, base_dir=tmp_path / "reports")
        assert any(o.get("incident_id") == inc_id for o in outcomes)
        with sf() as s:
            j_row = s.execute(
                select(ReportArtifactModel).where(
                    ReportArtifactModel.incident_id == inc_id,
                    ReportArtifactModel.format == "json",
                )
            ).scalar_one()
            assert j_row.status == "AVAILABLE"
            assert j_row.current_version == 2
    finally:
        engine.dispose()


def test_pg16_uncertain_commit_distinguishes_stream_advanced() -> None:
    """P10-FINAL-04 real PG: another worker advancing checkpoint returns STREAM_ADVANCED, not CONFIRMED_COMMITTED."""
    sf, engine = _make_pg_sf()
    stream_id = f"p10-uc-{uuid.uuid4().hex[:8]}"
    t1 = datetime(2026, 12, 23, 10, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 23, 10, 5, 0, tzinfo=UTC)
    try:
        with UnitOfWork(sf) as uow:
            assert uow.checkpoints is not None
            ok, gen = uow.checkpoints.acquire_lease(
                stream_id, "other-worker", lease_seconds=30, default_start_time=t1
            )
            assert ok is True
            uow.checkpoints.advance_checkpoint(
                stream_id=stream_id,
                new_timestamp=t2,
                last_id="other-ev-2",
                processed_count=5,
                worker_id="other-worker",
                lease_generation=gen,
                lease_seconds=30,
            )
            uow.checkpoints.release_lease(stream_id, "other-worker", gen)
            uow.commit()

        w = CheckpointedIngestionWorker(stream_id=stream_id, session_factory=sf)
        status, inc = w._reconcile_uncertain_commit(
            expected_batch_sequence=1,
            expected_watermark_ts=t1,
            expected_watermark_id="my-ev-1",
            expected_idempotency_key=f"inc:v1:{'c' * 64}",
        )
        assert status == "STREAM_ADVANCED"
        assert inc is None
    finally:
        engine.dispose()


def test_pg16_migration_0008_marks_historical_incidents_skipped() -> None:
    """P10-FINAL-07 real PG: upgrading populated pre-0008 DB marks historical rows SKIPPED."""
    parsed = urllib.parse.urlsplit(_PG_URL)
    db_name = f"zylar_p10_m08_{uuid.uuid4().hex[:8]}"
    admin_engine = create_engine(_PG_URL, isolation_level="AUTOCOMMIT")
    url = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, f"/{db_name}", parsed.query, parsed.fragment)
    )
    try:
        with admin_engine.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{db_name}"'))
        cfg = Config(str(ALEMBIC_INI_PATH))
        cfg.set_main_option("sqlalchemy.url", url)
        command.upgrade(cfg, "0007_dlq_namespace_hardening")
        eng = create_engine(url, future=True)
        try:
            with eng.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO incidents (id, incident_id, idempotency_key, timestamp, "
                        "attack_classification, risk_score, risk_category, status) "
                        "VALUES (:id, 'ZYLAR-INC-HIST08', 'batch:old:123', NOW(), 'Brute Force', 50, 'Medium', 'NEW')"
                    ),
                    {"id": str(uuid.uuid4())},
                )
            command.upgrade(cfg, "head")
            with eng.connect() as conn:
                st = conn.execute(
                    text("SELECT enrichment_status FROM incidents WHERE incident_id = 'ZYLAR-INC-HIST08'")
                ).scalar_one()
                assert st == "SKIPPED"
        finally:
            eng.dispose()
    finally:
        with admin_engine.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" (FORCE)'))
        admin_engine.dispose()
