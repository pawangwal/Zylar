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
    reset_report_reconciliation_state,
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
    reset_report_reconciliation_state()
    try:
        with sf() as s:
            s.add(
                IncidentModel(
                    id=uuid.uuid4(),
                    incident_id=inc_id,
                    idempotency_key=f"inc:v1:{hashlib.sha256(inc_id.encode()).hexdigest()}",
                    timestamp=datetime(2020, 1, 1, 0, 0, 0, tzinfo=UTC),
                    updated_at=datetime(2020, 1, 1, 0, 0, 0, tzinfo=UTC),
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
    """P10-FINAL-04 / P10-PR-02 real PG: another worker advancing checkpoint returns STREAM_ADVANCED, not OUTCOME_OBSERVED."""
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


def test_pg16_report_reconciliation_fairness_beyond_scan_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P10-PR-01 real PG: older unrecovered incidents are not starved by >25 newer healthy incidents."""
    sf, engine = _make_pg_sf()
    reports_root = tmp_path / "reports"
    reports_root.mkdir()
    monkeypatch.setattr(report_agent, "REPORTS_DIR", reports_root)
    reset_report_reconciliation_state()

    old_inc_id = f"ZYLAR-INC-OLD-{uuid.uuid4().hex[:8].upper()}"
    healthy_ids: list[str] = []
    failing_inc_id = f"ZYLAR-INC-FAIL-{uuid.uuid4().hex[:8].upper()}"
    recover_after_fail_id = f"ZYLAR-INC-NEXT-{uuid.uuid4().hex[:8].upper()}"
    base_time = datetime(2025, 1, 1, 0, 0, 0, tzinfo=UTC)
    created_inc_ids: list[str] = [old_inc_id, failing_inc_id, recover_after_fail_id]

    try:
        with sf() as s:
            # Oldest incident with NO report artifacts (would be missed if limited to newest 25)
            s.add(
                IncidentModel(
                    id=uuid.uuid4(),
                    incident_id=old_inc_id,
                    idempotency_key=f"inc:v1:{hashlib.sha256(old_inc_id.encode()).hexdigest()}",
                    timestamp=base_time,
                    updated_at=base_time,
                    attack_classification="Brute Force",
                    risk_score=70,
                    risk_category="High",
                    mitigation_plan=["Isolate host"],
                    enrichment_status="COMPLETE",
                    report_content_version=1,
                )
            )
            # 30 newer healthy incidents with AVAILABLE v1 JSON/PDF rows and existing files
            for idx in range(30):
                hid = f"ZYLAR-INC-HLTH-{idx:02d}-{uuid.uuid4().hex[:6].upper()}"
                healthy_ids.append(hid)
                created_inc_ids.append(hid)
                ts = base_time + timedelta(minutes=10 + idx)
                s.add(
                    IncidentModel(
                        id=uuid.uuid4(),
                        incident_id=hid,
                        idempotency_key=f"inc:v1:{hashlib.sha256(hid.encode()).hexdigest()}",
                        timestamp=ts,
                        updated_at=ts,
                        attack_classification="Port Scan",
                        risk_score=30,
                        risk_category="Low",
                        mitigation_plan=["Monitor"],
                        enrichment_status="COMPLETE",
                        report_content_version=1,
                    )
                )
                inc_dir = reports_root / hid
                inc_dir.mkdir(parents=True, exist_ok=True)
                for fmt in ("json", "pdf"):
                    digest = hashlib.sha256(f"{hid}:{fmt}".encode()).hexdigest()
                    fname = f"v1.{digest}.{fmt}"
                    (inc_dir / fname).write_bytes(b"{}" if fmt == "json" else b"%PDF-1.4")
                    s.add(
                        ReportArtifactModel(
                            incident_id=hid,
                            format=fmt,
                            status="AVAILABLE",
                            current_version=1,
                            artifact_relpath=f"{hid}/{fname}",
                            content_sha256=digest,
                        )
                    )
            s.commit()

        # Pass 1: older incident behind 30 newer healthy rows MUST be selected and recovered
        outcomes = reconcile_pending_reports(sf, max_per_cycle=2, base_dir=reports_root)
        assert any(o.get("incident_id") == old_inc_id for o in outcomes)

        # Remove a file from one of the healthy incidents to verify rotating bounded scan finds it
        missing_target = healthy_ids[-1]
        for f in (reports_root / missing_target).iterdir():
            f.unlink()
        seen_recovered: set[str] = set()
        for _ in range(10):
            res = reconcile_pending_reports(sf, max_per_cycle=2, base_dir=reports_root)
            for item in res:
                if item.get("incident_id"):
                    seen_recovered.add(str(item["incident_id"]))
            if missing_target in seen_recovered:
                break
        assert missing_target in seen_recovered

        # Persistent failure cooldown: failing_inc_id fails once, next cycle MUST serve recover_after_fail_id
        with sf() as s:
            for idx, cid in enumerate((failing_inc_id, recover_after_fail_id)):
                ts = base_time + timedelta(seconds=1 + idx)
                s.add(
                    IncidentModel(
                        id=uuid.uuid4(),
                        incident_id=cid,
                        idempotency_key=f"inc:v1:{hashlib.sha256(cid.encode()).hexdigest()}",
                        timestamp=ts,
                        updated_at=ts,
                        attack_classification="Brute Force",
                        risk_score=60,
                        risk_category="Medium",
                        mitigation_plan=["Check logs"],
                        enrichment_status="COMPLETE",
                        report_content_version=1,
                    )
                )
            s.commit()

        import zylar.ingestion.enrichment as enrichment_mod

        orig_save = enrichment_mod.save_report_artifacts

        def _flaky_save(content: dict[str, Any], *args: Any, **kwargs: Any) -> dict[str, str]:
            if content.get("incident_id") == failing_inc_id:
                raise RuntimeError("simulated persistent storage failure")
            return orig_save(content, *args, **kwargs)

        monkeypatch.setattr(enrichment_mod, "save_report_artifacts", _flaky_save)
        reset_report_reconciliation_state()
        r1 = reconcile_pending_reports(
            sf, max_per_cycle=1, base_dir=reports_root, failure_cooldown_seconds=60.0
        )
        assert len(r1) == 1 and r1[0].get("status") == "ERROR"
        r2 = reconcile_pending_reports(
            sf, max_per_cycle=1, base_dir=reports_root, failure_cooldown_seconds=60.0
        )
        assert len(r2) == 1 and r2[0].get("incident_id") == recover_after_fail_id
    finally:
        reset_report_reconciliation_state()
        with sf() as s:
            s.execute(
                text("DELETE FROM report_artifacts WHERE incident_id = ANY(:ids)"),
                {"ids": created_inc_ids},
            )
            s.execute(
                text("DELETE FROM incidents WHERE incident_id = ANY(:ids)"),
                {"ids": created_inc_ids},
            )
            s.commit()
        engine.dispose()


def test_pg16_uncertain_commit_outcome_observed_other_worker() -> None:
    """P10-PR-02 real PG: exact durable match committed by another worker returns OUTCOME_OBSERVED."""
    sf, engine = _make_pg_sf()
    stream_id = f"p10-uc-obs-{uuid.uuid4().hex[:8]}"
    inc_id = f"ZYLAR-INC-OBS-{uuid.uuid4().hex[:8].upper()}"
    ikey = f"inc:v1:{hashlib.sha256(inc_id.encode()).hexdigest()}"
    t1 = datetime(2026, 12, 23, 11, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 23, 11, 5, 0, tzinfo=UTC)
    try:
        with UnitOfWork(sf) as uow:
            assert uow.checkpoints is not None
            ok, gen = uow.checkpoints.acquire_lease(
                stream_id, "other-worker", lease_seconds=30, default_start_time=t1
            )
            assert ok is True
            uow._session.add(
                IncidentModel(
                    id=uuid.uuid4(),
                    incident_id=inc_id,
                    idempotency_key=ikey,
                    timestamp=t2,
                    attack_classification="Brute Force",
                    risk_score=65,
                    risk_category="Medium",
                    mitigation_plan=["Review"],
                    enrichment_status="PENDING",
                    report_content_version=1,
                )
            )
            cp = uow.checkpoints.advance_checkpoint(
                stream_id=stream_id,
                new_timestamp=t2,
                last_id="shared-ev-2",
                processed_count=3,
                worker_id="other-worker",
                lease_generation=gen,
                lease_seconds=30,
            )
            expected_seq = int(cp.batch_sequence)
            uow.checkpoints.release_lease(stream_id, "other-worker", gen)
            uow.commit()

        w = CheckpointedIngestionWorker(stream_id=stream_id, session_factory=sf, worker_id="worker-a")
        status, inc = w._reconcile_uncertain_commit(
            expected_batch_sequence=expected_seq,
            expected_watermark_ts=t2,
            expected_watermark_id="shared-ev-2",
            expected_idempotency_key=ikey,
        )
        assert status == "OUTCOME_OBSERVED"
        assert status != "CONFIRMED_COMMITTED"
        assert inc is not None and inc.incident_id == inc_id
    finally:
        with sf() as s:
            s.execute(text("DELETE FROM incidents WHERE incident_id = :id"), {"id": inc_id})
            s.execute(text("DELETE FROM ingestion_checkpoints WHERE stream_id = :s"), {"s": stream_id})
            s.commit()
        engine.dispose()


def test_pg16_historical_phase9_candidate_exhaustion_raises_conflict() -> None:
    """P10-PR-03 real PG: >20 overlapping historical `batch:` incidents raises IdempotencyConflictError."""
    from zylar.persistence.dtos import EventRefData, IncidentCreate

    sf, engine = _make_pg_sf()
    anchor_id = f"ev-exh-{uuid.uuid4().hex[:8]}"
    created_inc_ids: list[str] = []
    base_time = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    try:
        with sf() as s:
            for idx in range(22):
                inc_id = f"ZYLAR-INC-EXH-{idx:02d}-{uuid.uuid4().hex[:6].upper()}"
                created_inc_ids.append(inc_id)
                inc_uuid = uuid.uuid4()
                s.add(
                    IncidentModel(
                        id=inc_uuid,
                        incident_id=inc_id,
                        idempotency_key=f"batch:exh:{anchor_id}:{idx}",
                        timestamp=base_time + timedelta(seconds=idx),
                        created_at=base_time + timedelta(seconds=idx),
                        attack_classification="Unrelated Rule",
                        risk_score=40,
                        risk_category="Medium",
                        mitigation_plan=[],
                        enrichment_status="SKIPPED",
                        report_content_version=1,
                    )
                )
                s.add(
                    IncidentEventRefModel(
                        incident_id=inc_uuid,
                        event_source="elasticsearch",
                        source_event_id=anchor_id,
                        raw_event_hash=hashlib.sha256(f"{anchor_id}:{idx}".encode()).hexdigest(),
                        event_timestamp=base_time + timedelta(seconds=idx),
                    )
                )
            s.commit()

        dto = IncidentCreate(
            incident_id=f"ZYLAR-INC-NEW-{uuid.uuid4().hex[:8].upper()}",
            idempotency_key=f"inc:v1:{'e' * 64}",
            timestamp=base_time,
            attack_classification="Brute Force",
            risk_score=75,
            risk_category="High",
            mitigation_plan=["Block IP"],
            event_refs=[
                EventRefData(
                    event_source="elasticsearch",
                    source_event_id=anchor_id,
                    raw_event_hash=hashlib.sha256(f"{anchor_id}:new".encode()).hexdigest(),
                    event_timestamp=base_time,
                )
            ],
        )
        with UnitOfWork(sf) as uow:
            assert uow.incidents is not None
            with pytest.raises(IdempotencyConflictError, match="Inconclusive historical Phase 9 replay"):
                uow.incidents._find_legacy_phase9_replay(dto)
    finally:
        with sf() as s:
            s.execute(
                text("DELETE FROM incidents WHERE incident_id = ANY(:ids)"),
                {"ids": created_inc_ids},
            )
            s.commit()
        engine.dispose()
