from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from agents.log_analyzer import analyze_logs_node
from agents.report_agent import generate_report_node
from elasticsearch import Elasticsearch
from sqlalchemy import create_engine, select, text

from zylar.core.settings import Settings, get_settings
from zylar.ingestion.elasticsearch_index import ensure_elasticsearch_index
from zylar.ingestion.engine import CheckpointedIngestionWorker
from zylar.persistence.database import DatabaseManager
from zylar.persistence.exceptions import StaleLeaseError
from zylar.persistence.models import IncidentEventRefModel, IncidentModel
from zylar.persistence.unit_of_work import UnitOfWork


def _check_postgres_availability() -> tuple[bool, str]:
    settings = get_settings()
    try:
        engine = create_engine(str(settings.database_url), connect_args={"connect_timeout": 2})
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        engine.dispose()
        return True, ""
    except Exception as exc:
        return False, str(exc)


def _check_elasticsearch_availability() -> tuple[bool, str]:
    settings = get_settings()
    es: Elasticsearch | None = None
    try:
        es = Elasticsearch(**settings.elasticsearch_client_kwargs)
        if es.ping():
            return True, ""
        return False, "Elasticsearch ping returned False"
    except Exception as exc:
        return False, str(exc)
    finally:
        if es is not None:
            try:
                es.close()
            except Exception:
                pass


_IS_STRICT_PG = os.environ.get("ZYLAR_REQUIRE_POSTGRES", "").strip().lower() in (
    "1",
    "true",
    "yes",
) or os.environ.get("CI", "").strip().lower() in ("1", "true", "yes")
_IS_STRICT_ES = os.environ.get("ZYLAR_REQUIRE_ELASTICSEARCH", "").strip().lower() in (
    "1",
    "true",
    "yes",
) or os.environ.get("CI", "").strip().lower() in ("1", "true", "yes")

_PG_AVAILABLE, _PG_ERROR = _check_postgres_availability()
_ES_AVAILABLE, _ES_ERROR = _check_elasticsearch_availability()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.postgres,
    pytest.mark.skipif(
        (not _IS_STRICT_PG and not _PG_AVAILABLE)
        or (not _IS_STRICT_ES and not _ES_AVAILABLE),
        reason=(
            f"Real PostgreSQL/Elasticsearch required "
            f"(pg_ok={_PG_AVAILABLE}: {_PG_ERROR}; es_ok={_ES_AVAILABLE}: {_ES_ERROR})"
        ),
    ),
]


@pytest.fixture(scope="module", autouse=True)
def enforce_real_backends():
    if _IS_STRICT_PG and not _PG_AVAILABLE:
        pytest.fail(f"Strict PostgreSQL required but unreachable: {_PG_ERROR}")
    if _IS_STRICT_ES and not _ES_AVAILABLE:
        pytest.fail(f"Strict Elasticsearch required but unreachable: {_ES_ERROR}")


@pytest.fixture(scope="module")
def db_manager() -> Iterator[DatabaseManager]:
    settings = get_settings()
    mgr = DatabaseManager(settings)
    try:
        yield mgr
    finally:
        mgr.dispose()


@pytest.fixture(scope="module")
def session_factory(db_manager: DatabaseManager):
    return db_manager.session_factory


@pytest.fixture(scope="module")
def es_client() -> Iterator[Elasticsearch]:
    settings = get_settings()
    es = Elasticsearch(**settings.elasticsearch_client_kwargs)
    try:
        yield es
    finally:
        es.close()


@pytest.fixture
def isolated_env(db_manager: DatabaseManager, es_client: Elasticsearch) -> Iterator[dict[str, Any]]:
    run_id = uuid.uuid4().hex[:10]
    index_name = f"zylar-test-cp-{run_id}"
    stream_id = f"test-es-cp-{run_id}"
    inc_prefix = f"ZYLAR-INC-ESCP-{run_id}"
    idem_prefix = f"test-escp-{run_id}"
    test_ip = f"198.51.100.{int(run_id[:2], 16) % 200 + 10}"
    test_user = f"test_escp_user_{run_id}"

    ensure_elasticsearch_index(es_client, index_name, verify_only=False)
    base_settings = get_settings()
    test_settings: Settings = base_settings.model_copy(update={"elasticsearch_index": index_name})

    def _cleanup_pg() -> None:
        with db_manager.engine.connect() as conn:
            with conn.begin():
                conn.execute(
                    text("DELETE FROM audit_logs WHERE correlation_id LIKE :p"),
                    {"p": f"{idem_prefix}%"},
                )
                conn.execute(
                    text(
                        "DELETE FROM incidents WHERE incident_id LIKE :ipfx "
                        "OR idempotency_key LIKE :kpfx"
                    ),
                    {"ipfx": f"{inc_prefix}%", "kpfx": f"{idem_prefix}%"},
                )
                conn.execute(text("DELETE FROM ip_history WHERE ip_address = :ip"), {"ip": test_ip})
                conn.execute(text("DELETE FROM user_history WHERE username = :u"), {"u": test_user})
                conn.execute(
                    text("DELETE FROM dead_letter_events WHERE stream_id = :s"),
                    {"s": stream_id},
                )
                conn.execute(
                    text("DELETE FROM ingestion_checkpoints WHERE stream_id = :s"),
                    {"s": stream_id},
                )

    _cleanup_pg()
    try:
        yield {
            "index_name": index_name,
            "stream_id": stream_id,
            "inc_prefix": inc_prefix,
            "idem_prefix": idem_prefix,
            "test_ip": test_ip,
            "test_user": test_user,
            "settings": test_settings,
        }
    finally:
        _cleanup_pg()
        try:
            if es_client.indices.exists(index=index_name):
                es_client.indices.delete(index=index_name)
        except Exception:
            pass


def _index_events(
    es_client: Elasticsearch,
    index_name: str,
    events: list[dict[str, Any]],
) -> None:
    for ev in events:
        es_client.index(index=index_name, id=ev["event_id"], document=ev, refresh="wait_for")


def _make_event(
    event_id: str,
    timestamp_iso: str,
    *,
    source_ip: str,
    user: str,
) -> dict[str, Any]:
    return {
        "timestamp": timestamp_iso,
        "event_id": event_id,
        "event_type": "authentication",
        "source": "ssh-auth",
        "source_ip": source_ip,
        "destination_port": 22,
        "user": user,
        "status": "failed",
        "details": f"Failed login for {event_id}",
    }


def test_real_es_timestamp_collision_batch_size_1_processes_all_three_events(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Reproduces the exact 18:10:00.123900 / .123100 / 18:10:01.000000 collision with batch_size=1."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    events = [
        _make_event("ev-a", "2026-12-21T18:10:00.123900Z", source_ip=test_ip, user=test_user),
        _make_event("ev-b", "2026-12-21T18:10:00.123100Z", source_ip=test_ip, user=test_user),
        _make_event("ev-c", "2026-12-21T18:10:01.000000Z", source_ip=test_ip, user=test_user),
    ]
    _index_events(es_client, index_name, events)

    # Confirm authoritative Elasticsearch sort values match millisecond cursor expectations
    es_raw = es_client.search(
        index=index_name,
        body={
            "query": {"match_all": {}},
            "sort": [
                {"timestamp": {"order": "asc"}},
                {"event_id.keyword": {"order": "asc", "unmapped_type": "keyword"}},
            ],
        },
    )
    es_hits = es_raw["hits"]["hits"]
    assert [(h["_source"]["event_id"], h["sort"][1]) for h in es_hits] == [
        ("ev-a", "ev-a"),
        ("ev-b", "ev-b"),
        ("ev-c", "ev-c"),
    ]
    assert es_hits[0]["sort"][0] == es_hits[1]["sort"][0]

    t_init = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(stream_id, default_start_time=t_init)
        uow.commit()

    processed_ids: list[str] = []

    def _capture_workflow(payload: dict[str, Any]) -> dict[str, Any]:
        for r in payload["raw_logs"]:
            processed_ids.append(r["event_id"])
        return {}

    worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-worker-1",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_capture_workflow,
        batch_size=1,
    )

    r1 = worker.poll_and_process_batch()
    r2 = worker.poll_and_process_batch()
    r3 = worker.poll_and_process_batch()
    r4 = worker.poll_and_process_batch()

    assert (r1.status, r1.events_processed, r1.checkpoint_id) == ("SUCCESS", 1, "ev-a")
    assert (r2.status, r2.events_processed, r2.checkpoint_id) == ("SUCCESS", 1, "ev-b")
    assert (r3.status, r3.events_processed, r3.checkpoint_id) == ("SUCCESS", 1, "ev-c")
    assert (r4.status, r4.events_processed) == ("IDLE", 0)
    assert processed_ids == ["ev-a", "ev-b", "ev-c"]

    expected_ms_a = datetime.fromtimestamp(es_hits[0]["sort"][0] / 1000, tz=UTC)
    expected_ms_c = datetime.fromtimestamp(es_hits[2]["sort"][0] / 1000, tz=UTC)
    assert r1.checkpoint_timestamp == expected_ms_a
    assert r2.checkpoint_timestamp == expected_ms_a
    assert r3.checkpoint_timestamp == expected_ms_c


def test_real_es_colliding_batches_and_worker_restart(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Tests multiple same-millisecond events across batch boundaries and a worker restart."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    events = [
        _make_event("ev-1", "2026-12-21T18:10:00.123950Z", source_ip=test_ip, user=test_user),
        _make_event("ev-2", "2026-12-21T18:10:00.123700Z", source_ip=test_ip, user=test_user),
        _make_event("ev-3", "2026-12-21T18:10:00.123300Z", source_ip=test_ip, user=test_user),
        _make_event("ev-4", "2026-12-21T18:10:00.123100Z", source_ip=test_ip, user=test_user),
        _make_event("ev-5", "2026-12-21T18:10:01.250000Z", source_ip=test_ip, user=test_user),
    ]
    _index_events(es_client, index_name, events)

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(
            stream_id, default_start_time=datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
        )
        uow.commit()

    processed: list[str] = []

    def _capture(payload: dict[str, Any]) -> dict[str, Any]:
        for r in payload["raw_logs"]:
            processed.append(r["event_id"])
        return {}

    worker1 = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-restart-1",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_capture,
        batch_size=2,
    )
    b1 = worker1.poll_and_process_batch()
    assert b1.status == "SUCCESS"
    assert b1.events_processed == 2
    assert b1.checkpoint_id == "ev-2"

    # Simulate worker restart mid-collision
    worker2 = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-restart-2",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_capture,
        batch_size=2,
    )
    b2 = worker2.poll_and_process_batch()
    b3 = worker2.poll_and_process_batch()
    b4 = worker2.poll_and_process_batch()

    assert b2.status == "SUCCESS" and b2.checkpoint_id == "ev-4"
    assert b3.status == "SUCCESS" and b3.checkpoint_id == "ev-5"
    assert b4.status == "IDLE" and b4.events_processed == 0
    assert processed == ["ev-1", "ev-2", "ev-3", "ev-4", "ev-5"]


def test_real_es_existing_microsecond_checkpoint_compatibility(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Existing PostgreSQL checkpoints with microsecond precision resume cleanly without reprocessing."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    events = [
        _make_event("ev-a", "2026-12-21T18:10:00.123900Z", source_ip=test_ip, user=test_user),
        _make_event("ev-b", "2026-12-21T18:10:00.123100Z", source_ip=test_ip, user=test_user),
        _make_event("ev-c", "2026-12-21T18:10:01.000000Z", source_ip=test_ip, user=test_user),
    ]
    _index_events(es_client, index_name, events)

    # Pre-seed legacy microsecond checkpoint (18:10:00.123900, ev-a) directly
    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(
            stream_id,
            default_start_time=datetime(2026, 12, 21, 18, 10, 0, 123900, tzinfo=UTC),
        )
        acq, gen = uow.checkpoints.acquire_lease(stream_id, "legacy-worker")
        assert acq is True
        uow.checkpoints.advance_checkpoint(
            stream_id=stream_id,
            new_timestamp=datetime(2026, 12, 21, 18, 10, 0, 123900, tzinfo=UTC),
            last_id="ev-a",
            processed_count=1,
            worker_id="legacy-worker",
            lease_generation=gen,
        )
        uow.checkpoints.release_lease(stream_id, "legacy-worker", gen)
        uow.commit()

    processed: list[str] = []

    def _capture(payload: dict[str, Any]) -> dict[str, Any]:
        for r in payload["raw_logs"]:
            processed.append(r["event_id"])
        return {}

    worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="upgraded-worker",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_capture,
        batch_size=1,
    )

    r1 = worker.poll_and_process_batch()
    r2 = worker.poll_and_process_batch()
    r3 = worker.poll_and_process_batch()

    assert (r1.status, r1.checkpoint_id) == ("SUCCESS", "ev-b")
    assert (r2.status, r2.checkpoint_id) == ("SUCCESS", "ev-c")
    assert (r3.status, r3.events_processed) == ("IDLE", 0)
    assert processed == ["ev-b", "ev-c"]

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        cp = uow.checkpoints.get(stream_id)
        assert cp is not None
        assert cp.events_processed_count == 3
        assert cp.last_processed_id == "ev-c"
        assert cp.last_processed_timestamp == datetime(2026, 12, 21, 18, 10, 1, 0, tzinfo=UTC)


def test_real_es_preserves_full_microsecond_event_timestamps_in_incidents(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Cursor normalizes to ms while incident references preserve original microsecond precision."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    inc_prefix = isolated_env["inc_prefix"]
    idem_prefix = isolated_env["idem_prefix"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    events = [
        _make_event("ev-a", "2026-12-21T18:10:00.123900Z", source_ip=test_ip, user=test_user),
        _make_event("ev-b", "2026-12-21T18:10:00.123100Z", source_ip=test_ip, user=test_user),
    ]
    _index_events(es_client, index_name, events)

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(
            stream_id, default_start_time=datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
        )
        uow.commit()

    def _deferred_incident_invoker(payload: dict[str, Any]) -> dict[str, Any]:
        analyzed = analyze_logs_node({"raw_logs": payload["raw_logs"]})
        parsed = analyzed["parsed_events"]
        ev_id = parsed[0]["event_id"]
        res = generate_report_node(
            {
                "candidate_incident_id": f"{inc_prefix}-{ev_id}",
                "anomalies": parsed,
                "attack_classification": "Brute Force",
                "risk_score": 70,
                "risk_category": "High",
                "mitigation_plan": ["Monitor source IP"],
                "threat_intel": {},
                "contributing_ips": [test_ip],
                "contributing_users": [test_user],
                "defer_persistence": True,
            }
        )
        dto = res["incident_dto"]
        dto.idempotency_key = f"{idem_prefix}-{ev_id}"
        dto.correlation_id = f"{idem_prefix}-{ev_id}"
        return res

    worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-precision-worker",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_deferred_incident_invoker,
        batch_size=1,
    )

    r1 = worker.poll_and_process_batch()
    r2 = worker.poll_and_process_batch()
    assert r1.status == "SUCCESS"
    assert r2.status == "SUCCESS"

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        cp = uow.checkpoints.get(stream_id)
        assert cp is not None
        assert cp.last_processed_timestamp == datetime(2026, 12, 21, 18, 10, 0, 123000, tzinfo=UTC)
        assert cp.last_processed_id == "ev-b"

        refs = (
            uow.session.execute(
                select(IncidentEventRefModel)
                .join(IncidentModel, IncidentEventRefModel.incident_id == IncidentModel.id)
                .where(IncidentModel.idempotency_key.like(f"{idem_prefix}%"))
            )
            .scalars()
            .all()
        )
        by_id = {ref.source_event_id: ref.event_timestamp for ref in refs}
        assert by_id["ev-a"] == datetime(2026, 12, 21, 18, 10, 0, 123900, tzinfo=UTC)
        assert by_id["ev-b"] == datetime(2026, 12, 21, 18, 10, 0, 123100, tzinfo=UTC)


def test_real_es_transaction_failure_and_lease_fencing_preserved(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Transaction failures do not advance checkpoint and lease fencing remains strictly enforced."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    events = [
        _make_event("ev-a", "2026-12-21T18:10:00.123900Z", source_ip=test_ip, user=test_user),
        _make_event("ev-b", "2026-12-21T18:10:00.123100Z", source_ip=test_ip, user=test_user),
    ]
    _index_events(es_client, index_name, events)

    t_ms = datetime(2026, 12, 21, 18, 10, 0, 123000, tzinfo=UTC)
    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(stream_id, default_start_time=t_ms)
        acq, gen = uow.checkpoints.acquire_lease(stream_id, "seed-worker")
        assert acq is True
        uow.checkpoints.advance_checkpoint(
            stream_id=stream_id,
            new_timestamp=t_ms,
            last_id="ev-a",
            processed_count=1,
            worker_id="seed-worker",
            lease_generation=gen,
        )
        uow.checkpoints.release_lease(stream_id, "seed-worker", gen)
        uow.commit()

    # 1. Failing workflow must NOT advance checkpoint
    failing_worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="failing-worker",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=lambda _p: (_ for _ in ()).throw(RuntimeError("simulated tx failure")),
        batch_size=1,
    )
    fail_res = failing_worker.poll_and_process_batch()
    assert fail_res.status == "TRANSIENT_FAILURE"

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        cp = uow.checkpoints.get(stream_id)
        assert cp is not None
        assert cp.last_processed_timestamp == t_ms
        assert cp.last_processed_id == "ev-a"
        assert cp.events_processed_count == 1
        assert cp.retry_count == 1
        assert cp.status == "RETRYING"
        cp.next_retry_at = datetime.now(UTC) - timedelta(seconds=1)
        uow.commit()

    # 2. Active lease blocks competing worker and stale generation is fenced
    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        acq_holder, gen_holder = uow.checkpoints.acquire_lease(
            stream_id, "holder-worker", lease_seconds=60
        )
        assert acq_holder is True
        uow.commit()

    contender = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="contender-worker",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=lambda _p: {},
        batch_size=1,
    )
    contend_res = contender.poll_and_process_batch()
    assert contend_res.status == "LEASE_NOT_ACQUIRED"

    with pytest.raises(StaleLeaseError):
        with UnitOfWork(session_factory) as uow:
            assert uow.checkpoints is not None
            uow.checkpoints.advance_checkpoint(
                stream_id=stream_id,
                new_timestamp=t_ms,
                last_id="ev-b",
                processed_count=1,
                worker_id="holder-worker",
                lease_generation=gen_holder - 1,
            )
            uow.commit()

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        assert uow.checkpoints.release_lease(stream_id, "holder-worker", gen_holder) is True
        uow.commit()

    ok_res = contender.poll_and_process_batch()
    assert ok_res.status == "SUCCESS"
    assert ok_res.checkpoint_id == "ev-b"


def test_real_es_poison_pill_uses_own_sort_timestamp_never_hybrid_cursor(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Poison event with integer timestamp at 18:10:00 must not combine with 18:10:05 valid cursor."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    t_poison_ms = int(datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC).timestamp() * 1000)
    poison_doc = {
        "timestamp": t_poison_ms,  # Valid ES date (epoch ms), rejected by parse_event_timestamp
        "event_id": "ev-zz-poison",
        "event_type": "authentication",
        "source": "ssh-auth",
        "source_ip": test_ip,
        "destination_port": 22,
        "user": test_user,
        "status": "failed",
        "details": "Integer timestamp poison event",
    }
    valid_1 = _make_event("ev-01", "2026-12-21T18:10:05.000000Z", source_ip=test_ip, user=test_user)
    valid_2 = _make_event("ev-02", "2026-12-21T18:10:05.000000Z", source_ip=test_ip, user=test_user)
    _index_events(es_client, index_name, [poison_doc, valid_1, valid_2])

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(
            stream_id, default_start_time=datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
        )
        uow.commit()

    processed: list[str] = []

    def _capture(payload: dict[str, Any]) -> dict[str, Any]:
        for r in payload["raw_logs"]:
            processed.append(r["event_id"])
        return {}

    worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-poison-worker",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_capture,
        batch_size=2,
    )

    b1 = worker.poll_and_process_batch()
    b2 = worker.poll_and_process_batch()
    b3 = worker.poll_and_process_batch()

    assert b1.status == "SUCCESS"
    assert b1.dead_letters_count == 1
    assert b1.events_processed == 1
    assert b1.checkpoint_id == "ev-01"
    assert b1.checkpoint_timestamp == datetime(2026, 12, 21, 18, 10, 5, 0, tzinfo=UTC)
    assert b2.status == "SUCCESS"
    assert b2.events_processed == 1
    assert b2.checkpoint_id == "ev-02"
    assert b3.status == "IDLE"
    assert processed == ["ev-01", "ev-02"]


def test_real_es_mixed_poison_page_boundaries_and_restart_continuation(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Tests malformed hits before/after valid hits, mixed timestamps, page boundaries, and restart."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    t0_ms = int(datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC).timestamp() * 1000)
    t1_ms = int(datetime(2026, 12, 21, 18, 10, 2, 0, tzinfo=UTC).timestamp() * 1000)
    poison_before = {
        "timestamp": t0_ms,
        "event_id": "ev-01-poison",
        "event_type": "authentication",
        "source": "ssh-auth",
        "source_ip": test_ip,
        "user": test_user,
        "status": "failed",
        "details": "Poison before valid",
    }
    valid_same_ms = _make_event(
        "ev-02-valid", "2026-12-21T18:10:00.000500Z", source_ip=test_ip, user=test_user
    )
    valid_later = _make_event(
        "ev-03-valid", "2026-12-21T18:10:02.000250Z", source_ip=test_ip, user=test_user
    )
    poison_after = {
        "timestamp": t1_ms,
        "event_id": "ev-04-poison",
        "event_type": "authentication",
        "source": "ssh-auth",
        "source_ip": test_ip,
        "user": test_user,
        "status": "failed",
        "details": "Poison after valid",
    }
    _index_events(es_client, index_name, [poison_before, valid_same_ms, valid_later, poison_after])

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(
            stream_id, default_start_time=datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
        )
        uow.commit()

    processed: list[str] = []

    def _capture(payload: dict[str, Any]) -> dict[str, Any]:
        for r in payload["raw_logs"]:
            processed.append(r["event_id"])
        return {}

    w1 = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-mixed-1",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_capture,
        batch_size=2,
    )
    b1 = w1.poll_and_process_batch()
    assert b1.status == "SUCCESS"
    assert b1.events_processed == 1
    assert b1.dead_letters_count == 1
    assert b1.checkpoint_id == "ev-02-valid"

    # Restart with a new worker instance across page boundary
    w2 = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-mixed-2",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=_capture,
        batch_size=1,
    )
    b2 = w2.poll_and_process_batch()
    b3 = w2.poll_and_process_batch()
    b4 = w2.poll_and_process_batch()

    assert b2.status == "SUCCESS" and b2.events_processed == 1 and b2.checkpoint_id == "ev-03-valid"
    assert (
        b3.status == "QUARANTINED"
        and b3.dead_letters_count == 1
        and b3.checkpoint_id == "ev-04-poison"
    )
    assert b4.status == "IDLE"
    assert processed == ["ev-02-valid", "ev-03-valid"]


def test_real_es_malformed_hit_missing_event_id_fails_safely_without_fabricating_cursor(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Real ES hit with integer timestamp and missing event_id (sort[1] is None) must not fabricate cursor."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t0_ms = int(t0.timestamp() * 1000)
    poison_missing_id = {
        "timestamp": t0_ms,
        "event_type": "authentication",
        "source": "ssh-auth",
        "source_ip": test_ip,
        "user": test_user,
        "status": "failed",
        "details": "Malformed timestamp and missing event_id",
    }
    es_client.index(
        index=index_name, id="es-doc-missing-eid", document=poison_missing_id, refresh="wait_for"
    )

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(stream_id, default_start_time=t0)
        uow.commit()

    worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-missing-eid-worker",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=lambda _p: {},
        batch_size=1,
    )
    res = worker.poll_and_process_batch()
    assert res.status == "TRANSIENT_FAILURE"
    assert res.checkpoint_timestamp == t0
    assert res.checkpoint_id is None

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        cp = uow.checkpoints.get(stream_id)
        assert cp is not None
        assert cp.last_processed_timestamp == t0
        assert cp.last_processed_id is None
        assert cp.retry_count == 1


def test_real_es_mixed_batch_missing_event_id_poison_preserves_checkpoint_until_resolved(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Real ES mixed batch containing a malformed doc without event_id (sort[1] is None) preserves checkpoint across retries and restarts cleanly."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t_poison = datetime(2026, 12, 21, 18, 10, 1, 0, tzinfo=UTC)
    t_valid = datetime(2026, 12, 21, 18, 10, 2, 0, tzinfo=UTC)

    # Real ES allows JSON date arrays in a date-mapped field while omiting event_id produces sort=[ms, None]
    es_client.index(
        index=index_name,
        id="es-doc-mixed-list-ts-no-eid",
        document={
            "timestamp": [t_poison.isoformat(), (t_poison + timedelta(seconds=1)).isoformat()],
            "event_type": "authentication",
            "source": "ssh-auth",
            "source_ip": test_ip,
            "user": test_user,
            "status": "failed",
        },
        refresh="wait_for",
    )
    es_client.index(
        index=index_name,
        id="es-doc-mixed-valid-after",
        document={
            "event_id": "ev-mixed-valid-after",
            "timestamp": t_valid.isoformat(),
            "event_type": "authentication",
            "source": "ssh-auth",
            "source_ip": test_ip,
            "user": test_user,
            "status": "failed",
        },
        refresh="wait_for",
    )

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(stream_id, default_start_time=t0)
        uow.commit()

    processed: list[str] = []
    worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-mixed-unverifiable-1",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=lambda p: processed.extend(r["event_id"] for r in p["raw_logs"]) or {},
        batch_size=10,
    )

    # Poll 1 & 2: repeated failures preserve checkpoint and zero processed incidents/quarantine
    res1 = worker.poll_and_process_batch()
    assert res1.status == "TRANSIENT_FAILURE"
    assert res1.checkpoint_timestamp == t0
    assert res1.checkpoint_id is None
    assert processed == []

    # Bypass cooldown for deterministic retry verification
    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        cp = uow.checkpoints.get(stream_id)
        assert cp is not None
        assert cp.status == "RETRYING"
        assert cp.retry_count == 1
        assert uow.checkpoints.get_dead_letter_count(stream_id) == 0
        cp.next_retry_at = datetime.now(UTC) - timedelta(seconds=1)
        uow.commit()

    res2 = worker.poll_and_process_batch()
    assert res2.status == "TRANSIENT_FAILURE"
    assert res2.checkpoint_timestamp == t0
    assert processed == []

    # Remediate the ES document (supply authentic event_id keyword so ES emits (sort_ts, sort_id))
    es_client.index(
        index=index_name,
        id="es-doc-mixed-list-ts-no-eid",
        document={
            "event_id": "ev-mixed-remediated-poison",
            "timestamp": [t_poison.isoformat(), (t_poison + timedelta(seconds=1)).isoformat()],
            "event_type": "authentication",
            "source": "ssh-auth",
            "source_ip": test_ip,
            "user": test_user,
            "status": "failed",
        },
        refresh="wait_for",
    )

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        cp = uow.checkpoints.get(stream_id)
        assert cp is not None
        assert cp.retry_count == 2
        cp.next_retry_at = datetime.now(UTC) - timedelta(seconds=1)
        uow.commit()

    # Restart with fresh worker instance -> mixed batch now succeeds, quarantines poison, advances cleanly
    restarted_worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-mixed-unverifiable-2",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=lambda p: processed.extend(r["event_id"] for r in p["raw_logs"]) or {},
        batch_size=10,
    )
    res3 = restarted_worker.poll_and_process_batch()
    assert res3.status == "SUCCESS"
    assert res3.events_processed == 1
    assert res3.dead_letters_count == 1
    assert res3.checkpoint_timestamp == t_valid
    assert res3.checkpoint_id == "ev-mixed-valid-after"
    assert processed == ["ev-mixed-valid-after"]
    assert restarted_worker.poll_and_process_batch().status == "IDLE"


def test_real_es_valid_hit_missing_event_id_uses_reconstructed_cursor_cleanly(
    es_client: Elasticsearch,
    session_factory,
    isolated_env: dict[str, Any],
):
    """Real ES valid event without event_id (sort[1] is None) advances via reconstructed _id fallback without looping."""
    index_name = isolated_env["index_name"]
    stream_id = isolated_env["stream_id"]
    test_ip = isolated_env["test_ip"]
    test_user = isolated_env["test_user"]
    test_settings = isolated_env["settings"]

    t0 = datetime(2026, 12, 21, 18, 10, 0, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 21, 18, 10, 3, 0, tzinfo=UTC)
    es_client.index(
        index=index_name,
        id="es-valid-doc-no-eid",
        document={
            "timestamp": t1.isoformat(),
            "event_type": "authentication",
            "source": "ssh-auth",
            "source_ip": test_ip,
            "user": test_user,
            "status": "failed",
        },
        refresh="wait_for",
    )

    with UnitOfWork(session_factory) as uow:
        assert uow.checkpoints is not None
        uow.checkpoints.get_or_create(stream_id, default_start_time=t0)
        uow.commit()

    worker = CheckpointedIngestionWorker(
        stream_id=stream_id,
        worker_id="es-cp-valid-missing-eid",
        es_client=es_client,
        settings=test_settings,
        session_factory=session_factory,
        workflow_invoker=lambda _p: {},
        batch_size=10,
    )
    res1 = worker.poll_and_process_batch()
    assert res1.status == "SUCCESS"
    assert res1.events_processed == 1
    assert res1.checkpoint_timestamp == t1
    assert res1.checkpoint_id == "es-valid-doc-no-eid"

    res2 = worker.poll_and_process_batch()
    assert res2.status == "IDLE"
