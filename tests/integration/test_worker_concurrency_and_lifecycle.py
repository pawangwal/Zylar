from __future__ import annotations

import concurrent.futures
import os
import threading
import uuid
from collections.abc import Iterator
from datetime import datetime
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine, select, text

from zylar.core.settings import get_settings
from zylar.ingestion.engine import IngestionBatchResult
from zylar.ingestion.runner import IngestionRunner
from zylar.persistence.database import DatabaseManager
from zylar.persistence.models import WorkerInstanceModel
from zylar.persistence.repositories import WorkerInstanceRepository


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


_IS_STRICT = os.environ.get("ZYLAR_REQUIRE_POSTGRES", "").strip().lower() in (
    "1",
    "true",
    "yes",
) or os.environ.get("CI", "").strip().lower() in ("1", "true", "yes")
_PG_AVAILABLE, _PG_ERROR = _check_postgres_availability()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.postgres,
    pytest.mark.skipif(
        not _IS_STRICT and not _PG_AVAILABLE,
        reason=f"PostgreSQL not reachable at configured ZYLAR_DATABASE_URL ({_PG_ERROR})",
    ),
]


@pytest.fixture(scope="module", autouse=True)
def enforce_postgres_availability() -> None:
    if _IS_STRICT and not _PG_AVAILABLE:
        pytest.fail(
            f"Strict verification mode enabled (ZYLAR_REQUIRE_POSTGRES/CI), but PostgreSQL is unreachable: {_PG_ERROR}"
        )


@pytest.fixture(scope="module")
def db_manager() -> Iterator[DatabaseManager]:
    settings = get_settings()
    mgr = DatabaseManager(settings)
    try:
        yield mgr
    finally:
        mgr.dispose()


@pytest.fixture(autouse=True)
def cleanup_test_workers(db_manager: DatabaseManager) -> Iterator[None]:
    def _clean() -> None:
        with db_manager.engine.connect() as conn:
            with conn.begin():
                conn.execute(
                    text("DELETE FROM worker_instances WHERE worker_name LIKE 'test-conc-%'")
                )

    _clean()
    yield
    _clean()


def test_concurrent_first_registration_produces_single_row_without_errors(
    db_manager: DatabaseManager,
) -> None:
    """Simultaneous registration from independent sessions succeeds atomically via ON CONFLICT."""
    session_factory = db_manager.session_factory
    worker_instance_id = f"conc-inst-{uuid.uuid4().hex[:12]}"
    worker_name = f"test-conc-race-{uuid.uuid4().hex[:8]}"
    num_threads = 6
    barrier = threading.Barrier(num_threads)

    def _register(idx: int) -> tuple[int, str, str]:
        barrier.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                repo = WorkerInstanceRepository(session)
                row = repo.register_or_heartbeat(
                    worker_instance_id=worker_instance_id,
                    worker_name=worker_name,
                    hostname=f"host-{idx}",
                    status="ACTIVE",
                )
                return idx, row.worker_instance_id, row.status

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as pool:
        results = [f.result() for f in [pool.submit(_register, i) for i in range(num_threads)]]

    assert len(results) == num_threads
    assert all(r[1] == worker_instance_id and r[2] == "ACTIVE" for r in results)

    with session_factory() as session:
        rows = (
            session.execute(
                select(WorkerInstanceModel).where(
                    WorkerInstanceModel.worker_instance_id == worker_instance_id
                )
            )
            .scalars()
            .all()
        )
        assert len(rows) == 1
        assert rows[0].worker_name == worker_name
        assert rows[0].status == "ACTIVE"
        initial_started_at = rows[0].started_at

    # Subsequent heartbeat preserves started_at
    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            row2 = repo.register_or_heartbeat(
                worker_instance_id=worker_instance_id,
                worker_name=worker_name,
                hostname="host-updated",
                status="ACTIVE",
            )
            assert row2.started_at == initial_started_at


def test_postgres_worker_lifecycle_sequential_degraded_recovery_and_terminal_stopped(
    db_manager: DatabaseManager,
) -> None:
    """Sequential PG test verifying DEGRADED preservation, SUCCESS recovery, STOPPING, and terminal STOPPED."""
    session_factory = db_manager.session_factory
    worker_instance_id = f"lc-inst-{uuid.uuid4().hex[:12]}"
    worker_name = f"test-conc-lc-{uuid.uuid4().hex[:8]}"

    # 1. Register + record failure -> DEGRADED
    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            repo.register_or_heartbeat(worker_instance_id, worker_name, "host-1", status="ACTIVE")
            repo.record_cycle_failure(worker_instance_id, "TRANSIENT_FAILURE")

    # 2. Routine ACTIVE heartbeat must preserve DEGRADED and last_error_code
    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            row = repo.register_or_heartbeat(
                worker_instance_id, worker_name, "host-1", status="ACTIVE"
            )
            assert row.status == "DEGRADED"
            assert row.last_error_code == "TRANSIENT_FAILURE"

    # 3. Successful cycle recovers DEGRADED -> ACTIVE and clears error code
    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            repo.record_cycle_success(worker_instance_id, processed_count=3)
            row = repo.get(worker_instance_id)
            assert row is not None
            assert row.status == "ACTIVE"
            assert row.last_error_code is None
            assert row.last_successful_cycle_at is not None

    # 4. STOPPING cannot be reversed by delayed ACTIVE heartbeat or cycle updates
    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            repo.register_or_heartbeat(worker_instance_id, worker_name, "host-1", status="STOPPING")
            row = repo.register_or_heartbeat(
                worker_instance_id, worker_name, "host-1", status="ACTIVE"
            )
            assert row.status == "STOPPING"
            repo.record_cycle_success(worker_instance_id, processed_count=1)
            assert repo.get(worker_instance_id).status == "STOPPING"  # type: ignore[union-attr]

    # 5. STOPPED is terminal: delayed heartbeats cannot resurrect it
    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            repo.record_shutdown(worker_instance_id)
            stopped_row = repo.get(worker_instance_id)
            assert stopped_row is not None
            stopped_hb = stopped_row.last_heartbeat_at

    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            resurrect_attempt = repo.register_or_heartbeat(
                worker_instance_id, worker_name, "host-1", status="ACTIVE"
            )
            assert resurrect_attempt.status == "STOPPED"
            assert resurrect_attempt.last_heartbeat_at == stopped_hb


def test_distinct_worker_processes_register_distinct_identities_sequentially(
    db_manager: DatabaseManager,
) -> None:
    """Sequential runner test: two IngestionRunner instances with same worker_name register distinct IDs."""
    session_factory = db_manager.session_factory
    worker_name = f"test-conc-multi-{uuid.uuid4().hex[:8]}"

    mock_worker_1 = MagicMock()
    mock_worker_1.run_poll_cycle.return_value = IngestionBatchResult(
        stream_id="test-stream", status="IDLE", events_read=0, events_processed=0
    )
    mock_worker_2 = MagicMock()
    mock_worker_2.run_poll_cycle.return_value = IngestionBatchResult(
        stream_id="test-stream", status="IDLE", events_read=0, events_processed=0
    )

    r1 = IngestionRunner(
        worker_name=worker_name,
        session_factory=session_factory,
        ingestion_worker=mock_worker_1,
        poll_interval_seconds=60.0,
        heartbeat_interval_seconds=60.0,
    )
    r2 = IngestionRunner(
        worker_name=worker_name,
        session_factory=session_factory,
        ingestion_worker=mock_worker_2,
        poll_interval_seconds=60.0,
        heartbeat_interval_seconds=60.0,
    )
    r1.start_metrics_server = MagicMock()  # type: ignore[method-assign]
    r1.stop_metrics_server = MagicMock()  # type: ignore[method-assign]
    r2.start_metrics_server = MagicMock()  # type: ignore[method-assign]
    r2.stop_metrics_server = MagicMock()  # type: ignore[method-assign]

    orig_poll_1 = r1.run_poll_cycle
    orig_poll_2 = r2.run_poll_cycle
    r1.run_poll_cycle = lambda: (orig_poll_1(), r1.request_drain())[0]  # type: ignore[method-assign]
    r2.run_poll_cycle = lambda: (orig_poll_2(), r2.request_drain())[0]  # type: ignore[method-assign]

    r1.run()
    r2.run()

    assert r1.worker_instance_id != r2.worker_instance_id
    with session_factory() as session:
        rows = (
            session.execute(
                select(WorkerInstanceModel).where(WorkerInstanceModel.worker_name == worker_name)
            )
            .scalars()
            .all()
        )
        assert {r.worker_instance_id for r in rows} == {
            r1.worker_instance_id,
            r2.worker_instance_id,
        }
        assert all(r.status == "STOPPED" for r in rows)


def test_concurrent_cycle_success_cannot_resurrect_stopped_worker(
    db_manager: DatabaseManager,
) -> None:
    """Deterministic stale-ORM race: DEGRADED cycle success cannot overwrite concurrent STOPPED."""
    session_factory = db_manager.session_factory
    wid = f"conc-succ-stop-{uuid.uuid4().hex[:12]}"
    wname = f"test-conc-r901-a-{uuid.uuid4().hex[:8]}"

    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            repo.register_or_heartbeat(wid, wname, "host-1", status="ACTIVE")
            repo.record_cycle_failure(wid, "TRANSIENT_FAILURE")

    stale_loaded = threading.Barrier(2)
    shutdown_committed = threading.Barrier(2)
    stopped_hb_holder: list[datetime] = []

    def _run_cycle_success() -> None:
        with session_factory() as session:
            with session.begin():
                repo = WorkerInstanceRepository(session)
                stale_worker = repo.get(wid)
                assert stale_worker is not None
                assert stale_worker.status == "DEGRADED"
                # Keep stale_worker (DEGRADED) in Session A's identity map across Session B commit
                stale_loaded.wait(timeout=5.0)
                shutdown_committed.wait(timeout=5.0)
                repo.record_cycle_success(wid, processed_count=5)

    def _run_shutdown() -> None:
        stale_loaded.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                WorkerInstanceRepository(session).record_shutdown(wid)
        with session_factory() as verify_b:
            stopped_row = WorkerInstanceRepository(verify_b).get(wid)
            assert stopped_row is not None
            assert stopped_row.status == "STOPPED"
            stopped_hb_holder.append(stopped_row.last_heartbeat_at)
        shutdown_committed.wait(timeout=5.0)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_cycle_success)
        f2 = pool.submit(_run_shutdown)
        f1.result()
        f2.result()

    with session_factory() as session:
        row = WorkerInstanceRepository(session).get(wid)
        assert row is not None
        assert row.status == "STOPPED"
        assert row.last_error_code == "TRANSIENT_FAILURE"
        assert row.last_successful_cycle_at is None
        assert row.last_heartbeat_at == stopped_hb_holder[0]


def test_concurrent_cycle_failure_cannot_overwrite_stopping_or_stopped(
    db_manager: DatabaseManager,
) -> None:
    """Deterministic stale-ORM race: ACTIVE cycle failure cannot overwrite concurrent STOPPING."""
    session_factory = db_manager.session_factory
    wid = f"conc-fail-stopping-{uuid.uuid4().hex[:12]}"
    wname = f"test-conc-r901-b-{uuid.uuid4().hex[:8]}"

    with session_factory() as session:
        with session.begin():
            WorkerInstanceRepository(session).register_or_heartbeat(
                wid, wname, "host-1", status="ACTIVE"
            )

    stale_loaded = threading.Barrier(2)
    stopping_committed = threading.Barrier(2)

    def _run_cycle_failure() -> None:
        with session_factory() as session:
            with session.begin():
                repo = WorkerInstanceRepository(session)
                stale_worker = repo.get(wid)
                assert stale_worker is not None
                assert stale_worker.status == "ACTIVE"
                # Keep stale_worker (ACTIVE) in Session A's identity map across Session B commit
                stale_loaded.wait(timeout=5.0)
                stopping_committed.wait(timeout=5.0)
                repo.record_cycle_failure(wid, "LATE_ERROR")

    def _run_stopping() -> None:
        stale_loaded.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                WorkerInstanceRepository(session).register_or_heartbeat(
                    wid, wname, "host-1", status="STOPPING"
                )
        stopping_committed.wait(timeout=5.0)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_cycle_failure)
        f2 = pool.submit(_run_stopping)
        f1.result()
        f2.result()

    with session_factory() as session:
        row = WorkerInstanceRepository(session).get(wid)
        assert row is not None
        assert row.status == "STOPPING"
        assert row.last_error_code == "LATE_ERROR"
        assert row.last_failed_cycle_at is not None


def test_concurrent_active_cycle_failure_cannot_resurrect_stopped_worker(
    db_manager: DatabaseManager,
) -> None:
    """Deterministic stale-ORM race: ACTIVE cycle failure cannot overwrite concurrent STOPPED."""
    session_factory = db_manager.session_factory
    wid = f"conc-fail-stop-{uuid.uuid4().hex[:12]}"
    wname = f"test-conc-r901-c-{uuid.uuid4().hex[:8]}"

    with session_factory() as session:
        with session.begin():
            WorkerInstanceRepository(session).register_or_heartbeat(
                wid, wname, "host-1", status="ACTIVE"
            )

    stale_loaded = threading.Barrier(2)
    shutdown_committed = threading.Barrier(2)
    stopped_hb_holder: list[datetime] = []

    def _run_cycle_failure() -> None:
        with session_factory() as session:
            with session.begin():
                repo = WorkerInstanceRepository(session)
                stale_worker = repo.get(wid)
                assert stale_worker is not None
                assert stale_worker.status == "ACTIVE"
                # Keep stale_worker (ACTIVE) in Session A's identity map across Session B commit
                stale_loaded.wait(timeout=5.0)
                shutdown_committed.wait(timeout=5.0)
                repo.record_cycle_failure(wid, "POST_STOP_ERROR")

    def _run_shutdown() -> None:
        stale_loaded.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                WorkerInstanceRepository(session).record_shutdown(wid)
        with session_factory() as verify_b:
            stopped_row = WorkerInstanceRepository(verify_b).get(wid)
            assert stopped_row is not None
            assert stopped_row.status == "STOPPED"
            stopped_hb_holder.append(stopped_row.last_heartbeat_at)
        shutdown_committed.wait(timeout=5.0)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_cycle_failure)
        f2 = pool.submit(_run_shutdown)
        f1.result()
        f2.result()

    with session_factory() as session:
        row = WorkerInstanceRepository(session).get(wid)
        assert row is not None
        assert row.status == "STOPPED"
        assert row.last_error_code is None
        assert row.last_failed_cycle_at is None
        assert row.last_heartbeat_at == stopped_hb_holder[0]


def test_concurrent_heartbeat_vs_failure_and_heartbeat_vs_shutdown(
    db_manager: DatabaseManager,
) -> None:
    """Concurrent PostgreSQL threads racing heartbeat vs failure and heartbeat vs shutdown."""
    session_factory = db_manager.session_factory
    wid_hb_fail = f"conc-hb-fail-{uuid.uuid4().hex[:12]}"
    wid_hb_stop = f"conc-hb-stop-{uuid.uuid4().hex[:12]}"
    wname = f"test-conc-r902-{uuid.uuid4().hex[:8]}"

    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            repo.register_or_heartbeat(wid_hb_fail, wname, "host-1", status="ACTIVE")
            repo.register_or_heartbeat(wid_hb_stop, wname, "host-1", status="ACTIVE")

    # 1. Heartbeat (ACTIVE) racing record_cycle_failure -> final status must be DEGRADED
    b1 = threading.Barrier(2)

    def _hb_fail() -> None:
        b1.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                WorkerInstanceRepository(session).register_or_heartbeat(
                    wid_hb_fail, wname, "host-1", status="ACTIVE"
                )

    def _fail() -> None:
        b1.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                WorkerInstanceRepository(session).record_cycle_failure(
                    wid_hb_fail, "CONCURRENT_ERR"
                )

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_a = pool.submit(_hb_fail)
        f_b = pool.submit(_fail)
        f_a.result()
        f_b.result()

    with session_factory() as session:
        row_fail = WorkerInstanceRepository(session).get(wid_hb_fail)
        assert row_fail is not None
        assert row_fail.status == "DEGRADED"
        assert row_fail.last_error_code == "CONCURRENT_ERR"

    # 2. Heartbeat (ACTIVE) racing record_shutdown -> final status must be STOPPED
    b2 = threading.Barrier(2)

    def _hb_stop() -> None:
        b2.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                WorkerInstanceRepository(session).register_or_heartbeat(
                    wid_hb_stop, wname, "host-1", status="ACTIVE"
                )

    def _stop() -> None:
        b2.wait(timeout=5.0)
        with session_factory() as session:
            with session.begin():
                WorkerInstanceRepository(session).record_shutdown(wid_hb_stop)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_c = pool.submit(_hb_stop)
        f_d = pool.submit(_stop)
        f_c.result()
        f_d.result()

    with session_factory() as session:
        row_stop = WorkerInstanceRepository(session).get(wid_hb_stop)
        assert row_stop is not None
        assert row_stop.status == "STOPPED"
        stopped_hb = row_stop.last_heartbeat_at

    # 3. Delayed cycle_success, cycle_failure, and heartbeat after STOPPED must not mutate STOPPED row
    with session_factory() as session:
        with session.begin():
            repo = WorkerInstanceRepository(session)
            repo.record_cycle_success(wid_hb_stop, processed_count=10)
            repo.record_cycle_failure(wid_hb_stop, "DELAYED_ERR")
            repo.register_or_heartbeat(wid_hb_stop, wname, "host-1", status="ACTIVE")

    with session_factory() as session:
        final_stop = WorkerInstanceRepository(session).get(wid_hb_stop)
        assert final_stop is not None
        assert final_stop.status == "STOPPED"
        assert final_stop.last_heartbeat_at == stopped_hb
        assert final_stop.last_successful_cycle_at is None
        assert final_stop.last_failed_cycle_at is None
        assert final_stop.last_error_code is None
