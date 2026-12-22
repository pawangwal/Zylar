from __future__ import annotations

import concurrent.futures
import os
import threading
import uuid
from collections.abc import Iterator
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


def test_postgres_worker_lifecycle_degraded_recovery_and_terminal_stopped(
    db_manager: DatabaseManager,
) -> None:
    """Verifies DEGRADED preservation across heartbeats, SUCCESS recovery, STOPPING, and terminal STOPPED."""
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


def test_distinct_worker_processes_register_distinct_identities(
    db_manager: DatabaseManager,
) -> None:
    """Two IngestionRunner instances with the same worker_name register distinct instance IDs."""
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
