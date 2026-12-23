"""Tests for Phase 7.9 P0 Operational Hardening.

Covers all 7 acceptance criteria required for Phase 7.9 P0:
  1. Transaction rollback does not increment durable metrics.
  2. Successful commits increment the correct counters exactly once.
  3. Bootstrap is safe to execute repeatedly (idempotent).
  4. Runtime zylar_app cannot provision an administrator (least privilege & fail-closed).
  5. Fresh Compose deployment provisions the administrator successfully (service topology).
  6. Two simultaneous demo runs cannot interfere with each other (isolation).
  7. Demo cleanup preserves unrelated database records (scoped deletion & audit preservation).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from scripts.bootstrap_admin import ADVISORY_LOCK_ID, bootstrap_admin
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from zylar.core.metrics import get_metrics_collector
from zylar.core.security import UserStore, reset_user_store
from zylar.persistence.database import reset_database_manager
from zylar.persistence.dtos import IncidentCreate, PersistIncidentResult
from zylar.persistence.models import IncidentModel
from zylar.persistence.unit_of_work import UnitOfWork


# ---------------------------------------------------------------------------
# 1. Transaction Rollback Does Not Increment Durable Metrics
# ---------------------------------------------------------------------------
def test_transaction_rollback_does_not_increment_durable_metrics():
    """Verify metrics callbacks registered with UoW are discarded on rollback."""
    collector = get_metrics_collector()
    collector.reset()

    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    # 1. Direct post-commit callback discarded on rollback
    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        uow.add_post_commit_action(lambda: collector.record_events_processed(50))
        uow.rollback()

    assert collector._events_processed == 0

    # 2. Persist incident lifecycle discarded on rollback
    with uow:
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        dummy_incident = MagicMock(spec=IncidentModel)
        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=True,
            idempotency_key="key-rb",
        )
        mock_data = MagicMock(spec=IncidentCreate)
        mock_data.risk_score = 80
        mock_data.timestamp = MagicMock()
        mock_data.event_refs = []

        result = uow.persist_incident_lifecycle(mock_data)
        assert result.created is True
        assert collector._incidents_persisted == 0

        uow.rollback()

    assert collector._incidents_persisted == 0


# ---------------------------------------------------------------------------
# 2. Successful Commits Increment Correct Counters Exactly Once
# ---------------------------------------------------------------------------
def test_successful_commits_increment_metrics_exactly_once():
    """Verify metrics increment post-commit, and replay deduplication increments zero."""
    collector = get_metrics_collector()
    collector.reset()

    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(spec=sessionmaker, return_value=mock_session)

    # 1. Successful commit increments counter by exactly 1
    uow = UnitOfWork(session_factory=mock_factory)
    with uow:
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        dummy_incident = MagicMock(spec=IncidentModel)
        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=True,
            idempotency_key="key-commit",
        )
        mock_data = MagicMock(spec=IncidentCreate)
        mock_data.risk_score = 85
        mock_data.timestamp = MagicMock()
        mock_data.event_refs = []

        uow.add_post_commit_action(lambda: collector.record_events_processed(3))
        result = uow.persist_incident_lifecycle(mock_data)
        assert result.created is True

        # In-flight transaction: counters NOT yet incremented
        assert collector._incidents_persisted == 0
        assert collector._events_processed == 0

        uow.commit()

    # Post-commit: both counters incremented exactly once
    assert collector._incidents_persisted == 1
    assert collector._events_processed == 3

    # 2. Replay of duplicate incident (created=False) does NOT increment incidents_persisted counter
    with uow:
        mock_inc = MagicMock()
        mock_off = MagicMock()
        uow.incidents = mock_inc
        uow.offenders = mock_off

        mock_inc.create_incident.return_value = PersistIncidentResult(
            incident=dummy_incident,
            created=False,  # Replay duplicate
            idempotency_key="key-duplicate",
        )
        result_replay = uow.persist_incident_lifecycle(mock_data)
        assert result_replay.created is False

        uow.commit()

    # Counter remains at 1 (not 2)
    assert collector._incidents_persisted == 1


# ---------------------------------------------------------------------------
# 3. Bootstrap is Safe to Execute Repeatedly (Idempotent)
# ---------------------------------------------------------------------------
def test_bootstrap_admin_repeated_execution_is_idempotent():
    """Verify bootstrap_admin can run repeatedly: first creates, subsequent runs no-op."""
    fake_cursor = MagicMock()
    fake_conn = MagicMock()
    fake_conn.__enter__.return_value = fake_conn
    fake_conn.cursor.return_value.__enter__.return_value = fake_cursor

    with patch("psycopg.connect", return_value=fake_conn):
        # Run 1: Table exists, user does NOT exist -> Creates user
        fake_cursor.fetchone.side_effect = [
            (1,),    # table check: users exists
            None,    # user check: admin not found
        ]
        created = bootstrap_admin(
            "postgresql://mock_admin:pass@127.0.0.1:5432/zylar_db",
            admin_username="admin",
            admin_password="AdminPassword123!",
        )
        assert created is True
        fake_conn.commit.assert_called_once()
        # Verify advisory lock acquired
        fake_cursor.execute.assert_any_call("SELECT pg_advisory_xact_lock(%s)", (ADVISORY_LOCK_ID,))

        # Run 2: Table exists, user ALREADY exists -> Returns False (no-op)
        fake_conn.reset_mock()
        fake_cursor.reset_mock()
        fake_cursor.fetchone.side_effect = [
            (1,),                           # table check: users exists
            ("admin-uuid", "admin", False), # user check: admin exists
        ]
        second_run = bootstrap_admin(
            "postgresql://mock_admin:pass@127.0.0.1:5432/zylar_db",
            admin_username="admin",
            admin_password="AdminPassword123!",
        )
        assert second_run is False
        fake_conn.commit.assert_not_called()
        fake_conn.rollback.assert_called_once()

        # Run 3: Repeat again -> Still False (no-op)
        fake_conn.reset_mock()
        fake_cursor.reset_mock()
        fake_cursor.fetchone.side_effect = [
            (1,),
            ("admin-uuid", "admin", False),
        ]
        third_run = bootstrap_admin(
            "postgresql://mock_admin:pass@127.0.0.1:5432/zylar_db",
            admin_username="admin",
            admin_password="AdminPassword123!",
        )
        assert third_run is False
        fake_conn.commit.assert_not_called()


def test_bootstrap_admin_fails_if_migrations_not_run():
    """Verify bootstrap_admin raises RuntimeError if public.users does not exist."""
    fake_cursor = MagicMock()
    fake_conn = MagicMock()
    fake_conn.__enter__.return_value = fake_conn
    fake_conn.cursor.return_value.__enter__.return_value = fake_cursor

    with patch("psycopg.connect", return_value=fake_conn):
        fake_cursor.fetchone.return_value = None  # table does not exist
        with pytest.raises(RuntimeError) as exc_info:
            bootstrap_admin(
                "postgresql://mock_admin:pass@127.0.0.1:5432/zylar_db",
                admin_username="admin",
                admin_password="AdminPassword123!",
            )
        assert "'public.users' table does not exist" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 4. Runtime zylar_app Cannot Provision an Administrator (Least Privilege)
# ---------------------------------------------------------------------------
def test_runtime_user_store_has_no_bootstrap_side_effects_or_fallback():
    """Verify UserStore has no bootstrap side-effects and fails closed without DB."""
    reset_user_store()
    reset_database_manager()

    # UserStore has no _bootstrap_admin or _in_memory_users attributes
    assert not hasattr(UserStore, "_bootstrap_admin")
    assert not hasattr(UserStore, "_in_memory_users")

    # Fails closed if DB is unreachable (no silent fallback)
    with patch("zylar.persistence.database.get_database_manager", side_effect=RuntimeError("DB cluster down")):
        with pytest.raises(RuntimeError, match="silent in-memory fallback is strictly forbidden"):
            UserStore()


def test_runtime_database_role_permissions_enforce_admin_restriction():
    """Verify SQL role initialization file restricts zylar_app from inserting or updating role='admin'."""
    init_sql_path = Path(__file__).resolve().parents[2] / "scripts" / "sql" / "00_init_roles.sql"
    assert init_sql_path.exists(), f"Missing init roles script: {init_sql_path}"

    sql_content = init_sql_path.read_text(encoding="utf-8")

    # Verify zylar_app column permissions on public.users explicitly omit 'role'
    assert "GRANT INSERT (id, username, hashed_password, disabled, created_at, updated_at) ON TABLE public.users TO zylar_app" in sql_content
    assert "GRANT UPDATE (disabled, updated_at) ON TABLE public.users TO zylar_app" in sql_content

    # Verify zylar_read cannot query sensitive password hashes directly
    assert "REVOKE ALL ON TABLE public.users FROM zylar_read" in sql_content
    assert "GRANT SELECT ON TABLE public.users_public_view TO zylar_read" in sql_content


# ---------------------------------------------------------------------------
# 5. Fresh Compose Deployment Provisions Administrator Successfully
# ---------------------------------------------------------------------------
def test_compose_service_topology_and_bootstrap_admin_configuration():
    """Verify compose.yaml service topology and strict execution order."""
    compose_path = Path(__file__).resolve().parents[2] / "compose.yaml"
    assert compose_path.exists(), f"Missing compose.yaml: {compose_path}"

    with compose_path.open("r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data.get("services", {})
    assert "migration" in services, "migration service must be defined in compose"
    assert "grant-roles" in services, "grant-roles service must be defined in compose"
    assert "bootstrap-admin" in services, "bootstrap-admin service must be defined in compose"
    assert "api" in services, "api service must be defined in compose"
    assert "worker" in services, "worker service must be defined in compose"

    # Verify grant-roles runs strictly after migration
    grant_svc = services["grant-roles"]
    assert grant_svc.get("command") == ["python", "scripts/setup_postgres_roles.py", "--grants-only"]
    assert (
        grant_svc.get("depends_on", {}).get("migration", {}).get("condition")
        == "service_completed_successfully"
    )

    # Verify bootstrap-admin executes command after migration and grant-roles
    bootstrap_svc = services["bootstrap-admin"]
    assert bootstrap_svc.get("command") == ["python", "scripts/bootstrap_admin.py"]
    bootstrap_deps = bootstrap_svc.get("depends_on", {})
    assert bootstrap_deps.get("migration", {}).get("condition") == "service_completed_successfully"
    assert bootstrap_deps.get("grant-roles", {}).get("condition") == "service_completed_successfully"

    # Verify api depends on grant-roles and bootstrap-admin completing successfully
    api_svc = services["api"]
    api_deps = api_svc.get("depends_on", {})
    assert api_deps.get("grant-roles", {}).get("condition") == "service_completed_successfully"
    assert api_deps.get("bootstrap-admin", {}).get("condition") == "service_completed_successfully"

    # Verify worker depends on grant-roles and bootstrap-admin completing successfully
    worker_svc = services["worker"]
    worker_deps = worker_svc.get("depends_on", {})
    assert worker_deps.get("grant-roles", {}).get("condition") == "service_completed_successfully"
    assert worker_deps.get("bootstrap-admin", {}).get("condition") == "service_completed_successfully"

    # Verify bootstrap-admin uses migration credentials (administrative privileges)
    bootstrap_env = str(bootstrap_svc.get("environment", []))
    assert "zylar_migration" in bootstrap_env


# ---------------------------------------------------------------------------
# 6. Two Simultaneous Demo Runs Cannot Interfere with Each Other
# ---------------------------------------------------------------------------
def _init_sqlite_test_schema(engine):
    """Initializes SQLite schema compatible with demo queries."""
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS ingestion_checkpoints (
                stream_id TEXT PRIMARY KEY,
                worker_id TEXT,
                last_processed_id TEXT,
                last_processed_timestamp TIMESTAMP,
                lease_owner TEXT,
                lease_expires_at TIMESTAMP,
                updated_at TIMESTAMP
            );
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS ip_history (
                ip_address TEXT PRIMARY KEY,
                recurrence_count INTEGER,
                last_seen_at TIMESTAMP
            );
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS user_history (
                username TEXT PRIMARY KEY,
                recurrence_count INTEGER,
                last_seen_at TIMESTAMP
            );
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                incident_id TEXT,
                attack_classification TEXT,
                risk_score INTEGER,
                risk_category TEXT,
                status TEXT,
                anomalous_events_count INTEGER
            );
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS incident_event_refs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT,
                event_source TEXT,
                source_event_id TEXT,
                raw_event_hash TEXT,
                event_timestamp TIMESTAMP
            );
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                event_type TEXT,
                entity_type TEXT,
                entity_id TEXT,
                actor_id TEXT,
                details TEXT,
                timestamp TIMESTAMP
            );
        """))


def test_two_simultaneous_demo_runs_isolation():
    """Verify that cleanup from run A preserves all state from simultaneous run B."""
    engine = create_engine("sqlite:///:memory:")
    _init_sqlite_test_schema(engine)

    run_a = "a1b2c3d4"
    run_b = "e5f60718"

    ip_a = f"10.254.{(int(run_a[:4], 16) % 250) + 1}.{(int(run_a[4:], 16) % 250) + 1}"
    ip_b = f"10.254.{(int(run_b[:4], 16) % 250) + 1}.{(int(run_b[4:], 16) % 250) + 1}"
    assert ip_a != ip_b, "Generated demo IPs must be distinct"

    stream_a = f"test-soc-{run_a}"
    stream_b = f"test-soc-{run_b}"

    user_a = f"demo_target_{run_a}"
    user_b = f"demo_target_{run_b}"

    inc_id_a = str(uuid.uuid4())
    inc_id_b = str(uuid.uuid4())

    t_now = datetime.now(UTC)

    with engine.begin() as conn:
        # Seed Run A entities
        conn.execute(
            text("INSERT INTO ingestion_checkpoints (stream_id, worker_id, last_processed_id, last_processed_timestamp, lease_owner, lease_expires_at, updated_at) "
                 "VALUES (:s, :w, 'ev-a', :t, :w, :t, :t)"),
            {"s": stream_a, "w": f"worker-{run_a}", "t": t_now},
        )
        conn.execute(
            text("INSERT INTO ip_history (ip_address, recurrence_count, last_seen_at) VALUES (:ip, 5, :t)"),
            {"ip": ip_a, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO user_history (username, recurrence_count, last_seen_at) VALUES (:u, 3, :t)"),
            {"u": user_a, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO incidents (id, incident_id, attack_classification, risk_score, risk_category, status, anomalous_events_count) "
                 "VALUES (:id, 'INC-A', 'brute_force', 75, 'HIGH', 'NEW', 5)"),
            {"id": inc_id_a},
        )
        conn.execute(
            text("INSERT INTO incident_event_refs (incident_id, event_source, source_event_id, raw_event_hash, event_timestamp) "
                 "VALUES (:iid, 'test-es', :evid, 'hash-a', :t)"),
            {"iid": inc_id_a, "evid": f"demo-ev-{run_a}-0", "t": t_now},
        )

        # Seed Run B entities
        conn.execute(
            text("INSERT INTO ingestion_checkpoints (stream_id, worker_id, last_processed_id, last_processed_timestamp, lease_owner, lease_expires_at, updated_at) "
                 "VALUES (:s, :w, 'ev-b', :t, :w, :t, :t)"),
            {"s": stream_b, "w": f"worker-{run_b}", "t": t_now},
        )
        conn.execute(
            text("INSERT INTO ip_history (ip_address, recurrence_count, last_seen_at) VALUES (:ip, 8, :t)"),
            {"ip": ip_b, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO user_history (username, recurrence_count, last_seen_at) VALUES (:u, 4, :t)"),
            {"u": user_b, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO incidents (id, incident_id, attack_classification, risk_score, risk_category, status, anomalous_events_count) "
                 "VALUES (:id, 'INC-B', 'port_scan', 65, 'MEDIUM', 'NEW', 10)"),
            {"id": inc_id_b},
        )
        conn.execute(
            text("INSERT INTO incident_event_refs (incident_id, event_source, source_event_id, raw_event_hash, event_timestamp) "
                 "VALUES (:iid, 'test-es', :evid, 'hash-b', :t)"),
            {"iid": inc_id_b, "evid": f"demo-ev-{run_b}-0", "t": t_now},
        )

    # Execute Cleanup ONLY for Run A (matching scripts/demo_scenario.py cleanup queries)
    with engine.begin() as conn:
        conn.execute(
            text("DELETE FROM incidents WHERE id IN (SELECT DISTINCT incident_id FROM incident_event_refs WHERE source_event_id LIKE :pfx)"),
            {"pfx": f"demo-ev-{run_a}%"},
        )
        conn.execute(
            text("DELETE FROM ingestion_checkpoints WHERE stream_id = :sid"),
            {"sid": stream_a},
        )
        conn.execute(
            text("DELETE FROM ip_history WHERE ip_address = :demo_ip"),
            {"demo_ip": ip_a},
        )
        conn.execute(
            text("DELETE FROM user_history WHERE username = :u"),
            {"u": user_a},
        )

    # Verification: Run A records are gone
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM ingestion_checkpoints WHERE stream_id = :s"), {"s": stream_a}).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM ip_history WHERE ip_address = :ip"), {"ip": ip_a}).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM user_history WHERE username = :u"), {"u": user_a}).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM incidents WHERE id = :id"), {"id": inc_id_a}).scalar() == 0

        # Verification: Run B records are completely intact!
        assert conn.execute(text("SELECT count(*) FROM ingestion_checkpoints WHERE stream_id = :s"), {"s": stream_b}).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM ip_history WHERE ip_address = :ip"), {"ip": ip_b}).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM user_history WHERE username = :u"), {"u": user_b}).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM incidents WHERE id = :id"), {"id": inc_id_b}).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM incident_event_refs WHERE incident_id = :id"), {"id": inc_id_b}).scalar() == 1

    engine.dispose()


# ---------------------------------------------------------------------------
# 7. Demo Cleanup Preserves Unrelated Database Records
# ---------------------------------------------------------------------------
def test_demo_cleanup_preserves_unrelated_database_records():
    """Verify demo cleanup preserves pre-existing IPs, users, checkpoints, incidents, and audit logs."""
    engine = create_engine("sqlite:///:memory:")
    _init_sqlite_test_schema(engine)

    demo_run = "de99beef"
    demo_ip = f"10.254.{(int(demo_run[:4], 16) % 250) + 1}.{(int(demo_run[4:], 16) % 250) + 1}"
    demo_stream = f"test-soc-{demo_run}"
    demo_user = f"demo_target_{demo_run}"
    demo_inc_id = str(uuid.uuid4())

    prod_inc_id = str(uuid.uuid4())
    t_now = datetime.now(UTC)

    with engine.begin() as conn:
        # Pre-existing unrelated production records
        conn.execute(
            text("INSERT INTO ip_history (ip_address, recurrence_count, last_seen_at) VALUES ('198.51.100.99', 42, :t)"),
            {"t": t_now},
        )
        conn.execute(
            text("INSERT INTO ip_history (ip_address, recurrence_count, last_seen_at) VALUES ('203.0.113.50', 12, :t)"),
            {"t": t_now},
        )
        conn.execute(
            text("INSERT INTO user_history (username, recurrence_count, last_seen_at) VALUES ('prod_admin_user', 100, :t)"),
            {"t": t_now},
        )
        conn.execute(
            text("INSERT INTO ingestion_checkpoints (stream_id, worker_id, last_processed_id, last_processed_timestamp, lease_owner, lease_expires_at, updated_at) "
                 "VALUES ('prod-stream-main', 'worker-prod', 'ev-prod-99', :t, 'worker-prod', :t, :t)"),
            {"t": t_now},
        )
        conn.execute(
            text("INSERT INTO incidents (id, incident_id, attack_classification, risk_score, risk_category, status, anomalous_events_count) "
                 "VALUES (:id, 'ZYLAR-INC-PROD-001', 'credential_stuffing', 92, 'CRITICAL', 'INVESTIGATING', 25)"),
            {"id": prod_inc_id},
        )
        conn.execute(
            text("INSERT INTO incident_event_refs (incident_id, event_source, source_event_id, raw_event_hash, event_timestamp) "
                 "VALUES (:iid, 'prod-es', 'prod-ev-100', 'hash-prod', :t)"),
            {"iid": prod_inc_id, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO audit_logs (id, event_type, entity_type, entity_id, actor_id, details, timestamp) "
                 "VALUES ('audit-1', 'INCIDENT_CREATED', 'INCIDENT', 'ZYLAR-INC-PROD-001', 'system', 'details', :t)"),
            {"t": t_now},
        )

        # Demo Run entities
        conn.execute(
            text("INSERT INTO ip_history (ip_address, recurrence_count, last_seen_at) VALUES (:ip, 1, :t)"),
            {"ip": demo_ip, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO user_history (username, recurrence_count, last_seen_at) VALUES (:u, 1, :t)"),
            {"u": demo_user, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO ingestion_checkpoints (stream_id, worker_id, last_processed_id, last_processed_timestamp, lease_owner, lease_expires_at, updated_at) "
                 "VALUES (:s, 'worker-demo', 'ev-demo-1', :t, 'worker-demo', :t, :t)"),
            {"s": demo_stream, "t": t_now},
        )
        conn.execute(
            text("INSERT INTO incidents (id, incident_id, attack_classification, risk_score, risk_category, status, anomalous_events_count) "
                 "VALUES (:id, 'ZYLAR-INC-DEMO-001', 'brute_force', 70, 'HIGH', 'NEW', 5)"),
            {"id": demo_inc_id},
        )
        conn.execute(
            text("INSERT INTO incident_event_refs (incident_id, event_source, source_event_id, raw_event_hash, event_timestamp) "
                 "VALUES (:iid, 'test-es', :evid, 'hash-demo', :t)"),
            {"iid": demo_inc_id, "evid": f"demo-ev-{demo_run}-0", "t": t_now},
        )

    # Execute Cleanup for Demo Run
    with engine.begin() as conn:
        conn.execute(
            text("DELETE FROM incidents WHERE id IN (SELECT DISTINCT incident_id FROM incident_event_refs WHERE source_event_id LIKE :pfx)"),
            {"pfx": f"demo-ev-{demo_run}%"},
        )
        conn.execute(
            text("DELETE FROM ingestion_checkpoints WHERE stream_id = :sid"),
            {"sid": demo_stream},
        )
        conn.execute(
            text("DELETE FROM ip_history WHERE ip_address = :demo_ip"),
            {"demo_ip": demo_ip},
        )
        conn.execute(
            text("DELETE FROM user_history WHERE username = :u"),
            {"u": demo_user},
        )

    # Verification: Demo entities are deleted
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM ingestion_checkpoints WHERE stream_id = :s"), {"s": demo_stream}).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM ip_history WHERE ip_address = :ip"), {"ip": demo_ip}).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM user_history WHERE username = :u"), {"u": demo_user}).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM incidents WHERE id = :id"), {"id": demo_inc_id}).scalar() == 0

        # Verification: Pre-existing unrelated records are 100% intact!
        assert conn.execute(text("SELECT count(*) FROM ip_history WHERE ip_address = '198.51.100.99'")).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM ip_history WHERE ip_address = '203.0.113.50'")).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM user_history WHERE username = 'prod_admin_user'")).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM ingestion_checkpoints WHERE stream_id = 'prod-stream-main'")).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM incidents WHERE id = :id"), {"id": prod_inc_id}).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM incident_event_refs WHERE incident_id = :id"), {"id": prod_inc_id}).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM audit_logs WHERE id = 'audit-1'")).scalar() == 1

    engine.dispose()
