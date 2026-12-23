from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import DBAPIError, IntegrityError

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"
EPHEMERAL_PG_IMAGE = "postgres:16.8-alpine"
ISOLATION_LABEL_KEY = "zylar.test.mig_isolation"
RUN_ID_LABEL_KEY = "zylar.test.run_id"


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        res = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.returncode == 0 and bool(res.stdout.strip())
    except Exception:
        return False


def _cleanup_owned_container(container_id: str, expected_run_id: str) -> None:
    """Removes a container ONLY after confirming it carries this test run's ownership labels."""
    if not container_id or not expected_run_id:
        return
    try:
        inspect_res = subprocess.run(
            [
                "docker",
                "inspect",
                "--format",
                f'{{{{index .Config.Labels "{ISOLATION_LABEL_KEY}"}}}}|{{{{index .Config.Labels "{RUN_ID_LABEL_KEY}"}}}}',
                container_id,
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if inspect_res.returncode != 0:
            return
        iso_val, run_val = inspect_res.stdout.strip().split("|", 1)
        if iso_val != "true" or run_val != expected_run_id:
            raise RuntimeError(
                f"Refusing to remove container {container_id}: ownership labels do not match run {expected_run_id}."
            )
        rm_res = subprocess.run(
            ["docker", "rm", "-f", "-v", container_id],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if rm_res.returncode != 0:
            err_text = (rm_res.stderr or rm_res.stdout or "").strip()
            if "no such container" not in err_text.lower():
                raise RuntimeError(
                    f"Failed to remove ephemeral container {container_id} (rc={rm_res.returncode}): {err_text}"
                )
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError(
            f"Unexpected error removing ephemeral container {container_id}: {type(exc).__name__}"
        ) from exc


def _sanitized_container_diagnostics(
    container_id: str, secrets_to_scrub: tuple[str, ...] = ()
) -> str:
    """Returns bounded, secret-scrubbed status and tail logs for a test-owned container."""
    parts: list[str] = []
    try:
        st = subprocess.run(
            [
                "docker",
                "inspect",
                "--format",
                "{{.State.Status}}|{{.State.ExitCode}}",
                container_id,
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if st.returncode == 0 and st.stdout.strip():
            parts.append(f"state={st.stdout.strip()}")
    except Exception:
        pass
    try:
        lg = subprocess.run(
            ["docker", "logs", "--tail", "30", container_id],
            capture_output=True,
            text=True,
            timeout=5,
        )
        combined = f"{lg.stdout}\n{lg.stderr}".strip()
        if combined:
            for secret in secrets_to_scrub:
                if secret:
                    combined = combined.replace(secret, "[REDACTED]")
            parts.append(f"logs={combined[-1200:]}")
    except Exception:
        pass
    return "; ".join(parts) if parts else "no diagnostics available"


def _wait_for_postgres_tcp_ready(
    container_id: str,
    admin_psycopg_url: str,
    *,
    admin_pass: str = "",
    timeout_seconds: float = 45.0,
    retry_interval_seconds: float = 0.5,
) -> None:
    """Waits for authenticated TCP readiness (`SELECT 1`) against the host-mapped port."""
    deadline = time.monotonic() + timeout_seconds
    last_error = ""
    while True:
        try:
            with psycopg.connect(admin_psycopg_url, connect_timeout=2) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    if cur.fetchone() == (1,):
                        return
        except psycopg.OperationalError as exc:
            last_error = (
                f"{type(exc).__name__}: "
                f"{str(exc).replace(admin_pass, '[REDACTED]') if admin_pass else str(exc)}"
            )
        except Exception as exc:
            diag = _sanitized_container_diagnostics(container_id, (admin_pass,))
            raise RuntimeError(
                f"Ephemeral PostgreSQL migration readiness failed ({type(exc).__name__}): {diag}"
            ) from exc

        try:
            st = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.Status}}", container_id],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if st.returncode == 0 and st.stdout.strip() in {"exited", "dead", "removing"}:
                diag = _sanitized_container_diagnostics(container_id, (admin_pass,))
                raise RuntimeError(
                    f"Ephemeral PostgreSQL migration container terminated unexpectedly "
                    f"({st.stdout.strip()}): {diag}"
                )
        except RuntimeError:
            raise
        except Exception:
            pass

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            diag = _sanitized_container_diagnostics(container_id, (admin_pass,))
            raise RuntimeError(
                f"Ephemeral PostgreSQL migration container failed authenticated TCP readiness "
                f"within {timeout_seconds:.1f}s (last_error={last_error[:300]}): {diag}"
            )
        time.sleep(min(retry_interval_seconds, remaining))


def _start_ephemeral_pg_container(run_id: str) -> dict[str, Any]:
    """Starts a dedicated single-use PostgreSQL 16 container on an OS-assigned loopback port."""
    admin_user = "ephemeral_mig_admin"
    admin_pass = f"eph_{secrets.token_hex(16)}"
    db_name = f"zylar_ephemeral_mig_{run_id}"
    container_name = f"zylar-test-pg-mig-{run_id}"

    container_id = ""
    docker_env = dict(os.environ)
    docker_env["POSTGRES_PASSWORD"] = admin_pass
    try:
        run_res = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container_name,
                "--label",
                f"{ISOLATION_LABEL_KEY}=true",
                "--label",
                f"{RUN_ID_LABEL_KEY}={run_id}",
                "-p",
                "127.0.0.1::5432",
                "-e",
                f"POSTGRES_DB={db_name}",
                "-e",
                f"POSTGRES_USER={admin_user}",
                "-e",
                "POSTGRES_PASSWORD",
                EPHEMERAL_PG_IMAGE,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            env=docker_env,
        )
        if run_res.returncode != 0:
            raise RuntimeError(
                f"Failed to launch ephemeral PostgreSQL migration container: {run_res.stderr.strip()}"
            )
        container_id = run_res.stdout.strip()

        port_res = subprocess.run(
            ["docker", "port", container_id, "5432/tcp"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if port_res.returncode != 0 or not port_res.stdout.strip():
            raise RuntimeError(
                "Could not resolve mapped host port for ephemeral PostgreSQL migration container."
            )
        host_port = int(port_res.stdout.strip().splitlines()[0].rsplit(":", 1)[1])

        encoded_pass = urllib.parse.quote(admin_pass, safe="")
        db_url = f"postgresql+psycopg://{admin_user}:{encoded_pass}@127.0.0.1:{host_port}/{db_name}"
        admin_psycopg_url = (
            f"postgresql://{admin_user}:{encoded_pass}@127.0.0.1:{host_port}/{db_name}"
        )
        _wait_for_postgres_tcp_ready(
            container_id,
            admin_psycopg_url,
            admin_pass=admin_pass,
            timeout_seconds=45.0,
        )
        return {
            "container_id": container_id,
            "run_id": run_id,
            "db_name": db_name,
            "db_url": db_url,
        }
    except Exception:
        if container_id:
            _cleanup_owned_container(container_id, run_id)
        raise


def _resolve_isolation_mode() -> str:
    """Only permits destructive migration lifecycle tests against a dedicated test-owned cluster."""
    if _docker_available():
        return "docker_ephemeral"
    return "unavailable"


_IS_STRICT = os.environ.get("ZYLAR_REQUIRE_POSTGRES", "").strip().lower() in (
    "1",
    "true",
    "yes",
) or os.environ.get("CI", "").strip().lower() in ("1", "true", "yes")
_ISOLATION_MODE = _resolve_isolation_mode()
if _ISOLATION_MODE == "unavailable" and _IS_STRICT:
    raise RuntimeError(
        "Destructive PostgreSQL migration tests require a running Docker daemon to launch a "
        "dedicated test-owned ephemeral PostgreSQL 16 container. Database naming conventions "
        "and loopback addresses are never accepted as proof of isolation."
    )

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        _ISOLATION_MODE == "unavailable",
        reason=(
            "No Docker daemon available to launch a dedicated test-owned ephemeral PostgreSQL cluster."
        ),
    ),
]


@pytest.fixture
def disposable_test_db():
    """Provisions a single-use dedicated ephemeral PostgreSQL 16 container for migration testing.

    Refuses to run destructive upgrade/downgrade/drop operations against any external,
    shared, or operational PostgreSQL cluster.
    """
    if _resolve_isolation_mode() != "docker_ephemeral":
        raise RuntimeError(
            "Refusing to run destructive PostgreSQL migration tests without a dedicated "
            "test-owned ephemeral cluster."
        )

    run_id = uuid.uuid4().hex[:12]
    info: dict[str, Any] | None = None
    test_engine = None
    try:
        info = _start_ephemeral_pg_container(run_id)
        test_db_url = info["db_url"]
        test_engine = create_engine(test_db_url)
        cfg = Config(str(ALEMBIC_INI_PATH))
        cfg.set_main_option("sqlalchemy.url", test_db_url)
        yield test_engine, cfg
    finally:
        if test_engine is not None:
            test_engine.dispose()
        if info is not None:
            _cleanup_owned_container(info["container_id"], run_id)


def test_alembic_migration_lifecycle(disposable_test_db):
    """Tests upgrade to head, verifies schema, tests constraints, downgrades to base, and re-upgrades.

    Runs entirely within an ephemeral, disposable database to protect real data.
    """
    engine, alembic_config = disposable_test_db

    # 1. Run migration upgrade head
    command.upgrade(alembic_config, "head")

    # 2. Inspect created tables
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected = {
        "incidents",
        "incident_event_refs",
        "ip_history",
        "user_history",
        "risk_history",
        "audit_logs",
        "ingestion_checkpoints",
        "dead_letter_events",
        "users",
        "worker_instances",
    }
    assert expected.issubset(tables)

    # 3. Test check constraints against live PostgreSQL
    with engine.connect() as conn:
        # Constraint test: invalid risk score (> 100)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO incidents (
                            incident_id, idempotency_key, timestamp, attack_classification,
                            risk_score, risk_category, status
                        ) VALUES (
                            'ZYLAR-INC-TEST-INVALID', 'req:test-invalid-score', NOW(), 'Test',
                            150, 'Critical', 'NEW'
                        )
                        """
                    )
                )

        # Constraint test: invalid status value
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO incidents (
                            incident_id, idempotency_key, timestamp, attack_classification,
                            risk_score, risk_category, status
                        ) VALUES (
                            'ZYLAR-INC-TEST-INVALID-STATUS', 'req:test-invalid-status', NOW(), 'Test',
                            50, 'Medium', 'UNKNOWN_STATUS'
                        )
                        """
                    )
                )

        # Constraint test: blank incident_id
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO incidents (
                            incident_id, idempotency_key, timestamp, attack_classification,
                            risk_score, risk_category, status
                        ) VALUES (
                            '   ', 'req:test-blank-id', NOW(), 'Test',
                            50, 'Medium', 'NEW'
                        )
                        """
                    )
                )

        # Constraint test: blank checkpoint stream_id
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO ingestion_checkpoints (
                            stream_id, last_processed_timestamp
                        ) VALUES (
                            '   ', NOW()
                        )
                        """
                    )
                )

        # Constraint test: negative checkpoint retry_count
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO ingestion_checkpoints (
                            stream_id, last_processed_timestamp, retry_count
                        ) VALUES (
                            'valid-stream', NOW(), -1
                        )
                        """
                    )
                )

        # Constraint test: invalid checkpoint status (chk_checkpoint_status)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO ingestion_checkpoints (
                            stream_id, last_processed_timestamp, status
                        ) VALUES (
                            'valid-stream-invalid-status', NOW(), 'INVALID_STATUS'
                        )
                        """
                    )
                )

        # Constraint test: negative checkpoint batch_sequence (chk_batch_sequence_nonneg)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO ingestion_checkpoints (
                            stream_id, last_processed_timestamp, batch_sequence
                        ) VALUES (
                            'valid-stream-neg-seq', NOW(), -1
                        )
                        """
                    )
                )

        # Constraint test: negative checkpoint lease_generation (chk_lease_generation_nonneg)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO ingestion_checkpoints (
                            stream_id, last_processed_timestamp, lease_generation
                        ) VALUES (
                            'valid-stream-neg-gen', NOW(), -1
                        )
                        """
                    )
                )

        # Constraint test: blank dead letter hash
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO dead_letter_events (
                            stream_id, raw_event_hash, error_reason
                        ) VALUES (
                            'valid-stream', '   ', 'bad format'
                        )
                        """
                    )
                )

        # Constraint test: invalid dead letter status (chk_dead_letter_status)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO dead_letter_events (
                            stream_id, raw_event_hash, error_reason, status
                        ) VALUES (
                            'valid-stream', '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'bad format', 'INVALID_DLQ_STATUS'
                        )
                        """
                    )
                )

        # Valid insert on dead_letter_events
        with conn.begin():
            conn.execute(
                text(
                    """
                    INSERT INTO dead_letter_events (
                        stream_id, source_doc_id, event_id, raw_event_hash, error_reason, status
                    ) VALUES (
                        'stream-dlq-1', 'doc-poison-1', 'evt-poison-1', '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'malformed', 'QUARANTINED'
                    )
                    """
                )
            )

        # Distinct source_doc_id sharing raw event_id MUST succeed (Finding #19 / 0006)
        with conn.begin():
            conn.execute(
                text(
                    """
                    INSERT INTO dead_letter_events (
                        stream_id, source_doc_id, event_id, raw_event_hash, error_reason, status
                    ) VALUES (
                        'stream-dlq-1', 'doc-poison-2', 'evt-poison-1', 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210', 'distinct doc same event_id', 'QUARANTINED'
                    )
                    """
                )
            )

        # Unique constraint test: duplicate (stream_id, source_doc_id) on dead_letter_events (uq_dead_letter_stream_doc)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO dead_letter_events (
                            stream_id, source_doc_id, event_id, raw_event_hash, error_reason, status
                        ) VALUES (
                            'stream-dlq-1', 'doc-poison-1', 'evt-poison-other', 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789', 'duplicate doc_id', 'QUARANTINED'
                        )
                        """
                    )
                )

        # Conditional downgrade guard on live PostgreSQL 16: MUST fail closed while duplicate (stream_id, event_id) exist
        with pytest.raises(RuntimeError, match="duplicate"):
            command.downgrade(alembic_config, "0005_user_lc_and_source_len")

        # Remove the synthetic duplicate-event_id row so the subsequent base downgrade lifecycle check passes
        with conn.begin():
            conn.execute(
                text(
                    "DELETE FROM dead_letter_events WHERE stream_id = 'stream-dlq-1' AND source_doc_id = 'doc-poison-2'"
                )
            )

        # Valid insert and uniqueness test
        with conn.begin():
            conn.execute(
                text(
                    """
                    INSERT INTO incidents (
                        incident_id, idempotency_key, timestamp, attack_classification,
                        risk_score, risk_category, status
                    ) VALUES (
                        'ZYLAR-INC-TEST-VALID-1', 'req:test-unique-key-1', NOW(), 'Port Scan',
                        45, 'Medium', 'NEW'
                    )
                    """
                )
            )

        # Duplicate idempotency_key rejection
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO incidents (
                            incident_id, idempotency_key, timestamp, attack_classification,
                            risk_score, risk_category, status
                        ) VALUES (
                            'ZYLAR-INC-TEST-VALID-2', 'req:test-unique-key-1', NOW(), 'Port Scan',
                            45, 'Medium', 'NEW'
                        )
                        """
                    )
                )

        # Constraint test: users invalid role (chk_users_role)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO users (
                            username, hashed_password, role
                        ) VALUES (
                            'bad_role_user', 'hash123', 'superuser'
                        )
                        """
                    )
                )

        # Constraint test: users blank username (chk_users_username_not_blank)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO users (
                            username, hashed_password, role
                        ) VALUES (
                            '   ', 'hash123', 'analyst'
                        )
                        """
                    )
                )

        # Constraint test: worker_instances invalid status (chk_worker_status)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO worker_instances (
                            worker_instance_id, worker_name, hostname, status
                        ) VALUES (
                            'w-bad-status', 'ingest', 'host1', 'BOGUS_STATUS'
                        )
                        """
                    )
                )

        # Constraint test: worker_instances blank worker_name (chk_worker_name_not_blank)
        with pytest.raises((IntegrityError, DBAPIError)):
            with conn.begin():
                conn.execute(
                    text(
                        """
                        INSERT INTO worker_instances (
                            worker_instance_id, worker_name, hostname, status
                        ) VALUES (
                            'w-blank-name', '   ', 'host1', 'ACTIVE'
                        )
                        """
                    )
                )

    # 4. Test intermediate downgrade to 0002_checkpointed_ingestion
    command.downgrade(alembic_config, "0002_checkpointed_ingestion")
    inspector_post_0002 = inspect(engine)
    cp_cols_0002 = {c["name"] for c in inspector_post_0002.get_columns("ingestion_checkpoints")}
    assert "lease_generation" not in cp_cols_0002
    assert "next_retry_at" not in cp_cols_0002

    # 5. Test clean downgrade to base
    command.downgrade(alembic_config, "base")
    inspector_post_downgrade = inspect(engine)
    remaining_tables = set(inspector_post_downgrade.get_table_names())
    assert expected.isdisjoint(remaining_tables)

    # 6. Test clean re-upgrade to head
    command.upgrade(alembic_config, "head")
    inspector_reupgrade = inspect(engine)
    reup_tables = set(inspector_reupgrade.get_table_names())
    assert expected.issubset(reup_tables)
    cp_cols_reup = {c["name"] for c in inspector_reupgrade.get_columns("ingestion_checkpoints")}
    assert "lease_generation" in cp_cols_reup
    assert "next_retry_at" in cp_cols_reup


def test_migration_0005_populated_rows_collision_lowercase_and_safe_downgrade(disposable_test_db):
    """Real PostgreSQL 16 test for 0005: collision abort, normalization, CHECK 23514, 128-char event_source, and downgrade guard."""
    from datetime import UTC, datetime

    engine, alembic_config = disposable_test_db
    now_dt = datetime.now(UTC)

    # 1. Start at 0004_identity_and_heartbeats
    command.upgrade(alembic_config, "0004_identity_and_heartbeats")

    # 2. Seed colliding mixed-case usernames -> 0005 upgrade must fail cleanly
    alice_upper_id = uuid.uuid4()
    alice_lower_id = uuid.uuid4()
    mixed_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (id, username, hashed_password, role, disabled, created_at, updated_at) "
                "VALUES (:id1, 'Alice', 'h1', 'analyst', false, :t, :t), "
                "       (:id2, 'alice', 'h2', 'analyst', false, :t, :t), "
                "       (:id3, 'MixedCaseUser', 'h3', 'viewer', false, :t, :t)"
            ),
            {"id1": alice_upper_id, "id2": alice_lower_id, "id3": mixed_id, "t": now_dt},
        )

    with pytest.raises(RuntimeError, match="collision"):
        command.upgrade(alembic_config, "head")

    # Verify failed migration rolled back cleanly without mutating rows or adding CHECK constraint
    with engine.connect() as conn:
        alice_row = conn.execute(
            text("SELECT username FROM users WHERE id = :id1"), {"id1": alice_upper_id}
        ).scalar()
        assert alice_row == "Alice"

    # 3. Resolve collision, keep MixedCaseUser, and upgrade to 0005
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM users WHERE id = :id1"), {"id1": alice_upper_id})

    command.upgrade(alembic_config, "head")

    with engine.begin() as conn:
        names = {
            r[0]
            for r in conn.execute(text("SELECT username FROM users ORDER BY username")).fetchall()
        }
        assert names == {"alice", "mixedcaseuser"}

    # Verify chk_users_username_lowercase rejects uppercase insert with SQLSTATE 23514
    with pytest.raises(IntegrityError) as exc_info:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (id, username, hashed_password, role, disabled, created_at, updated_at) "
                    "VALUES (:id, 'BadUpper', 'h4', 'viewer', false, :t, :t)"
                ),
                {"id": uuid.uuid4(), "t": now_dt},
            )
    orig = exc_info.value.orig
    assert getattr(orig, "sqlstate", None) == "23514"

    # 4. Seed widened 100-char event_source -> downgrade must fail closed without truncating data
    inc_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, incident_id, idempotency_key, timestamp, attack_classification, risk_score, risk_category, status) "
                "VALUES (:id, 'ZYLAR-INC-MIG0005', 'mig0005-idem-1', :t, 'Port Scan', 40, 'Medium', 'NEW')"
            ),
            {"id": inc_id, "t": now_dt},
        )
        conn.execute(
            text(
                "INSERT INTO incident_event_refs (incident_id, event_source, source_event_id, raw_event_hash, event_timestamp) "
                "VALUES (:iid, :src, 'ev-mig-1', :h, :t)"
            ),
            {"iid": inc_id, "src": "s" * 100, "h": "a" * 64, "t": now_dt},
        )

    with pytest.raises(RuntimeError, match="Refusing downgrade"):
        command.downgrade(alembic_config, "0004_identity_and_heartbeats")

    with engine.connect() as conn:
        persisted_src = conn.execute(
            text("SELECT event_source FROM incident_event_refs WHERE incident_id = :iid"),
            {"iid": inc_id},
        ).scalar()
        assert persisted_src == "s" * 100

    # 5. Once oversized rows are brought within <= 64 chars, downgrade succeeds cleanly
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE incident_event_refs SET event_source = 'short_src' WHERE incident_id = :iid"),
            {"iid": inc_id},
        )

    command.downgrade(alembic_config, "0004_identity_and_heartbeats")

    with engine.connect() as conn:
        chk_exists = conn.execute(
            text(
                "SELECT 1 FROM pg_constraint c JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'users' AND c.conname = 'chk_users_username_lowercase'"
            )
        ).fetchone()
        assert chk_exists is None
