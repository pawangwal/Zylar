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
from scripts.bootstrap_admin import bootstrap_admin
from scripts.setup_postgres_roles import (
    SQL_FILE_PATH,
    apply_least_privilege_grants,
    apply_roles_and_passwords,
    prepare_sql_script,
)
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"
EPHEMERAL_PG_IMAGE = "postgres:16.8-alpine"
ISOLATION_LABEL_KEY = "zylar.test.role_isolation"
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
        inspect = subprocess.run(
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
        if inspect.returncode != 0:
            return
        iso_val, run_val = inspect.stdout.strip().split("|", 1)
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
    """Waits for authenticated TCP readiness (`SELECT 1`) against the host-mapped port.

    Does not rely on Unix-socket `pg_isready`, retries only transient startup
    `psycopg.OperationalError`, checks container liveness to fail fast on unexpected
    termination, and uses bounded connection timeouts and a monotonic deadline.
    """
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
            last_error = f"{type(exc).__name__}: {str(exc).replace(admin_pass, '[REDACTED]') if admin_pass else str(exc)}"
        except Exception as exc:
            # Non-transient / configuration error: fail immediately without retrying
            diag = _sanitized_container_diagnostics(container_id, (admin_pass,))
            raise RuntimeError(
                f"Ephemeral PostgreSQL readiness failed ({type(exc).__name__}): {diag}"
            ) from exc

        # Detect unexpected container exit immediately instead of waiting until deadline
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
                    f"Ephemeral PostgreSQL container terminated unexpectedly ({st.stdout.strip()}): {diag}"
                )
        except RuntimeError:
            raise
        except Exception:
            pass

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            diag = _sanitized_container_diagnostics(container_id, (admin_pass,))
            raise RuntimeError(
                f"Ephemeral PostgreSQL container failed authenticated TCP readiness within "
                f"{timeout_seconds:.1f}s (last_error={last_error[:300]}): {diag}"
            )
        time.sleep(min(retry_interval_seconds, remaining))


def _start_ephemeral_pg_container(run_id: str) -> dict[str, Any]:
    """Starts a dedicated single-use PostgreSQL 16 container on an OS-assigned loopback port."""
    admin_user = "ephemeral_pg_admin"
    admin_pass = f"eph_{secrets.token_hex(16)}"
    db_name = f"zylar_ephemeral_{run_id}"
    container_name = f"zylar-test-pg-roles-{run_id}"

    container_id = ""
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
            env={**os.environ, "POSTGRES_PASSWORD": admin_pass},
        )
        if run_res.returncode != 0:
            raise RuntimeError(
                f"Failed to launch ephemeral PostgreSQL container: {run_res.stderr.strip()}"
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
                "Could not resolve mapped host port for ephemeral PostgreSQL container."
            )
        host_port = int(port_res.stdout.strip().splitlines()[0].rsplit(":", 1)[1])

        encoded_pass = urllib.parse.quote(admin_pass, safe="")
        admin_url = (
            f"postgresql+psycopg://{admin_user}:{encoded_pass}@127.0.0.1:{host_port}/{db_name}"
        )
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
            "admin_url": admin_url,
            "host": "127.0.0.1",
            "port": host_port,
        }
    except Exception:
        if container_id:
            _cleanup_owned_container(container_id, run_id)
        raise


def _resolve_isolation_mode() -> str:
    """Only permits role-mutating tests against a dedicated test-owned ephemeral Docker cluster."""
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
        "PostgreSQL role-privilege tests require a running Docker daemon to launch a "
        "dedicated test-owned ephemeral PostgreSQL 16 container. Database comments and "
        "shared/external clusters are never accepted as proof of isolation."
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


def _provision_isolated_roles_db(
    *,
    mig_override_fn: Any | None = None,
) -> dict[str, Any]:
    """Provisions a dedicated test-owned ephemeral PostgreSQL cluster mirroring fresh Compose order:
    1. Create roles & passwords (before tables exist)
    2. Run Alembic upgrade head as zylar_migration
    3. Apply post-migration least-privilege grants (--grants-only equivalent)
    4. Run advisory-locked bootstrap_admin as zylar_migration
    """
    run_id = uuid.uuid4().hex[:12]
    container_info: dict[str, Any] | None = None
    test_db_name = ""
    mode = _resolve_isolation_mode()

    if mode != "docker_ephemeral":
        raise RuntimeError(
            "Refusing to run role-mutating PostgreSQL tests without a dedicated test-owned ephemeral cluster."
        )

    try:
        container_info = _start_ephemeral_pg_container(run_id)
        test_db_name = container_info["db_name"]
        test_db_url = container_info["admin_url"]
        parsed = urllib.parse.urlsplit(test_db_url)

        mig_pass = f"test_mig_pass_{secrets.token_hex(12)}"
        app_pass = f"test_app_pass_{secrets.token_hex(12)}"
        read_pass = f"test_read_pass_{secrets.token_hex(12)}"
        admin_psycopg_url = test_db_url.replace("postgresql+psycopg://", "postgresql://")

        # Step 1: Provision roles & passwords inside the isolated cluster before tables exist
        with psycopg.connect(admin_psycopg_url, autocommit=False) as conn:
            with conn.cursor() as cur:
                apply_roles_and_passwords(cur, mig_pass, app_pass, read_pass)
                apply_least_privilege_grants(cur)
            conn.commit()

        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 5432
        mig_url = f"postgresql+psycopg://zylar_migration:{urllib.parse.quote(mig_pass, safe='')}@{host}:{port}/{test_db_name}"
        app_url = f"postgresql+psycopg://zylar_app:{urllib.parse.quote(app_pass, safe='')}@{host}:{port}/{test_db_name}"
        read_url = f"postgresql+psycopg://zylar_read:{urllib.parse.quote(read_pass, safe='')}@{host}:{port}/{test_db_name}"

        # Step 2: Run Alembic migrations as zylar_migration (not superuser)
        if mig_override_fn is not None:
            mig_override_fn(mig_url)
        else:
            cfg = Config(str(ALEMBIC_INI_PATH))
            cfg.set_main_option("sqlalchemy.url", mig_url)
            command.upgrade(cfg, "head")

        # Step 3: Post-migration grants (--grants-only equivalent)
        with psycopg.connect(admin_psycopg_url, autocommit=False) as conn:
            with conn.cursor() as cur:
                apply_least_privilege_grants(cur)
            conn.commit()

        # Step 4: Bootstrap initial administrator as zylar_migration
        bootstrap_admin(
            mig_url,
            admin_username="admin",
            admin_password=f"BootAdmin!{secrets.token_hex(8)}",
        )

        return {
            "db_name": test_db_name,
            "admin_url": test_db_url,
            "mig_url": mig_url,
            "app_url": app_url,
            "read_url": read_url,
            "mig_pass": mig_pass,
            "app_pass": app_pass,
            "read_pass": read_pass,
            "_container_info": container_info,
            "_run_id": run_id,
        }
    except Exception:
        _teardown_isolated_roles_db(container_info, run_id)
        raise


def _teardown_isolated_roles_db(
    container_info: dict[str, Any] | None,
    run_id: str,
) -> None:
    if container_info is not None:
        _cleanup_owned_container(container_info["container_id"], run_id)


@pytest.fixture
def disposable_roles_test_db():
    """Pytest fixture providing a single-use dedicated PostgreSQL container with guaranteed cleanup."""
    info = _provision_isolated_roles_db()
    try:
        yield info
    finally:
        _teardown_isolated_roles_db(
            info.get("_container_info"),
            info.get("_run_id", ""),
        )


def test_postgres_role_privileges_matrix(disposable_roles_test_db):
    """Verifies that zylar_app and zylar_read strictly adhere to least privilege boundaries."""
    app_url = disposable_roles_test_db["app_url"]
    read_url = disposable_roles_test_db["read_url"]

    app_engine = create_engine(app_url)
    read_engine = create_engine(read_url)

    # 1. zylar_app cannot drop tables or execute DDL
    with pytest.raises(DBAPIError) as exc_info:
        with app_engine.begin() as conn:
            conn.execute(text("DROP TABLE incidents"))
    assert (
        "must be owner" in str(exc_info.value).lower()
        or "permission denied" in str(exc_info.value).lower()
    )

    # 2. zylar_app cannot truncate tables
    with pytest.raises(DBAPIError) as exc_info:
        with app_engine.begin() as conn:
            conn.execute(text("TRUNCATE TABLE incidents"))
    assert "permission denied" in str(exc_info.value).lower()

    # 3. zylar_app cannot delete from operational tables
    with pytest.raises(DBAPIError) as exc_info:
        with app_engine.begin() as conn:
            conn.execute(text("DELETE FROM incidents WHERE 1=1"))
    assert "permission denied" in str(exc_info.value).lower()

    # 4. zylar_app cannot update audit_logs (append-only)
    with pytest.raises(DBAPIError) as exc_info:
        with app_engine.begin() as conn:
            conn.execute(text("UPDATE audit_logs SET action = 'tampered'"))
    assert "permission denied" in str(exc_info.value).lower()

    # 5. zylar_app cannot create new tables in public schema
    with pytest.raises(DBAPIError) as exc_info:
        with app_engine.begin() as conn:
            conn.execute(text("CREATE TABLE evil_table (id INT)"))
    assert "permission denied" in str(exc_info.value).lower()

    # 6. zylar_read cannot insert, update, or delete
    with pytest.raises(DBAPIError) as exc_info:
        with read_engine.begin() as conn:
            conn.execute(text("DELETE FROM incidents WHERE 1=1"))
    assert "permission denied" in str(exc_info.value).lower()

    with pytest.raises(DBAPIError) as exc_info:
        with read_engine.begin() as conn:
            conn.execute(text("UPDATE incidents SET status = 'closed'"))
    assert "permission denied" in str(exc_info.value).lower()

    with pytest.raises(DBAPIError) as exc_info:
        with read_engine.begin() as conn:
            conn.execute(text("INSERT INTO audit_logs (id, action) VALUES (99999, 'evil')"))
    assert "permission denied" in str(exc_info.value).lower()

    # 7. zylar_read can query operational tables
    with read_engine.begin() as conn:
        result = conn.execute(text("SELECT count(*) FROM incidents")).scalar()
        assert result == 0

    # 8. Positive DML checks: zylar_app CAN insert/select/update incidents & append audit_logs
    inc_uuid = str(uuid.uuid4())
    with app_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO public.incidents (id, incident_id, idempotency_key, timestamp, "
                "attack_classification, risk_score, risk_category, mitigation_plan, threat_intel, "
                "anomalous_events_count, status, created_at, updated_at) "
                "VALUES (:id, :inc_id, :ikey, NOW(), 'Port Scan', 40, 'Medium', '[]'::jsonb, '{}'::jsonb, "
                "1, 'NEW', NOW(), NOW())"
            ),
            {"id": inc_uuid, "inc_id": f"ZYLAR-INC-{inc_uuid[:8]}", "ikey": f"key-{inc_uuid}"},
        )
        conn.execute(
            text("UPDATE public.incidents SET status = 'TRIAGED' WHERE id = :id"),
            {"id": inc_uuid},
        )
        conn.execute(
            text(
                "INSERT INTO public.audit_logs (actor, action, incident_id, correlation_id, details) "
                "VALUES ('zylar_app_test', 'INCIDENT_CREATED', :id, :cid, '{}'::jsonb)"
            ),
            {"id": inc_uuid, "cid": f"corr-{inc_uuid[:8]}"},
        )
        assert (
            conn.execute(
                text("SELECT status FROM public.incidents WHERE id = :id"), {"id": inc_uuid}
            ).scalar()
            == "TRIAGED"
        )
        assert (
            conn.execute(
                text("SELECT count(*) FROM public.users WHERE username = 'admin'")
            ).scalar()
            == 1
        )

    app_engine.dispose()
    read_engine.dispose()


def test_postgres_sequence_privileges(disposable_roles_test_db):
    """Verifies sequence USAGE is granted to zylar_app, but UPDATE (setval) is forbidden."""
    admin_url = disposable_roles_test_db["admin_url"]
    app_url = disposable_roles_test_db["app_url"]

    # As admin, create a sequence and transfer ownership to zylar_migration
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text("CREATE SEQUENCE public.test_seq START 1;"))
        conn.execute(text("ALTER SEQUENCE public.test_seq OWNER TO zylar_migration;"))
        conn.execute(text("GRANT USAGE ON SEQUENCE public.test_seq TO zylar_app;"))
    admin_engine.dispose()

    app_engine = create_engine(app_url)
    with app_engine.begin() as conn:
        # nextval works with USAGE privilege
        val = conn.execute(text("SELECT nextval('public.test_seq')")).scalar()
        assert val == 1

        # setval requires UPDATE privilege and must fail
        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text("SELECT setval('public.test_seq', 100)"))
        assert "permission denied" in str(exc_info.value).lower()

    app_engine.dispose()


def test_users_table_column_restrictions_and_reconciler(disposable_roles_test_db):
    """Tests that re-running 00_init_roles.sql on newly created users table correctly enforces:
    1. zylar_app CANNOT insert into role column (preventing privilege escalation to admin).
    2. zylar_app CANNOT update role column.
    3. zylar_read CANNOT select from users table, only from users_public_view (no password hashes).
    """
    admin_url = disposable_roles_test_db["admin_url"]
    app_url = disposable_roles_test_db["app_url"]
    read_url = disposable_roles_test_db["read_url"]

    mig_pass = disposable_roles_test_db["mig_pass"]
    app_pass = disposable_roles_test_db["app_pass"]
    read_pass = disposable_roles_test_db["read_pass"]

    # 1. Re-run 00_init_roles.sql as reconciler to demonstrate reconciliation idempotency
    sql_template = SQL_FILE_PATH.read_text(encoding="utf-8")
    prepared_sql = prepare_sql_script(sql_template, mig_pass, app_pass, read_pass)
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text(prepared_sql))
    admin_engine.dispose()

    app_engine = create_engine(app_url)
    read_engine = create_engine(read_url)

    # 3. zylar_app can insert user WITHOUT specifying role (default 'analyst' is assigned)
    user_id = str(uuid.uuid4())
    with app_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO public.users (id, username, hashed_password, disabled) "
                "VALUES (:id, :username, :hashed_password, :disabled)"
            ),
            {
                "id": user_id,
                "username": "analyst_bob",
                "hashed_password": "hash123456",
                "disabled": False,
            },
        )

    # 4. zylar_app CANNOT insert user specifying role='admin'
    evil_id = str(uuid.uuid4())
    with pytest.raises(DBAPIError) as exc_info:
        with app_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO public.users (id, username, hashed_password, role, disabled) "
                    "VALUES (:id, :username, :hashed_password, :role, :disabled)"
                ),
                {
                    "id": evil_id,
                    "username": "evil_admin",
                    "hashed_password": "hash123456",
                    "role": "admin",
                    "disabled": False,
                },
            )
    assert "permission denied" in str(exc_info.value).lower()

    # 5. zylar_app CANNOT update role column
    with pytest.raises(DBAPIError) as exc_info:
        with app_engine.begin() as conn:
            conn.execute(
                text("UPDATE public.users SET role = 'admin' WHERE id = :id"),
                {"id": user_id},
            )
    assert "permission denied" in str(exc_info.value).lower()

    # 6. zylar_app CAN update permitted non-privileged column (disabled)
    with app_engine.begin() as conn:
        conn.execute(
            text("UPDATE public.users SET disabled = TRUE WHERE id = :id"),
            {"id": user_id},
        )

    # 7. zylar_read CANNOT select directly from users table
    with pytest.raises(DBAPIError) as exc_info:
        with read_engine.begin() as conn:
            conn.execute(text("SELECT hashed_password FROM public.users"))
    assert "permission denied" in str(exc_info.value).lower()

    # 8. zylar_read CAN select from users_public_view and hashed_password is NOT exposed
    with read_engine.begin() as conn:
        row = (
            conn.execute(
                text("SELECT * FROM public.users_public_view WHERE id = :id"), {"id": user_id}
            )
            .mappings()
            .first()
        )
        assert row is not None
        assert row["username"] == "analyst_bob"
        assert row["role"] == "analyst"
        assert row["disabled"] is True
        assert "hashed_password" not in row

    app_engine.dispose()
    read_engine.dispose()


def test_init_postgres_sh_fails_closed_on_missing_or_empty_env() -> None:
    """Fresh postgres container MUST refuse initialization when ZYLAR_ENVIRONMENT is unset/empty."""
    repo_root = Path(__file__).resolve().parents[2]
    init_sh = (repo_root / "scripts" / "sql" / "init-postgres.sh").as_posix()
    sql_dir = (repo_root / "scripts" / "sql").as_posix()
    for env_args in ([], ["-e", "ZYLAR_ENVIRONMENT="], ["-e", "ZYLAR_ENVIRONMENT=   "]):
        rid = uuid.uuid4().hex[:8]
        cname = f"zylar-test-init-fail-{rid}"
        ephem_pw = f"ephem_{secrets.token_hex(8)}"
        try:
            res = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--name",
                    cname,
                    "--label",
                    f"{ISOLATION_LABEL_KEY}=true",
                    "--label",
                    f"{RUN_ID_LABEL_KEY}={rid}",
                    "-e",
                    "POSTGRES_DB=zylar_init_fail_test",
                    "-e",
                    "POSTGRES_USER=postgres",
                    "-e",
                    "POSTGRES_PASSWORD",
                    *env_args,
                    "-v",
                    f"{sql_dir}:/scripts/sql:ro",
                    "-v",
                    f"{init_sh}:/docker-entrypoint-initdb.d/init-postgres.sh:ro",
                    EPHEMERAL_PG_IMAGE,
                ],
                capture_output=True,
                text=True,
                timeout=60,
                env={"PATH": os.environ.get("PATH", ""), "POSTGRES_PASSWORD": ephem_pw},
            )
            assert res.returncode != 0, "init-postgres.sh must fail closed when ZYLAR_ENVIRONMENT is unset/empty"
            assert "ZYLAR_ENVIRONMENT must be explicitly set" in (res.stderr + res.stdout)
        finally:
            subprocess.run(["docker", "rm", "-f", "-v", cname], capture_output=True, text=True, timeout=15)


def test_init_postgres_sh_real_psql_password_round_trip() -> None:
    """Verifies fresh-container init-postgres.sh with real psql escaping for backslashes & apostrophes."""
    run_id = uuid.uuid4().hex[:12]
    container_name = f"zylar-test-init-rt-{run_id}"
    repo_root = Path(__file__).resolve().parents[2]
    init_sh = (repo_root / "scripts" / "sql" / "init-postgres.sh").as_posix()
    sql_dir = (repo_root / "scripts" / "sql").as_posix()
    db_name = f"zylar_init_rt_{run_id}"

    admin_pass = f"adm_{secrets.token_hex(8)}"
    # Synthetic passwords covering backslashes, apostrophes, doubled escapes, and mixed sequences.
    mig_pass = f"m\\g'{secrets.token_hex(4)}''x\\\\y"
    app_pass = f"a\\'p\\\\'{secrets.token_hex(4)}$1!"
    read_pass = f"r''d\\'{secrets.token_hex(4)}\\\\z"

    container_id = ""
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
                "POSTGRES_USER=postgres",
                "-e",
                "POSTGRES_PASSWORD",
                "-e",
                "ZYLAR_ENVIRONMENT=staging",
                "-e",
                "ZYLAR_MIGRATION_DB_PASSWORD",
                "-e",
                "ZYLAR_APP_DB_PASSWORD",
                "-e",
                "ZYLAR_READ_DB_PASSWORD",
                "-v",
                f"{sql_dir}:/scripts/sql:ro",
                "-v",
                f"{init_sh}:/docker-entrypoint-initdb.d/init-postgres.sh:ro",
                EPHEMERAL_PG_IMAGE,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            env={
                "PATH": os.environ.get("PATH", ""),
                "POSTGRES_PASSWORD": admin_pass,
                "ZYLAR_MIGRATION_DB_PASSWORD": mig_pass,
                "ZYLAR_APP_DB_PASSWORD": app_pass,
                "ZYLAR_READ_DB_PASSWORD": read_pass,
            },
        )
        assert run_res.returncode == 0, "Failed to start ephemeral Postgres container for init-postgres.sh round-trip"
        container_id = run_res.stdout.strip()

        port_res = subprocess.run(
            ["docker", "port", container_id, "5432/tcp"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert port_res.returncode == 0 and port_res.stdout.strip()
        host_port = int(port_res.stdout.strip().splitlines()[0].rsplit(":", 1)[1])

        admin_url = f"postgresql://postgres:{urllib.parse.quote(admin_pass, safe='')}@127.0.0.1:{host_port}/{db_name}"
        _wait_for_postgres_tcp_ready(container_id, admin_url, admin_pass=admin_pass, timeout_seconds=60.0)

        # Every role must authenticate over TCP with the exact unescaped original password.
        for role, pw in (
            ("zylar_migration", mig_pass),
            ("zylar_app", app_pass),
            ("zylar_read", read_pass),
        ):
            with psycopg.connect(
                host="127.0.0.1",
                port=host_port,
                dbname=db_name,
                user=role,
                password=pw,
                connect_timeout=5,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT current_user")
                    row = cur.fetchone()
                    assert row is not None and row[0] == role, f"Unexpected authenticated role for {role}"
    finally:
        if container_id:
            _cleanup_owned_container(container_id, run_id)

