from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from tests.integration import test_postgres_role_privileges as pg_roles


def test_refuses_unverified_shared_cluster_even_with_comment_marker(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(pg_roles, "_docker_available", lambda: False)
    # Database-comment marker env vars must NEVER bypass dedicated-container requirement
    monkeypatch.setenv("ZYLAR_EPHEMERAL_PG_ROLES_ISOLATED", "1")
    monkeypatch.setenv("ZYLAR_EPHEMERAL_PG_ROLES_MARKER", "some-matching-comment")

    assert pg_roles._resolve_isolation_mode() == "unavailable"
    with pytest.raises(RuntimeError, match="dedicated test-owned ephemeral cluster"):
        pg_roles._provision_isolated_roles_db()


def test_cleanup_refuses_container_with_mismatched_labels():
    fake_inspect = MagicMock(returncode=0, stdout="true|different-run-id\n")
    with patch.object(pg_roles.subprocess, "run", return_value=fake_inspect) as mock_run:
        with pytest.raises(RuntimeError, match="ownership labels do not match"):
            pg_roles._cleanup_owned_container("cid-123", "expected-run-id")
    assert mock_run.call_count == 1  # docker rm was never called


def test_cleanup_runs_on_forced_migration_failure(monkeypatch: pytest.MonkeyPatch):
    fake_info = {
        "container_id": "cid-owned",
        "run_id": "run-abc",
        "db_name": "zylar_ephemeral_run-abc",
        "admin_url": "postgresql+psycopg://ephemeral_pg_admin:pw@127.0.0.1:54321/zylar_ephemeral_run-abc",
        "host": "127.0.0.1",
        "port": 54321,
    }
    monkeypatch.setattr(pg_roles, "_resolve_isolation_mode", lambda: "docker_ephemeral")
    monkeypatch.setattr(pg_roles, "_start_ephemeral_pg_container", lambda _rid: fake_info)
    monkeypatch.setattr(pg_roles, "apply_roles_and_passwords", lambda *_a: None)
    monkeypatch.setattr(pg_roles, "apply_least_privilege_grants", lambda *_a: None)

    cleaned: list[tuple[str, str]] = []
    monkeypatch.setattr(
        pg_roles,
        "_cleanup_owned_container",
        lambda cid, rid: cleaned.append((cid, rid)),
    )

    fake_conn = MagicMock()
    fake_conn.__enter__.return_value = fake_conn
    fake_conn.cursor.return_value.__enter__.return_value = MagicMock()
    monkeypatch.setattr(pg_roles.psycopg, "connect", lambda *a, **kw: fake_conn)

    def _boom(_mig_url: str) -> None:
        raise RuntimeError("forced migration failure")

    with pytest.raises(RuntimeError, match="forced migration failure"):
        pg_roles._provision_isolated_roles_db(mig_override_fn=_boom)

    assert len(cleaned) == 1
    assert cleaned[0][0] == "cid-owned"


def test_cleanup_runs_on_forced_setup_failure_after_container_start(
    monkeypatch: pytest.MonkeyPatch,
):
    calls: list[list[str]] = []

    def _fake_run(cmd, *args, **kwargs):
        calls.append(list(cmd))
        if cmd[:2] == ["docker", "run"]:
            return MagicMock(returncode=0, stdout="cid-setup-fail\n", stderr="")
        if cmd[:2] == ["docker", "port"]:
            return MagicMock(returncode=1, stdout="", stderr="no port")
        if cmd[:2] == ["docker", "inspect"]:
            return MagicMock(returncode=0, stdout="true|run-xyz\n", stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pg_roles.subprocess, "run", _fake_run)

    with pytest.raises(RuntimeError, match="Could not resolve mapped host port"):
        pg_roles._start_ephemeral_pg_container("run-xyz")

    assert any(c[:4] == ["docker", "rm", "-f", "-v"] and c[4] == "cid-setup-fail" for c in calls)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_db",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_prod",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_staging",
        "postgresql+psycopg://app:pw@db.internal:5432/zylar_test_remote",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/my_app_data",
    ],
)
def test_validate_test_database_url_refuses_operational_or_unverified(bad_url: str):
    from tests.conftest import validate_test_database_url

    with pytest.raises(RuntimeError):
        validate_test_database_url(bad_url)


@pytest.mark.parametrize(
    "good_url",
    [
        "postgresql+psycopg://disposable:unused@127.0.0.1:59999/zylar_never_connect",
        "postgresql+psycopg://postgres:ci@127.0.0.1:5434/zylar_ci_db",
        "postgresql+psycopg://postgres:t@localhost:5432/zylar_test_roles_abc",
        "postgresql+psycopg://postgres:t@[::1]:15434/zylar_p9_rev",
        "sqlite:///:memory:",
    ],
)
def test_validate_test_database_url_accepts_disposable_loopback(good_url: str):
    from tests.conftest import validate_test_database_url

    validate_test_database_url(good_url)


def test_init_postgres_sh_quoting_and_control_character_rejection(tmp_path):
    """Tests scripts/sql/init-postgres.sh via bash with a fake psql shim (zero DB connections)."""
    import os
    import shutil
    import subprocess
    from pathlib import Path

    bash = r"C:\Program Files\Git\bin\bash.exe"
    if not Path(bash).exists():
        bash = shutil.which("bash") or ""
    if not bash:
        pytest.skip("bash not available in this environment")

    script_src = Path(__file__).resolve().parents[2] / "scripts" / "sql" / "init-postgres.sh"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    captured = tmp_path / "stdin.sql"
    captured_args = tmp_path / "argv.txt"
    psql_shim = fake_bin / "psql"
    psql_shim.write_text(
        f'#!/bin/bash\nprintf "%s\\n" "$@" > "{captured_args.as_posix()}"\ncat > "{captured.as_posix()}"\n',
        encoding="utf-8",
    )
    os.chmod(psql_shim, 0o755)

    # Create a patched copy pointing at a stub 00_init_roles.sql in tmp_path
    stub_sql = tmp_path / "00_init_roles.sql"
    stub_sql.write_text("-- stub\n", encoding="utf-8")
    patched = tmp_path / "init-postgres.sh"
    patched.write_text(
        script_src.read_text(encoding="utf-8").replace(
            "/scripts/sql/00_init_roles.sql", stub_sql.as_posix()
        ),
        encoding="utf-8",
    )

    env_base = os.environ.copy()
    env_base.update(
        {
            "PATH": f"{fake_bin.as_posix()}:{env_base.get('PATH', '')}",
            "POSTGRES_USER": "postgres",
            "POSTGRES_DB": "zylar_test_init",
            "ZYLAR_ENVIRONMENT": "staging",
        }
    )

    # 1. Valid synthetic quotes, backslashes, and dollar signs escape cleanly over stdin (never in argv)
    env_ok = dict(env_base)
    env_ok["ZYLAR_MIGRATION_DB_PASSWORD"] = "pa'ss''word_123456"
    env_ok["ZYLAR_APP_DB_PASSWORD"] = r"back\slash\\pw_123456"
    env_ok["ZYLAR_READ_DB_PASSWORD"] = r"mix'ed\pw$1_123456"
    res_ok = subprocess.run([bash, str(patched)], env=env_ok, capture_output=True, text=True)
    assert res_ok.returncode == 0, res_ok.stderr
    sql_in = captured.read_text(encoding="utf-8")
    argv_txt = captured_args.read_text(encoding="utf-8")
    assert "-X" in argv_txt.splitlines()
    assert "\\set migration_password 'pa''ss''''word_123456'" in sql_in
    assert "\\set app_password 'back\\\\slash\\\\\\\\pw_123456'" in sql_in
    assert "\\set read_password 'mix''ed\\\\pw$1_123456'" in sql_in
    assert "pa'ss" not in argv_txt
    assert "back\\slash" not in argv_txt
    assert "mix'ed" not in argv_txt

    # 2. Control characters (LF, trailing LF, CR, TAB, BEL, DEL) are rejected without leaking password
    for bad_pw in ("bad\npass", "bad\n", "bad\rpass", "bad\tpass", "bad\x07pass", "bad\x7fpass"):
        env_bad = dict(env_ok)
        env_bad["ZYLAR_APP_DB_PASSWORD"] = bad_pw
        res_bad = subprocess.run([bash, str(patched)], env=env_bad, capture_output=True, text=True)
        assert res_bad.returncode != 0
        assert "disallowed control characters" in res_bad.stderr
        assert "bad" not in res_bad.stderr

    # 3. Staging/production rejects short, placeholder, whitespace-only, and duplicate passwords
    for weak_pw in ("   ", "short", "dev_app_pass_123"):
        env_weak = dict(env_ok)
        env_weak["ZYLAR_APP_DB_PASSWORD"] = weak_pw
        res_weak = subprocess.run([bash, str(patched)], env=env_weak, capture_output=True, text=True)
        assert res_weak.returncode != 0
    env_dup = dict(env_ok)
    env_dup["ZYLAR_APP_DB_PASSWORD"] = env_ok["ZYLAR_MIGRATION_DB_PASSWORD"]
    res_dup = subprocess.run([bash, str(patched)], env=env_dup, capture_output=True, text=True)
    assert res_dup.returncode != 0
    assert "distinct" in res_dup.stderr


def test_migration_tests_refuse_external_cluster_without_docker(
    monkeypatch: pytest.MonkeyPatch,
):
    from tests.integration import test_postgres_migrations as pg_mig

    monkeypatch.setattr(pg_mig, "_docker_available", lambda: False)
    # Loopback + disposable naming MUST NOT bypass dedicated container ownership
    monkeypatch.setenv(
        "ZYLAR_DATABASE_URL",
        "postgresql+psycopg://postgres:pw@127.0.0.1:5432/zylar_test_mig_loopback",
    )

    assert pg_mig._resolve_isolation_mode() == "unavailable"
    gen = pg_mig.disposable_test_db.__wrapped__()
    with pytest.raises(RuntimeError, match="dedicated test-owned ephemeral cluster"):
        next(gen)


def test_migration_cleanup_refuses_mismatched_labels():
    from tests.integration import test_postgres_migrations as pg_mig

    fake_inspect = MagicMock(returncode=0, stdout="true|other-run-id\n")
    with patch.object(pg_mig.subprocess, "run", return_value=fake_inspect) as mock_run:
        with pytest.raises(RuntimeError, match="ownership labels do not match"):
            pg_mig._cleanup_owned_container("cid-mig-123", "expected-mig-run")
    assert mock_run.call_count == 1  # docker rm was never called


def test_migration_setup_failure_cleans_up_owned_container(
    monkeypatch: pytest.MonkeyPatch,
):
    from tests.integration import test_postgres_migrations as pg_mig

    calls: list[list[str]] = []

    def _fake_run(cmd, *args, **kwargs):
        calls.append(list(cmd))
        if cmd[:2] == ["docker", "run"]:
            return MagicMock(returncode=0, stdout="cid-mig-fail\n", stderr="")
        if cmd[:2] == ["docker", "port"]:
            return MagicMock(returncode=1, stdout="", stderr="no port")
        if cmd[:2] == ["docker", "inspect"]:
            return MagicMock(returncode=0, stdout="true|run-mig-xyz\n", stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pg_mig.subprocess, "run", _fake_run)

    with pytest.raises(RuntimeError, match="Could not resolve mapped host port"):
        pg_mig._start_ephemeral_pg_container("run-mig-xyz")

    assert any(c[:4] == ["docker", "rm", "-f", "-v"] and c[4] == "cid-mig-fail" for c in calls)


@pytest.mark.parametrize(
    ("effective_user", "is_superuser", "expected_user", "require_non_super", "msg"),
    [
        ("postgres", True, "zylar_migration", True, "expected 'zylar_migration'"),
        ("postgres", True, None, True, "refused superuser role 'postgres'"),
        ("zylar_app", False, "zylar_migration", False, "expected 'zylar_migration'"),
    ],
)
def test_bootstrap_admin_rejects_unexpected_or_superuser_identity(
    monkeypatch: pytest.MonkeyPatch,
    effective_user: str,
    is_superuser: bool,
    expected_user: str | None,
    require_non_super: bool,
    msg: str,
):
    from scripts import bootstrap_admin as ba

    fake_cur = MagicMock()
    fake_cur.fetchone.return_value = (effective_user, is_superuser)
    fake_conn = MagicMock()
    fake_conn.__enter__.return_value = fake_conn
    fake_conn.cursor.return_value.__enter__.return_value = fake_cur
    monkeypatch.setattr(ba.psycopg, "connect", lambda *a, **kw: fake_conn)

    with pytest.raises(PermissionError, match=msg):
        ba.bootstrap_admin(
            "postgresql://unused:unused@127.0.0.1:59999/zylar_never_connect",
            admin_username="ci_admin",
            admin_password="ValidStrongPassword123!",
            expected_user=expected_user,
            require_non_superuser=require_non_super,
        )


@pytest.mark.parametrize(
    "bypass_url",
    [
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?host=prod.db.internal",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?hostaddr=10.0.0.5",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?port=6432",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?dbname=zylar_db",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?service=prod_service",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?servicefile=/etc/pg_service.conf",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?passfile=/root/.pgpass",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?target_session_attrs=read-write",
        "postgresql+psycopg://app:pw@127.0.0.1:5432/zylar_test_ok?HOST=/var/run/postgresql",
        "postgresql+psycopg:///zylar_test_ok",
        "postgresql+psycopg://app:pw@127.0.0.1,prod.internal:5432/zylar_test_ok",
        "postgresql+psycopg://app:pw@127.0.0.1%2cprod.internal:5432/zylar_test_ok",
    ],
)
def test_validate_test_database_url_blocks_query_socket_and_multihost_bypasses(bypass_url: str):
    from tests.conftest import validate_test_database_url

    with pytest.raises(RuntimeError):
        validate_test_database_url(bypass_url)


@pytest.mark.parametrize(
    "pg_env_var",
    ["PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGSERVICE", "PGSERVICEFILE"],
)
def test_validate_no_libpq_env_overrides_blocks_pg_env_vars(pg_env_var: str):
    from tests.conftest import validate_no_libpq_env_overrides

    with pytest.raises(RuntimeError, match=pg_env_var):
        validate_no_libpq_env_overrides({pg_env_var: "override-value"})


@pytest.mark.parametrize("module_name", ["roles", "migrations"])
def test_tcp_readiness_retries_transient_error_then_succeeds(
    monkeypatch: pytest.MonkeyPatch, module_name: str
):
    if module_name == "roles":
        from tests.integration import test_postgres_role_privileges as mod
    else:
        from tests.integration import test_postgres_migrations as mod

    attempts = {"n": 0}

    def _fake_connect(url: str, connect_timeout: int = 2):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise mod.psycopg.OperationalError("server closed the connection unexpectedly")
        cur = MagicMock()
        cur.fetchone.return_value = (1,)
        conn = MagicMock()
        conn.__enter__.return_value = conn
        conn.cursor.return_value.__enter__.return_value = cur
        return conn

    monkeypatch.setattr(mod.psycopg, "connect", _fake_connect)
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda *a, **kw: MagicMock(returncode=0, stdout="running\n", stderr=""),
    )
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)

    mod._wait_for_postgres_tcp_ready(
        "cid-ready",
        "postgresql://u:secret_pw@127.0.0.1:55432/zylar_ephemeral_test",
        admin_pass="secret_pw",
        timeout_seconds=5.0,
        retry_interval_seconds=0.01,
    )
    assert attempts["n"] == 3


@pytest.mark.parametrize("module_name", ["roles", "migrations"])
def test_tcp_readiness_timeout_scrubs_password_and_includes_diagnostics(
    monkeypatch: pytest.MonkeyPatch, module_name: str
):
    if module_name == "roles":
        from tests.integration import test_postgres_role_privileges as mod
    else:
        from tests.integration import test_postgres_migrations as mod

    def _always_fail(url: str, connect_timeout: int = 2):
        raise mod.psycopg.OperationalError("auth failed for super_secret_token_99")

    monkeypatch.setattr(mod.psycopg, "connect", _always_fail)
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda cmd, *a, **kw: MagicMock(
            returncode=0,
            stdout="running\n" if "inspect" in cmd else "init line super_secret_token_99\n",
            stderr="",
        ),
    )
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)

    with pytest.raises(RuntimeError, match="failed authenticated TCP readiness") as exc_info:
        mod._wait_for_postgres_tcp_ready(
            "cid-timeout",
            "postgresql://u:super_secret_token_99@127.0.0.1:55432/zylar_ephemeral_test",
            admin_pass="super_secret_token_99",
            timeout_seconds=0.05,
            retry_interval_seconds=0.01,
        )
    assert "super_secret_token_99" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


@pytest.mark.parametrize("module_name", ["roles", "migrations"])
def test_tcp_readiness_fails_fast_on_unexpected_container_exit(
    monkeypatch: pytest.MonkeyPatch, module_name: str
):
    if module_name == "roles":
        from tests.integration import test_postgres_role_privileges as mod
    else:
        from tests.integration import test_postgres_migrations as mod

    calls = {"connect": 0}

    def _fail_once(url: str, connect_timeout: int = 2):
        calls["connect"] += 1
        raise mod.psycopg.OperationalError("connection refused")

    monkeypatch.setattr(mod.psycopg, "connect", _fail_once)
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda cmd, *a, **kw: MagicMock(
            returncode=0,
            stdout="exited\n" if "inspect" in cmd else "fatal crash detail\n",
            stderr="",
        ),
    )

    with pytest.raises(RuntimeError, match="terminated unexpectedly"):
        mod._wait_for_postgres_tcp_ready(
            "cid-dead",
            "postgresql://u:pw@127.0.0.1:55432/zylar_ephemeral_test",
            admin_pass="pw",
            timeout_seconds=30.0,
        )
    assert calls["connect"] == 1


@pytest.mark.parametrize("module_name", ["roles", "migrations"])
def test_tcp_readiness_does_not_retry_non_transient_error(
    monkeypatch: pytest.MonkeyPatch, module_name: str
):
    if module_name == "roles":
        from tests.integration import test_postgres_role_privileges as mod
    else:
        from tests.integration import test_postgres_migrations as mod

    calls = {"connect": 0}

    def _config_err(url: str, connect_timeout: int = 2):
        calls["connect"] += 1
        raise ValueError("invalid DSN")

    monkeypatch.setattr(mod.psycopg, "connect", _config_err)
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda *a, **kw: MagicMock(returncode=0, stdout="", stderr=""),
    )

    with pytest.raises(RuntimeError, match="ValueError"):
        mod._wait_for_postgres_tcp_ready(
            "cid-bad",
            "postgresql://invalid",
            admin_pass="",
            timeout_seconds=30.0,
        )
    assert calls["connect"] == 1


def test_shell_scripts_use_lf_line_endings_and_clean_shebang():
    """Reject CRLF bytes in shell scripts so Linux containers execute shebangs reliably."""
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    sh_files = sorted(repo_root.rglob("*.sh"))
    # Exclude virtualenvs, caches, or .git internals if present locally
    sh_files = [
        p
        for p in sh_files
        if not any(part in {".venv", ".git", "node_modules", "__pycache__"} for part in p.parts)
    ]
    assert repo_root / "scripts" / "sql" / "init-postgres.sh" in sh_files
    for sh_file in sh_files:
        raw = sh_file.read_bytes()
        rel = sh_file.relative_to(repo_root).as_posix()
        assert b"\r" not in raw, f"{rel} contains CR/CRLF bytes; shell scripts must use LF"
        first_line = raw.splitlines(keepends=True)[0] if raw else b""
        if first_line.startswith(b"#!"):
            assert first_line.endswith(b"\n") and not first_line.endswith(b"\r\n"), (
                f"{rel} shebang must end with LF only"
            )
