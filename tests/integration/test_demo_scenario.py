"""Integration tests for the non-destructive end-to-end demo scenario."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import urllib.parse
import uuid
from pathlib import Path

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from scripts.demo_scenario import _validate_disposable_demo_target, run_demo_lifecycle
from scripts.drills._safety import (
    DRILL_ISOLATION_LABEL_KEY,
    DRILL_RUN_ID_LABEL_KEY,
)
from tests.integration.test_postgres_role_privileges import (
    EPHEMERAL_PG_IMAGE,
    _wait_for_postgres_tcp_ready,
)

from zylar.core.settings import get_settings


def test_dry_run_mode_performs_zero_persistent_writes():
    """dry_run=True must validate connectivity and plan steps, producing zero persistent incidents."""
    summary = run_demo_lifecycle(mode="dry_run")
    assert summary["status"] == "DRY_RUN_PASSED"
    assert summary["incidents_created"] == 0


def test_demo_mode_never_deletes_ip_history():
    """Demo cleanup must never delete existing offender history based solely on matching IP."""
    src = (Path(__file__).resolve().parents[2] / "scripts" / "demo_scenario.py").read_text(
        encoding="utf-8"
    )
    assert "DELETE FROM ip_history" not in src


@pytest.mark.parametrize(
    "bad_url",
    [
        "postgresql+psycopg://u:pw@127.0.0.1:5432/zylar_db",
        "postgresql+psycopg://u:pw@127.0.0.1:5432/zylar_prod",
        "postgresql+psycopg://u:pw@127.0.0.1:5432/zylar_ephemeral_1?host=evil.internal",
        "postgresql+psycopg://u:pw@127.0.0.1:5432/zylar_ephemeral_1?service=prod",
    ],
)
def test_demo_refuses_unsafe_postgres_targets(bad_url: str):
    with pytest.raises(ValueError, match="Safety violation"):
        _validate_disposable_demo_target(bad_url)


def test_demo_refuses_postgres_without_container_ownership():
    with pytest.raises(RuntimeError, match="expected ephemeral container ID"):
        _validate_disposable_demo_target(
            "postgresql+psycopg://u:pw@127.0.0.1:55432/zylar_ephemeral_abc123"
        )


@pytest.mark.postgres
def test_demo_mode_executes_in_isolated_environment(monkeypatch: pytest.MonkeyPatch):
    """mode='demo' runs against a positively owned ephemeral PostgreSQL 16 container."""
    if shutil.which("docker") is None:
        pytest.skip("Docker unavailable to launch ephemeral PostgreSQL container.")

    run_id = uuid.uuid4().hex[:12]
    container_name = f"zylar-test-demo-{run_id}"
    db_name = f"zylar_demo_{run_id}"
    admin_user = "demo_ephem_admin"
    admin_pass = f"eph_{secrets.token_hex(12)}"
    container_id = ""
    try:
        res = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container_name,
                "--label",
                f"{DRILL_ISOLATION_LABEL_KEY}=true",
                "--label",
                f"{DRILL_RUN_ID_LABEL_KEY}={run_id}",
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
            env={"PATH": os.environ.get("PATH", ""), "POSTGRES_PASSWORD": admin_pass},
        )
        assert res.returncode == 0
        container_id = res.stdout.strip()
        port_res = subprocess.run(
            ["docker", "port", container_id, "5432/tcp"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert port_res.returncode == 0 and port_res.stdout.strip()
        bind_line = port_res.stdout.strip().splitlines()[0]
        assert bind_line.startswith("127.0.0.1:"), f"Expected loopback binding, got {bind_line}"
        host_port = int(bind_line.rsplit(":", 1)[1])

        enc_pass = urllib.parse.quote(admin_pass, safe="")
        db_url = f"postgresql+psycopg://{admin_user}:{enc_pass}@127.0.0.1:{host_port}/{db_name}"
        psycopg_url = f"postgresql://{admin_user}:{enc_pass}@127.0.0.1:{host_port}/{db_name}"
        _wait_for_postgres_tcp_ready(container_id, psycopg_url, admin_pass=admin_pass, timeout_seconds=45.0)

        cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_url.replace("%", "%%"))
        command.upgrade(cfg, "head")

        # Seed a pre-existing ip_history row matching demo_ip to confirm demo cleanup never deletes it
        demo_run_id = "abcd1234"
        demo_ip = f"10.254.{(int(demo_run_id[:4], 16) % 250) + 1}.{(int(demo_run_id[4:], 16) % 250) + 1}"
        with psycopg.connect(
            host="127.0.0.1", port=host_port, dbname=db_name, user=admin_user, password=admin_pass
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO public.ip_history (ip_address, offense_count, last_seen, last_risk_score) "
                    "VALUES (%s, 7, NOW(), 55)",
                    (demo_ip,),
                )
            conn.commit()

        from zylar.persistence.database import reset_database_manager

        monkeypatch.setenv("ZYLAR_DATABASE_URL", db_url)
        get_settings.cache_clear()
        reset_database_manager()
        try:
            summary = run_demo_lifecycle(
                mode="demo",
                test_stream_prefix="test-soc",
                demo_run_id=demo_run_id,
                expected_container_id=container_id,
                expected_run_id=run_id,
            )
            assert summary["status"] == "SUCCESS"
            assert summary["incidents_created"] == 1
            assert summary["replay_duplicates_created"] == 0
            assert summary["worker_restart_resumed"] is True
        finally:
            reset_database_manager()
            get_settings.cache_clear()

        with psycopg.connect(
            host="127.0.0.1", port=host_port, dbname=db_name, user=admin_user, password=admin_pass
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT offense_count FROM public.ip_history WHERE ip_address = %s",
                    (demo_ip,),
                )
                row = cur.fetchone()
                assert row is not None and row[0] >= 7
    finally:
        if container_id:
            inspect_res = subprocess.run(
                [
                    "docker",
                    "inspect",
                    "--format",
                    f'{{{{index .Config.Labels "{DRILL_ISOLATION_LABEL_KEY}"}}}}|'
                    f'{{{{index .Config.Labels "{DRILL_RUN_ID_LABEL_KEY}"}}}}',
                    container_id,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if inspect_res.returncode == 0 and inspect_res.stdout.strip() == f"true|{run_id}":
                rm_res = subprocess.run(
                    ["docker", "rm", "-f", "-v", container_id],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                assert rm_res.returncode == 0 or "no such container" in rm_res.stderr.lower()

