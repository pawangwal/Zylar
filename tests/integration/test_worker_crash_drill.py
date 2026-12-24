"""Integration tests for worker crash and lease takeover drill (M10.1 hardened)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from scripts.drills import worker_crash_drill as drill

DRILL_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "drills" / "worker_crash_drill.py"


def test_worker_crash_drill_dry_run() -> None:
    """Verify worker crash drill dry run returns valid architectural plan."""
    result = drill.run_worker_crash_drill(dry_run=True)
    assert result["status"] == "DRY_RUN_PASSED"
    assert result["mode"] == "dry_run"
    assert len(result["plan"]) == 11
    assert any("SIGKILL" in step for step in result["plan"])


def test_worker_crash_drill_cli_dry_run() -> None:
    """Verify CLI dry run execution via subprocess exits with 0 and valid JSON."""
    proc = subprocess.run(
        [sys.executable, str(DRILL_SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["status"] == "DRY_RUN_PASSED"


@pytest.mark.parametrize("bad_lease", ["0", "-5", "301"])
def test_worker_crash_drill_cli_rejects_invalid_lease_seconds(bad_lease: str) -> None:
    proc = subprocess.run(
        [sys.executable, str(DRILL_SCRIPT), "--dry-run", "--lease-seconds", bad_lease],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 2


def test_worker_crash_drill_refuses_implicit_db_url() -> None:
    with pytest.raises(RuntimeError, match="refuses implicit settings.database_url"):
        drill.run_worker_crash_drill(db_url=None, lease_seconds=3, dry_run=False)


def test_worker_crash_drill_refuses_unsafe_postgres_targets_and_env_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Even with legacy env flag set, operational DB names and query overrides must fail closed.
    monkeypatch.setenv("ZYLAR_ALLOW_DISPOSABLE_DRILL", "1")
    for bad_url in (
        "postgresql+psycopg://u:pw@127.0.0.1:5432/zylar_db",
        "postgresql+psycopg://u:pw@127.0.0.1:5432/postgres",
        "postgresql+psycopg://u:pw@127.0.0.1:5432/zylar_ephemeral_1?host=evil.internal",
        "postgresql+psycopg://u:pw@127.0.0.1:5432/zylar_ephemeral_1?service=prod",
        "postgresql+psycopg://u:pw@127.0.0.1,evil.internal:5432/zylar_ephemeral_1",
    ):
        with pytest.raises(ValueError, match="Safety violation"):
            drill._validate_disposable_drill_target(
                bad_url,
                expected_container_id="cid-1",
                expected_run_id="run-1234",
            )

    # Valid URL still fails closed without verified Docker container ownership.
    monkeypatch.setattr(
        drill,
        "verify_owned_docker_container",
        MagicMock(side_effect=RuntimeError("Safety violation: missing ownership")),
    )
    with pytest.raises(RuntimeError, match="missing ownership"):
        drill._validate_disposable_drill_target(
            "postgresql+psycopg://u:pw@127.0.0.1:55432/zylar_ephemeral_1",
            expected_container_id=None,
            expected_run_id=None,
        )


@pytest.mark.parametrize("mode", ["worker", "takeover"])
def test_worker_crash_drill_direct_subprocess_mode_refuses_unsafe_target(mode: str) -> None:
    import os

    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "ZYLAR_DRILL_DATABASE_URL": "postgresql+psycopg://u:pw@db.internal:5432/zylar_db",
    }
    proc = subprocess.run(
        [
            sys.executable,
            str(DRILL_SCRIPT),
            "--mode",
            mode,
            "--stream-id",
            "prod-stream",
            "--worker-id",
            "w1",
            "--lease-seconds",
            "3",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        env=env,
    )
    assert proc.returncode == 1
    assert "Safety violation" in (proc.stderr + proc.stdout)


def test_worker_crash_drill_live_execution(tmp_path: Path) -> None:
    """Verify full end-to-end crash drill with subprocesses and lease fencing on isolated SQLite."""
    db_file = tmp_path / "crash_drill_test.db"
    db_url = f"sqlite:///{db_file}"

    result = drill.run_worker_crash_drill(
        db_url=db_url,
        lease_seconds=5,
        dry_run=False,
    )

    assert result["status"] == "SUCCESS"
    assert result["worker_a_killed"] is True
    assert result["immediate_takeover_blocked"] is True
    assert result["takeover_generation_bumped"] is True
    assert result["watermark_advanced"] is True
    assert result["lease_fencing_verified"] is True
    assert result["lease_generation_a"] == 1
    assert result["lease_generation_b"] == 2
