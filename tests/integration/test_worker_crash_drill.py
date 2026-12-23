"""Integration tests for worker crash and lease takeover drill.

Validates process-boundary crash resilience:
1. Dry-run execution generates the comprehensive 11-step plan.
2. Live drill execution runs independent OS subprocesses with SIGKILL/terminate,
   verifying lease retention after crash, immediate takeover rejection,
   post-expiry takeover with generation increment (1 -> 2), watermark continuity,
   and optimistic lease fencing of stale generation writes.
3. Command-line interface invocation via sys.executable works cleanly.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from scripts.drills.worker_crash_drill import run_worker_crash_drill

DRILL_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "drills" / "worker_crash_drill.py"


def test_worker_crash_drill_dry_run():
    """Verify worker crash drill dry run returns valid architectural plan."""
    result = run_worker_crash_drill(dry_run=True)
    assert result["status"] == "DRY_RUN_PASSED"
    assert result["mode"] == "dry_run"
    assert len(result["plan"]) == 11
    assert any("SIGKILL" in step for step in result["plan"])


def test_worker_crash_drill_cli_dry_run():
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


def test_worker_crash_drill_live_execution(tmp_path: Path):
    """Verify full end-to-end crash drill with subprocesses and lease fencing."""
    db_file = tmp_path / "crash_drill_test.db"
    db_url = f"sqlite:///{db_file}"

    # Execute drill with 5-second lease to ensure subprocess startup time on Windows does not lapse early
    result = run_worker_crash_drill(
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
