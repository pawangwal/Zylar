#!/usr/bin/env python3
"""Zylar Ingestion Worker Process Crash & Lease Takeover Drill.

Validates process-boundary crash resilience and optimistic lease fencing:
  1. Spawns Worker Process A as an independent OS subprocess.
  2. Worker Process A acquires a stream lease and advances checkpoint watermark.
  3. Worker Process A is abruptly terminated via SIGKILL / process.kill() (no graceful shutdown).
  4. Verifies in PostgreSQL that the lease is still held by Worker A (not released).
  5. Proves Worker Process B cannot acquire the lease before lease expiration (immediate takeover blocked).
  6. Allows the lease duration to expire.
  7. Spawns Worker Process B to execute lease takeover.
  8. Verifies Worker Process B detects lease expiry, increments lease_generation (1 -> 2),
     reads committed watermark, and advances the checkpoint cleanly without event duplication.
  9. Proves any resurrected/delayed write from Worker A is rejected by lease fencing.
  10. Cleans up all drill artifacts.

Usage:
  ZYLAR_DRILL_DATABASE_URL="postgresql+psycopg://..." python scripts/drills/worker_crash_drill.py [--lease-seconds 3] [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(ROOT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(ROOT_DIR / "src"))

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from zylar.core.settings import get_settings  # noqa: E402
from zylar.persistence.database import sanitize_db_url  # noqa: E402
from zylar.persistence.exceptions import FencedLeaseError  # noqa: E402
from zylar.persistence.models import Base  # noqa: E402
from zylar.persistence.repositories import CheckpointRepository  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.worker_crash_drill")


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


# -----------------------------------------------------------------------------
# Subprocess Worker Entry Points
# -----------------------------------------------------------------------------
def _run_worker_subprocess(
    db_url: str,
    stream_id: str,
    worker_id: str,
    lease_seconds: int,
) -> None:
    """Internal entry point executed by Worker Process A in a separate OS process."""
    engine = create_engine(db_url)
    session_factory = sessionmaker(bind=engine)

    with session_factory() as session:
        with session.begin():
            repo = CheckpointRepository(session)
            acquired, gen = repo.acquire_lease(
                stream_id=stream_id,
                worker_id=worker_id,
                lease_seconds=lease_seconds,
            )
            if not acquired:
                print(f"WORKER_ACQUIRE_FAILED: gen={gen}", flush=True)
                sys.exit(1)

            repo.advance_checkpoint(
                stream_id=stream_id,
                new_timestamp=datetime.now(UTC),
                last_id="init-event-001",
                processed_count=5,
                worker_id=worker_id,
                lease_generation=gen,
                lease_seconds=lease_seconds,
            )

    # Signal drill orchestrator that Worker A has committed watermark and is holding the lease
    print(f"WORKER_READY_FOR_CRASH: gen={gen}", flush=True)

    # Loop indefinitely without graceful exit, awaiting external SIGKILL / terminate
    while True:
        time.sleep(0.5)


def _run_takeover_subprocess(
    db_url: str,
    stream_id: str,
    worker_id: str,
    lease_seconds: int,
) -> int:
    """Internal entry point executed by Worker Process B in a separate OS process."""
    engine = create_engine(db_url)
    session_factory = sessionmaker(bind=engine)

    with session_factory() as session:
        with session.begin():
            repo = CheckpointRepository(session)
            acquired, gen = repo.acquire_lease(
                stream_id=stream_id,
                worker_id=worker_id,
                lease_seconds=lease_seconds,
            )
            if not acquired:
                print(f"TAKEOVER_BLOCKED: gen={gen}", flush=True)
                return 2

            cp = repo.get(stream_id)
            watermark_id = cp.last_processed_id if cp else None

            repo.advance_checkpoint(
                stream_id=stream_id,
                new_timestamp=datetime.now(UTC) + timedelta(seconds=1),
                last_id="resumed-event-002",
                processed_count=10,
                worker_id=worker_id,
                lease_generation=gen,
                lease_seconds=lease_seconds,
            )

    print(f"TAKEOVER_SUCCESS: gen={gen}, prev_watermark={watermark_id}", flush=True)
    return 0


# -----------------------------------------------------------------------------
# Drill Orchestrator
# -----------------------------------------------------------------------------
def _validate_disposable_drill_target(target_url: str, *, explicit_db_url: bool) -> None:
    """Fail-closed guard preventing live drill execution against shared operational databases."""
    if target_url.startswith("sqlite"):
        return
    if not explicit_db_url and os.environ.get("ZYLAR_ALLOW_DISPOSABLE_DRILL", "").strip() != "1":
        raise RuntimeError(
            "Live worker crash drill refuses implicit settings.database_url. "
            "Supply an explicit disposable database via ZYLAR_DRILL_DATABASE_URL (or db_url) "
            "and avoid shared operational databases."
        )
    parsed = urllib.parse.urlsplit(target_url)
    query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    for override_key in ("dbname", "database"):
        if override_key in {k.lower() for k in query_params}:
            raise RuntimeError(
                f"Live worker crash drill refuses database URL containing query parameter override '{override_key}'."
            )
    db_name = (parsed.path or "").lstrip("/").strip().lower()
    if db_name in ("", "zylar_db", "postgres") and os.environ.get("ZYLAR_ALLOW_DISPOSABLE_DRILL", "").strip() != "1":
        raise RuntimeError(
            f"Live worker crash drill refuses target database '{db_name or '<empty>'}' "
            "without explicit disposable confirmation (ZYLAR_ALLOW_DISPOSABLE_DRILL=1)."
        )


def _read_ready_line_with_deadline(
    proc: subprocess.Popen[str],
    marker: str,
    timeout_seconds: float,
) -> str:
    """Reads subprocess stdout with a cross-platform hard deadline using a reader thread."""
    if proc.stdout is None:
        return ""
    line_queue: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                line_queue.put(line)
        finally:
            line_queue.put(None)

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return ""
        try:
            item = line_queue.get(timeout=remaining)
        except queue.Empty:
            return ""
        if item is None:
            return ""
        if marker in item:
            return item.strip()


def run_worker_crash_drill(
    db_url: str | None = None,
    lease_seconds: int = 3,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Executes the end-to-end worker crash and lease takeover drill."""
    settings = get_settings()
    explicit_db_url = db_url is not None
    target_url = db_url or str(settings.database_url)

    if dry_run:
        logger.info("[DRY RUN] Validating worker crash drill architecture...")
        logger.info("[DRY RUN] Target Database URL: %s", sanitize_db_url(target_url))
        logger.info("[DRY RUN] Configured Lease Seconds: %d", lease_seconds)
        return {
            "status": "DRY_RUN_PASSED",
            "mode": "dry_run",
            "plan": [
                "1. Generate isolated drill stream identifier",
                "2. Spawn Worker Process A in independent OS subprocess",
                "3. Worker Process A acquires lease and advances checkpoint to 'init-event-001'",
                "4. Abruptly kill Worker Process A via SIGKILL / process.kill()",
                "5. Verify in DB that lease is still held by Worker A (no graceful release)",
                "6. Test immediate takeover by Worker B: verify blocked while lease is active",
                "7. Wait for lease_seconds duration to lapse",
                "8. Spawn Worker Process B to take over expired lease",
                "9. Verify Worker B bumps lease_generation and resumes watermark from 'init-event-001'",
                "10. Verify lease fencing rejects stale updates from Worker A",
                "11. Clean up isolated drill stream artifacts",
            ],
        }

    _validate_disposable_drill_target(target_url, explicit_db_url=explicit_db_url)

    drill_run_id = uuid.uuid4().hex[:8]
    stream_id = f"crash-drill-{drill_run_id}"
    worker_a_id = f"worker-a-{drill_run_id}"
    worker_b_id = f"worker-b-{drill_run_id}"
    child_env = dict(os.environ)
    child_env["ZYLAR_DRILL_DATABASE_URL"] = target_url

    logger.info("Starting Worker Crash Drill (run=%s, stream=%s)...", drill_run_id, stream_id)
    engine = create_engine(target_url)

    # Ensure table exists if running on an isolated test DB / SQLite
    if "sqlite" in target_url:
        Base.metadata.create_all(engine, tables=[Base.metadata.tables["ingestion_checkpoints"]])

    session_factory = sessionmaker(bind=engine)

    # Ensure clean state for this stream
    with session_factory() as session:
        with session.begin():
            session.execute(
                text("DELETE FROM ingestion_checkpoints WHERE stream_id = :sid"),
                {"sid": stream_id},
            )

    proc_a: subprocess.Popen[str] | None = None
    try:
        # 1. Spawn Worker Process A as an independent OS subprocess
        logger.info("Spawning Worker Process A (%s)...", worker_a_id)
        cmd_a = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--mode",
            "worker",
            "--stream-id",
            stream_id,
            "--worker-id",
            worker_a_id,
            "--lease-seconds",
            str(lease_seconds),
        ]
        proc_a = subprocess.Popen(
            cmd_a,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=child_env,
        )

        # 2. Wait for Worker A to commit initial watermark (hard cross-platform deadline)
        logger.info("Waiting for Worker A to acquire lease and commit watermark...")
        ready_line = _read_ready_line_with_deadline(
            proc_a,
            "WORKER_READY_FOR_CRASH",
            timeout_seconds=15.0,
        )

        if not ready_line:
            if proc_a.poll() is None:
                proc_a.kill()
            try:
                stdout, stderr = proc_a.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", "<timed out collecting output>"
            raise RuntimeError(
                f"Worker A failed to initialize within deadline. stdout: {stdout}, stderr: {stderr}"
            )

        logger.info("Worker A successfully initialized: %s", ready_line)

        # 3. Verify in DB: Worker A holds generation 1 lease and committed watermark
        with session_factory() as session:
            repo = CheckpointRepository(session)
            cp_a = repo.get(stream_id)
            if cp_a is None:
                raise RuntimeError("Failed to verify Worker A checkpoint in database.")
            assert cp_a.lease_owner == worker_a_id, f"Expected lease_owner '{worker_a_id}', got '{cp_a.lease_owner}'"
            assert cp_a.lease_generation == 1, f"Expected lease_generation 1, got {cp_a.lease_generation}"
            assert cp_a.last_processed_id == "init-event-001"
            assert cp_a.events_processed_count == 5
            lease_expires_at = _ensure_utc(cp_a.lease_expires_at)
            logger.info(
                "Worker A verified in DB: owner=%s, gen=%d, watermark=%s, expires_at=%s",
                cp_a.lease_owner,
                cp_a.lease_generation,
                cp_a.last_processed_id,
                cp_a.lease_expires_at,
            )

        # 4. Abruptly kill Worker Process A (simulating hard process crash / SIGKILL)
        logger.info("Abruptly terminating Worker Process A via process.kill() (SIGKILL)...")
        proc_a.kill()
        proc_a.wait(timeout=5)
        logger.info("Worker Process A terminated with exit code: %s", proc_a.returncode)

        # 5. Verify Worker A did NOT release the lease upon crashing
        with session_factory() as session:
            repo = CheckpointRepository(session)
            cp_killed = repo.get(stream_id)
            assert cp_killed is not None
            assert cp_killed.lease_owner == worker_a_id, "Lease must not be released on hard crash!"
            assert cp_killed.lease_generation == 1

        # 6. Immediate Takeover Check: Worker B must be BLOCKED while lease is unexpired
        logger.info("Attempting immediate lease takeover by Worker B (should be blocked)...")
        cmd_takeover_early = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--mode",
            "takeover",
            "--stream-id",
            stream_id,
            "--worker-id",
            worker_b_id,
            "--lease-seconds",
            str(lease_seconds),
        ]
        res_early = subprocess.run(
            cmd_takeover_early,
            capture_output=True,
            text=True,
            timeout=10,
            env=child_env,
        )
        immediate_blocked = res_early.returncode == 2 or "TAKEOVER_BLOCKED" in res_early.stdout
        if not immediate_blocked:
            raise RuntimeError(
                f"Expected immediate takeover by Worker B to be blocked, but succeeded: {res_early.stdout}"
            )
        logger.info("Immediate takeover by Worker B correctly blocked while Worker A lease is unexpired.")

        # 7. Wait for lease to expire
        if lease_expires_at is not None:
            now_dt = datetime.now(UTC)
            sleep_duration = max(0.0, (lease_expires_at - now_dt).total_seconds()) + 0.5
        else:
            sleep_duration = float(lease_seconds) + 0.5

        logger.info("Waiting %.2f seconds for Worker A lease to expire...", sleep_duration)
        time.sleep(sleep_duration)

        # 8. Worker Process B executes takeover of expired lease
        logger.info("Executing takeover with Worker Process B...")
        cmd_takeover = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--mode",
            "takeover",
            "--stream-id",
            stream_id,
            "--worker-id",
            worker_b_id,
            "--lease-seconds",
            str(lease_seconds),
        ]
        res_b = subprocess.run(
            cmd_takeover,
            capture_output=True,
            text=True,
            timeout=10,
            env=child_env,
        )
        if res_b.returncode != 0 or "TAKEOVER_SUCCESS" not in res_b.stdout:
            raise RuntimeError(
                f"Worker B takeover failed (exit={res_b.returncode}): stdout: {res_b.stdout}, stderr: {res_b.stderr}"
            )
        logger.info("Worker B successfully acquired expired lease: %s", res_b.stdout.strip())

        # 9. Verify in DB: Worker B bumped generation (1 -> 2) and advanced watermark
        with session_factory() as session:
            repo = CheckpointRepository(session)
            cp_b = repo.get(stream_id)
            if cp_b is None:
                raise RuntimeError("Failed to query checkpoint after Worker B takeover.")
            assert cp_b.lease_owner == worker_b_id, f"Expected lease owner '{worker_b_id}', got '{cp_b.lease_owner}'"
            assert cp_b.lease_generation == 2, f"Expected lease generation 2, got {cp_b.lease_generation}"
            assert cp_b.last_processed_id == "resumed-event-002"
            assert cp_b.events_processed_count == 15
            logger.info(
                "Worker B takeover verified in DB: owner=%s, gen=%d, watermark=%s, total_processed=%d",
                cp_b.lease_owner,
                cp_b.lease_generation,
                cp_b.last_processed_id,
                cp_b.events_processed_count,
            )

        # 10. Verify Lease Fencing: Stale Worker A write with generation 1 is rejected
        logger.info("Verifying lease fencing: asserting that stale Worker A (gen=1) is rejected...")
        with session_factory() as session:
            with session.begin():
                repo = CheckpointRepository(session)
                try:
                    repo.advance_checkpoint(
                        stream_id=stream_id,
                        new_timestamp=datetime.now(UTC),
                        last_id="stale-event-000",
                        processed_count=1,
                        worker_id=worker_a_id,
                        lease_generation=1,  # Stale generation!
                        lease_seconds=lease_seconds,
                    )
                    raise AssertionError("Expected FencedLeaseError was not raised for stale generation 1 write!")
                except FencedLeaseError as exc:
                    logger.info("Lease fencing confirmed: stale write correctly rejected with %s", exc)

        logger.info("Worker crash drill completed successfully.")
        return {
            "status": "SUCCESS",
            "drill_run_id": drill_run_id,
            "stream_id": stream_id,
            "worker_a": worker_a_id,
            "worker_b": worker_b_id,
            "lease_generation_a": 1,
            "lease_generation_b": 2,
            "worker_a_killed": True,
            "immediate_takeover_blocked": True,
            "takeover_generation_bumped": True,
            "watermark_advanced": True,
            "lease_fencing_verified": True,
        }

    finally:
        # Terminate any leftover subprocess
        if proc_a is not None and proc_a.poll() is None:
            proc_a.kill()
            proc_a.wait()

        # Clean up isolated drill stream from database
        try:
            with session_factory() as session:
                with session.begin():
                    session.execute(
                        text("DELETE FROM ingestion_checkpoints WHERE stream_id = :sid"),
                        {"sid": stream_id},
                    )
        except Exception as exc:
            logger.warning("Error cleaning up drill checkpoint for stream '%s': %s", stream_id, exc)

        engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description="Zylar Ingestion Worker Crash & Lease Takeover Drill")
    parser.add_argument(
        "--mode",
        choices=["orchestrator", "worker", "takeover"],
        default="orchestrator",
        help="Subcommand execution mode",
    )
    parser.add_argument("--stream-id", default=None, help="Stream ID for worker/takeover")
    parser.add_argument("--worker-id", default=None, help="Worker ID for worker/takeover")
    parser.add_argument("--lease-seconds", type=int, default=3, help="Lease duration in seconds")
    parser.add_argument("--dry-run", action="store_true", help="Validate plan without execution")
    args = parser.parse_args()

    env_db_url = os.environ.get("ZYLAR_DRILL_DATABASE_URL")

    if args.mode == "worker":
        if not env_db_url or not args.stream_id or not args.worker_id:
            logger.error("Worker mode requires ZYLAR_DRILL_DATABASE_URL, --stream-id, and --worker-id")
            return 1
        _run_worker_subprocess(
            db_url=env_db_url,
            stream_id=args.stream_id,
            worker_id=args.worker_id,
            lease_seconds=args.lease_seconds,
        )
        return 0

    if args.mode == "takeover":
        if not env_db_url or not args.stream_id or not args.worker_id:
            logger.error("Takeover mode requires ZYLAR_DRILL_DATABASE_URL, --stream-id, and --worker-id")
            return 1
        return _run_takeover_subprocess(
            db_url=env_db_url,
            stream_id=args.stream_id,
            worker_id=args.worker_id,
            lease_seconds=args.lease_seconds,
        )

    try:
        result = run_worker_crash_drill(
            db_url=env_db_url,
            lease_seconds=args.lease_seconds,
            dry_run=args.dry_run,
        )
        print(json.dumps(result, indent=2))
        return 0 if "PASSED" in result.get("status", "") or result.get("status") == "SUCCESS" else 1
    except Exception as exc:
        logger.error("Worker crash drill failed: %s", exc, exc_info=True)
        print(json.dumps({"status": "FAILED", "error": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
