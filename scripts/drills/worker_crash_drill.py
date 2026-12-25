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
  10. Cleans up all drill-owned artifacts.

Usage:
  ZYLAR_DRILL_DATABASE_URL="postgresql+psycopg://..." \
  ZYLAR_DRILL_CONTAINER_ID="<cid>" ZYLAR_DRILL_RUN_ID="<rid>" \
  python scripts/drills/worker_crash_drill.py [--lease-seconds 3] [--dry-run]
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
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(ROOT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(ROOT_DIR / "src"))

from scripts.drills._safety import (  # noqa: E402
    build_allowlisted_child_env,
    parse_and_validate_db_url,
    redact_db_url,
    redact_sensitive_text,
    verify_owned_docker_container,
)
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from zylar.persistence.exceptions import FencedLeaseError  # noqa: E402
from zylar.persistence.models import Base  # noqa: E402
from zylar.persistence.repositories import CheckpointRepository  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.worker_crash_drill")

_MAX_LEASE_SECONDS = 300


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def _validate_lease_seconds(lease_seconds: int) -> int:
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int):
        raise ValueError("lease_seconds must be an integer.")
    if lease_seconds < 1 or lease_seconds > _MAX_LEASE_SECONDS:
        raise ValueError(f"lease_seconds must be between 1 and {_MAX_LEASE_SECONDS}.")
    return lease_seconds


# -----------------------------------------------------------------------------
# Subprocess Worker Entry Points
# -----------------------------------------------------------------------------
def _run_worker_subprocess(
    db_url: str,
    stream_id: str,
    worker_id: str,
    lease_seconds: int,
    *,
    expected_container_id: str | None = None,
    expected_run_id: str | None = None,
) -> None:
    """Internal entry point executed by Worker Process A in a separate OS process."""
    _validate_lease_seconds(lease_seconds)
    _validate_disposable_drill_target(
        db_url,
        expected_container_id=expected_container_id,
        expected_run_id=expected_run_id,
    )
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
    *,
    expected_container_id: str | None = None,
    expected_run_id: str | None = None,
) -> int:
    """Internal entry point executed by Worker Process B in a separate OS process."""
    _validate_lease_seconds(lease_seconds)
    _validate_disposable_drill_target(
        db_url,
        expected_container_id=expected_container_id,
        expected_run_id=expected_run_id,
    )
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
def _validate_disposable_drill_target(
    target_url: str,
    *,
    expected_container_id: str | None = None,
    expected_run_id: str | None = None,
) -> None:
    """Fail-closed guard enforcing URL parsing, libpq/env rejection, and positive container ownership."""
    parsed = parse_and_validate_db_url(
        target_url,
        allow_sqlite=True,
        require_loopback=True,
    )
    if parsed.get_backend_name().lower() == "sqlite":
        return

    # Database name, loopback, and env flags alone never prove cluster isolation.
    verify_owned_docker_container(
        expected_container_id or "",
        expected_run_id=expected_run_id or "",
        expected_host=str(parsed.host),
        expected_host_port=int(parsed.port or 5432),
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
    *,
    expected_container_id: str | None = None,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    """Executes the end-to-end worker crash and lease takeover drill."""
    _validate_lease_seconds(lease_seconds)

    if dry_run:
        display_url = redact_db_url(db_url) if db_url else "[not-configured]"
        logger.info("[DRY RUN] Validating worker crash drill architecture...")
        logger.info("[DRY RUN] Target Database URL: %s", display_url)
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

    if not db_url:
        raise RuntimeError(
            "Live worker crash drill refuses implicit settings.database_url. "
            "Supply an explicit disposable database via ZYLAR_DRILL_DATABASE_URL (or db_url)."
        )

    _validate_disposable_drill_target(
        db_url,
        expected_container_id=expected_container_id,
        expected_run_id=expected_run_id,
    )

    secrets_to_redact: tuple[str, ...] = ()
    try:
        from sqlalchemy.engine import make_url

        pw = make_url(db_url).password
        if pw:
            secrets_to_redact = (pw,)
    except Exception:
        pass

    drill_run_id = uuid.uuid4().hex[:8]
    stream_id = f"crash-drill-{drill_run_id}"
    worker_a_id = f"worker-a-{drill_run_id}"
    worker_b_id = f"worker-b-{drill_run_id}"
    child_env = build_allowlisted_child_env(
        extra={
            "ZYLAR_DISABLE_ENV_FILE": "1",
            "ZYLAR_DRILL_DATABASE_URL": db_url,
        }
    )

    logger.info("Starting Worker Crash Drill (run=%s, stream=%s)...", drill_run_id, stream_id)
    engine = create_engine(db_url)

    # Ensure table exists if running on an isolated SQLite DB
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine, tables=[Base.metadata.tables["ingestion_checkpoints"]])

    session_factory = sessionmaker(bind=engine)

    # Ensure clean state for this run-owned stream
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
        if expected_container_id:
            cmd_a.extend(["--expected-container-id", expected_container_id])
        if expected_run_id:
            cmd_a.extend(["--expected-run-id", expected_run_id])
        proc_a = subprocess.Popen(
            cmd_a,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=child_env,
            shell=False,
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
                stdout, stderr = proc_a.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", "<timed out collecting output>"
            raise RuntimeError(
                "Worker A failed to initialize within deadline. "
                f"stdout={redact_sensitive_text(stdout, extra_secrets=secrets_to_redact)}, "
                f"stderr={redact_sensitive_text(stderr, extra_secrets=secrets_to_redact)}"
            )

        logger.info("Worker A successfully initialized: %s", ready_line)

        # 3. Verify in DB: Worker A holds generation 1 lease and committed watermark
        with session_factory() as session:
            repo = CheckpointRepository(session)
            cp_a = repo.get(stream_id)
            if cp_a is None:
                raise RuntimeError("Failed to verify Worker A checkpoint in database.")
            assert cp_a.lease_owner == worker_a_id, (
                f"Expected lease_owner '{worker_a_id}', got '{cp_a.lease_owner}'"
            )
            assert cp_a.lease_generation == 1, (
                f"Expected lease_generation 1, got {cp_a.lease_generation}"
            )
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
        if expected_container_id:
            cmd_takeover_early.extend(["--expected-container-id", expected_container_id])
        if expected_run_id:
            cmd_takeover_early.extend(["--expected-run-id", expected_run_id])
        res_early = subprocess.run(
            cmd_takeover_early,
            capture_output=True,
            text=True,
            timeout=10,
            env=child_env,
            shell=False,
        )
        immediate_blocked = res_early.returncode == 2 and "TAKEOVER_BLOCKED" in res_early.stdout
        if not immediate_blocked:
            outcome = "unexpectedly succeeded" if res_early.returncode == 0 else f"errored (exit={res_early.returncode})"
            raise RuntimeError(
                f"Expected immediate takeover by Worker B to be blocked, but it {outcome}: "
                f"stdout={redact_sensitive_text(res_early.stdout, extra_secrets=secrets_to_redact)}, "
                f"stderr={redact_sensitive_text(res_early.stderr, extra_secrets=secrets_to_redact)}"
            )
        logger.info(
            "Immediate takeover by Worker B correctly blocked while Worker A lease is unexpired."
        )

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
        if expected_container_id:
            cmd_takeover.extend(["--expected-container-id", expected_container_id])
        if expected_run_id:
            cmd_takeover.extend(["--expected-run-id", expected_run_id])
        res_b = subprocess.run(
            cmd_takeover,
            capture_output=True,
            text=True,
            timeout=10,
            env=child_env,
            shell=False,
        )
        if res_b.returncode != 0 or "TAKEOVER_SUCCESS" not in res_b.stdout:
            raise RuntimeError(
                f"Worker B takeover failed (exit={res_b.returncode}): "
                f"stdout={redact_sensitive_text(res_b.stdout, extra_secrets=secrets_to_redact)}, "
                f"stderr={redact_sensitive_text(res_b.stderr, extra_secrets=secrets_to_redact)}"
            )
        logger.info("Worker B successfully acquired expired lease: %s", res_b.stdout.strip())

        # 9. Verify in DB: Worker B bumped generation (1 -> 2) and advanced watermark
        with session_factory() as session:
            repo = CheckpointRepository(session)
            cp_b = repo.get(stream_id)
            if cp_b is None:
                raise RuntimeError("Failed to query checkpoint after Worker B takeover.")
            assert cp_b.lease_owner == worker_b_id, (
                f"Expected lease owner '{worker_b_id}', got '{cp_b.lease_owner}'"
            )
            assert cp_b.lease_generation == 2, (
                f"Expected lease generation 2, got {cp_b.lease_generation}"
            )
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
                    raise AssertionError(
                        "Expected FencedLeaseError was not raised for stale generation 1 write!"
                    )
                except FencedLeaseError as exc:
                    logger.info("Lease fencing confirmed: stale write correctly rejected with %s", exc)

        # Confirm rejected stale write left Worker B's authoritative row untouched
        with session_factory() as session:
            cp_after = CheckpointRepository(session).get(stream_id)
            assert cp_after is not None
            assert cp_after.lease_owner == worker_b_id
            assert cp_after.lease_generation == 2
            assert cp_after.last_processed_id == "resumed-event-002"
            assert cp_after.events_processed_count == 15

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
        # Terminate any leftover subprocess with bounded wait
        if proc_a is not None and proc_a.poll() is None:
            proc_a.kill()
            try:
                proc_a.wait(timeout=5)
            except subprocess.TimeoutExpired:
                logger.warning("Timed out waiting for leftover Worker A process to terminate.")

        # Clean up isolated run-owned drill stream from database
        try:
            with session_factory() as session:
                with session.begin():
                    session.execute(
                        text("DELETE FROM ingestion_checkpoints WHERE stream_id = :sid"),
                        {"sid": stream_id},
                    )
        except Exception as exc:
            logger.warning(
                "Error cleaning up drill checkpoint for stream '%s': %s",
                stream_id,
                redact_sensitive_text(str(exc), extra_secrets=secrets_to_redact),
            )

        engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Zylar Ingestion Worker Crash & Lease Takeover Drill"
    )
    parser.add_argument(
        "--mode",
        choices=["orchestrator", "worker", "takeover"],
        default="orchestrator",
        help="Subcommand execution mode",
    )
    parser.add_argument("--stream-id", default=None, help="Stream ID for worker/takeover")
    parser.add_argument("--worker-id", default=None, help="Worker ID for worker/takeover")
    parser.add_argument("--lease-seconds", type=int, default=3, help="Lease duration in seconds (1-300)")
    parser.add_argument(
        "--expected-container-id",
        default=os.environ.get("ZYLAR_DRILL_CONTAINER_ID"),
        help="Docker container ID of the dedicated drill-owned ephemeral PostgreSQL 16 instance.",
    )
    parser.add_argument(
        "--expected-run-id",
        default=os.environ.get("ZYLAR_DRILL_RUN_ID"),
        help="Expected zylar.drill.run_id ownership label value on the ephemeral container.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate plan without execution")
    args = parser.parse_args()

    try:
        _validate_lease_seconds(args.lease_seconds)
    except ValueError as exc:
        logger.error("Invalid argument: %s", exc)
        return 2

    env_db_url = os.environ.get("ZYLAR_DRILL_DATABASE_URL")

    if args.mode == "worker":
        if not env_db_url or not args.stream_id or not args.worker_id:
            logger.error(
                "Worker mode requires ZYLAR_DRILL_DATABASE_URL, --stream-id, and --worker-id"
            )
            return 1
        try:
            _run_worker_subprocess(
                db_url=env_db_url,
                stream_id=args.stream_id,
                worker_id=args.worker_id,
                lease_seconds=args.lease_seconds,
                expected_container_id=args.expected_container_id,
                expected_run_id=args.expected_run_id,
            )
        except Exception as exc:
            logger.error(
                "Worker subprocess failed: %s: %s",
                type(exc).__name__,
                redact_sensitive_text(str(exc)),
            )
            return 1
        return 0

    if args.mode == "takeover":
        if not env_db_url or not args.stream_id or not args.worker_id:
            logger.error(
                "Takeover mode requires ZYLAR_DRILL_DATABASE_URL, --stream-id, and --worker-id"
            )
            return 1
        try:
            return _run_takeover_subprocess(
                db_url=env_db_url,
                stream_id=args.stream_id,
                worker_id=args.worker_id,
                lease_seconds=args.lease_seconds,
                expected_container_id=args.expected_container_id,
                expected_run_id=args.expected_run_id,
            )
        except Exception as exc:
            logger.error(
                "Takeover subprocess failed: %s: %s",
                type(exc).__name__,
                redact_sensitive_text(str(exc)),
            )
            return 1

    try:
        result = run_worker_crash_drill(
            db_url=env_db_url,
            lease_seconds=args.lease_seconds,
            dry_run=args.dry_run,
            expected_container_id=args.expected_container_id,
            expected_run_id=args.expected_run_id,
        )
        print(json.dumps(result, indent=2))
        return 0 if "PASSED" in result.get("status", "") or result.get("status") == "SUCCESS" else 1
    except Exception as exc:
        extra_secrets: tuple[str, ...] = ()
        if env_db_url:
            try:
                from sqlalchemy.engine import make_url

                pw = make_url(env_db_url).password
                if pw:
                    extra_secrets = (pw,)
            except Exception:
                pass
        safe_err = redact_sensitive_text(str(exc), extra_secrets=extra_secrets)
        logger.error("Worker crash drill failed: %s: %s", type(exc).__name__, safe_err)
        print(json.dumps({"status": "FAILED", "error": safe_err}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
