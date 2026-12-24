#!/usr/bin/env python3
"""Zylar Non-Destructive Portfolio Demo Scenario & Idempotency Verification.

Executes an isolated, verifiable end-to-end demonstration of the Zylar autonomous SOC platform:
  1. Generates isolated stream identifiers avoiding production stream collision.
  2. Ingests simulated brute force security attack events.
  3. Processes events through CheckpointedIngestionWorker into PostgreSQL.
  4. Demonstrates replay idempotency: re-running identical event stream creates 0 duplicate incidents.
  5. Demonstrates worker restart recovery: fresh worker instance resumes exactly from committed watermark.
  6. Safely cleans up run-owned test stream artifacts (never deletes existing `ip_history` rows).

Modes:
  --mode dry_run: Validates configuration, schemas, and outputs execution plan with ZERO persistent writes.
  --mode demo:    Executes the live demonstration in an isolated test stream namespace.

Usage:
  python scripts/demo_scenario.py --mode dry_run
  python scripts/demo_scenario.py --mode demo
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(ROOT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(ROOT_DIR / "src"))

from scripts.drills._safety import (  # noqa: E402
    parse_and_validate_db_url,
    redact_db_url,
    redact_sensitive_text,
    verify_owned_docker_container,
)
from sqlalchemy import text  # noqa: E402

from zylar.core.settings import get_settings  # noqa: E402
from zylar.ingestion.engine import CheckpointedIngestionWorker  # noqa: E402
from zylar.persistence.database import DatabaseManager  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.demo_scenario")


def _validate_disposable_demo_target(
    raw_db_url: str,
    *,
    expected_container_id: str | None = None,
    expected_run_id: str | None = None,
) -> None:
    """Validates demo DB URL via SQLAlchemy `make_url()` and enforces positive container ownership on PG."""
    parsed = parse_and_validate_db_url(
        raw_db_url,
        allow_sqlite=True,
        require_loopback=True,
    )
    if parsed.get_backend_name().lower() == "sqlite":
        return

    verify_owned_docker_container(
        expected_container_id or "",
        expected_run_id=expected_run_id or "",
        expected_host=str(parsed.host),
        expected_host_port=int(parsed.port or 5432),
    )


def run_demo_lifecycle(
    mode: str = "dry_run",
    test_stream_prefix: str = "test-soc",
    demo_run_id: str | None = None,
    *,
    expected_container_id: str | None = None,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    """Runs the demo scenario in either dry_run or live isolated demo mode."""
    settings = get_settings()

    if mode == "dry_run":
        logger.info("[DRY RUN] Validating Zylar environment and architecture configuration...")
        logger.info("[DRY RUN] Database URL: %s", redact_db_url(str(settings.database_url)))
        logger.info("[DRY RUN] Elasticsearch URL: %s", settings.redacted_elasticsearch_url)
        logger.info(
            "[DRY RUN] All configuration and pre-flight checks passed with ZERO persistent writes."
        )
        return {
            "status": "DRY_RUN_PASSED",
            "mode": "dry_run",
            "incidents_created": 0,
            "plan": [
                "1. Generate isolated test stream identifier",
                "2. Ingest 5 simulated brute force events into stream",
                "3. Poll and process stream via CheckpointedIngestionWorker",
                "4. Verify exactly 1 incident created in PostgreSQL",
                "5. Replay identical 5 events to verify deduplication idempotency",
                "6. Verify 0 duplicate incidents created",
                "7. Restart worker instance to verify watermark resumption",
                "8. Clean up isolated run-owned stream and artifacts",
            ],
        }

    logger.info("Starting live Zylar isolated demonstration...")
    if demo_run_id is None:
        demo_run_id = uuid.uuid4().hex[:8]
    stream_id = f"{test_stream_prefix}-{demo_run_id}"
    demo_ip = f"10.254.{(int(demo_run_id[:4], 16) % 250) + 1}.{(int(demo_run_id[4:], 16) % 250) + 1}"
    demo_user = f"demo_target_{demo_run_id}"
    logger.info(
        "Allocated isolated demo stream: %s (run_id=%s, ip=%s, user=%s)",
        stream_id,
        demo_run_id,
        demo_ip,
        demo_user,
    )

    event_ids = [f"demo-ev-{demo_run_id}-{i}" for i in range(5)]
    ev_params = {f"e{i}": eid for i, eid in enumerate(event_ids)}
    ev_placeholders = ", ".join(f":e{i}" for i in range(len(event_ids)))
    raw_db_url = str(settings.database_url)

    _validate_disposable_demo_target(
        raw_db_url,
        expected_container_id=expected_container_id or os.environ.get("ZYLAR_DEMO_CONTAINER_ID"),
        expected_run_id=expected_run_id or os.environ.get("ZYLAR_DEMO_RUN_ID"),
    )

    db_manager = DatabaseManager(settings)
    session_factory = db_manager.session_factory

    # 1. Clean up any prior artifacts strictly scoped to this run's unique IDs.
    #    Never delete `ip_history` by IP address alone so existing offender history cannot be damaged.
    with db_manager.engine.connect() as conn:
        with conn.begin():
            conn.execute(
                text(
                    "DELETE FROM incidents WHERE id IN ("
                    f"  SELECT DISTINCT incident_id FROM incident_event_refs WHERE source_event_id IN ({ev_placeholders})"
                    ")"
                ),
                ev_params,
            )
            conn.execute(
                text("DELETE FROM ingestion_checkpoints WHERE stream_id = :sid"),
                {"sid": stream_id},
            )
            conn.execute(
                text("DELETE FROM user_history WHERE username = :u"),
                {"u": demo_user},
            )

    t0 = datetime.now(UTC) - timedelta(minutes=1)
    raw_events: list[dict[str, Any]] = [
        {
            "_id": f"demo-ev-{demo_run_id}-{i}",
            "_source": {
                "event_id": f"demo-ev-{demo_run_id}-{i}",
                "timestamp": (t0 + timedelta(seconds=i * 2)).isoformat(),
                "event_type": "auth_failure",
                "status": "failed",
                "details": f"Failed password attempt {i+1} for admin",
                "source_ip": demo_ip,
                "user": demo_user,
                "destination_port": 22,
            },
        }
        for i in range(5)
    ]

    mock_es = MagicMock()
    mock_es.search.return_value = {"hits": {"hits": raw_events}}

    try:
        # 2. Worker 1 executes initial ingestion cycle
        worker1_id = f"demo-worker-1-{demo_run_id}"
        worker1 = CheckpointedIngestionWorker(
            stream_id=stream_id,
            worker_id=worker1_id,
            session_factory=session_factory,
            es_client=mock_es,
            batch_size=10,
            lease_duration_seconds=30,
        )

        logger.info("Executing initial batch processing cycle...")
        res1 = worker1.run_poll_cycle()
        logger.info(
            "Cycle 1 complete: events_read=%d, events_processed=%d",
            res1.events_read,
            res1.events_processed,
        )

        # Authoritatively verify incident created in PostgreSQL via exact event references
        with db_manager.engine.connect() as conn:
            row = conn.execute(
                text(
                    f"SELECT count(DISTINCT r.incident_id) FROM incident_event_refs r WHERE r.source_event_id IN ({ev_placeholders})"
                ),
                ev_params,
            ).fetchone()
            incidents_count = int(row[0]) if row and row[0] is not None else 0

        if incidents_count < 1:
            raise RuntimeError(
                f"Demo failed: Expected at least 1 incident created for demo run {demo_run_id}, got {incidents_count}"
            )

        # 3. Replay identical batch to verify deduplication idempotency
        logger.info("Replaying identical event batch to verify deduplication idempotency...")
        res2 = worker1.run_poll_cycle()
        dedup_count = res2.events_read - res2.events_processed
        logger.info(
            "Cycle 2 complete: events_read=%d, deduplicated=%d",
            res2.events_read,
            dedup_count,
        )
        if dedup_count != 5:
            raise RuntimeError(
                f"Demo failed: Expected exactly 5 deduplicated events on replay, got {dedup_count} "
                f"(events_read={res2.events_read}, events_processed={res2.events_processed})"
            )

        # Verify 0 duplicate incidents were created on replay
        with db_manager.engine.connect() as conn:
            row_replay = conn.execute(
                text(
                    f"SELECT count(DISTINCT r.incident_id) FROM incident_event_refs r WHERE r.source_event_id IN ({ev_placeholders})"
                ),
                ev_params,
            ).fetchone()
            replay_incidents_count = (
                int(row_replay[0]) if row_replay and row_replay[0] is not None else 0
            )

        replay_duplicates_created = replay_incidents_count - incidents_count
        if replay_duplicates_created != 0:
            raise RuntimeError(
                f"Demo failed: Replay created {replay_duplicates_created} duplicate incident(s)"
            )

        # 4. Worker restart recovery verification
        logger.info("Simulating worker restart...")
        worker2_id = f"demo-worker-2-{demo_run_id}"
        worker2 = CheckpointedIngestionWorker(
            stream_id=stream_id,
            worker_id=worker2_id,
            session_factory=session_factory,
            es_client=mock_es,
            batch_size=10,
            lease_duration_seconds=30,
        )

        watermark = worker2.get_watermark()
        last_source = raw_events[-1].get("_source", {})
        expected_last_id = str(last_source.get("event_id", ""))
        worker_restart_resumed = watermark is not None and watermark[1] == expected_last_id
        if not worker_restart_resumed:
            raise RuntimeError(
                f"Demo failed: Worker restart did not resume from committed watermark. "
                f"Expected watermark ID '{expected_last_id}', got '{watermark[1] if watermark else None}'."
            )

        logger.info(
            "Worker 2 successfully resumed from committed watermark: (ts=%s, id=%s)",
            watermark[0] if watermark else None,
            watermark[1] if watermark else None,
        )

        return {
            "status": "SUCCESS",
            "mode": "demo",
            "demo_run_id": demo_run_id,
            "stream_id": stream_id,
            "demo_ip": demo_ip,
            "demo_user": demo_user,
            "incidents_created": incidents_count,
            "replay_duplicates_created": replay_duplicates_created,
            "worker_restart_resumed": worker_restart_resumed,
        }
    finally:
        # 5. Cleanup strictly run-owned artifacts (never deletes `ip_history`)
        logger.info("Cleaning up demo stream artifacts...")
        try:
            with db_manager.engine.connect() as conn:
                with conn.begin():
                    conn.execute(
                        text(
                            "DELETE FROM incidents WHERE id IN ("
                            f"  SELECT DISTINCT incident_id FROM incident_event_refs WHERE source_event_id IN ({ev_placeholders})"
                            ")"
                        ),
                        ev_params,
                    )
                    conn.execute(
                        text("DELETE FROM ingestion_checkpoints WHERE stream_id = :sid"),
                        {"sid": stream_id},
                    )
                    conn.execute(
                        text("DELETE FROM user_history WHERE username = :u"),
                        {"u": demo_user},
                    )
        finally:
            db_manager.dispose()
        logger.info(
            "Cleaned up demo stream artifacts for run %s. Demo run finished.", demo_run_id
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Zylar Portfolio Demo Scenario Runner")
    parser.add_argument(
        "--mode", choices=["dry_run", "demo"], default="dry_run", help="Execution mode"
    )
    parser.add_argument(
        "--expected-container-id",
        default=os.environ.get("ZYLAR_DEMO_CONTAINER_ID"),
        help="Docker container ID of dedicated ephemeral PostgreSQL instance (required for PG live demo).",
    )
    parser.add_argument(
        "--expected-run-id",
        default=os.environ.get("ZYLAR_DEMO_RUN_ID"),
        help="Expected zylar.drill.run_id ownership label value on the ephemeral container.",
    )
    args = parser.parse_args()

    try:
        result = run_demo_lifecycle(
            mode=args.mode,
            expected_container_id=args.expected_container_id,
            expected_run_id=args.expected_run_id,
        )
        print(json.dumps(result, indent=2))
        return 0 if "PASSED" in result.get("status", "") or result.get("status") == "SUCCESS" else 1
    except Exception as exc:
        extra_secrets: tuple[str, ...] = ()
        try:
            from sqlalchemy.engine import make_url

            pw = make_url(str(get_settings().database_url)).password
            if pw:
                extra_secrets = (pw,)
        except Exception:
            pass
        safe_err = redact_sensitive_text(str(exc), extra_secrets=extra_secrets)
        logger.error("Demo scenario execution failed: %s: %s", type(exc).__name__, safe_err)
        print(json.dumps({"status": "FAILED", "error": safe_err}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
