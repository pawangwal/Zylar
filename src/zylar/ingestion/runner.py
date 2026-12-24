"""Dedicated Ingestion Worker Runner for Zylar SOC Platform.

Implements standalone worker process execution (`python -m zylar.ingestion.runner`),
decoupled heartbeat persistence to PostgreSQL (`worker_instances`), optimistic lease
fencing, bounded post-commit advisory LLM enrichment scheduling (P10-EXIT-01),
graceful signal draining on SIGINT/SIGTERM, and a process-local Prometheus metrics server.
"""

from __future__ import annotations

import json
import logging
import signal
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import FrameType
from typing import Any

from elasticsearch import Elasticsearch
from sqlalchemy.orm import Session, sessionmaker

from zylar.core.logging import configure_logging
from zylar.core.metrics import get_metrics_collector
from zylar.core.redaction import sanitize_exception_message
from zylar.core.settings import Settings, get_settings
from zylar.ingestion.engine import CheckpointedIngestionWorker, IngestionBatchResult
from zylar.ingestion.enrichment import enrich_incident_post_commit, reconcile_pending_reports
from zylar.persistence.database import DatabaseManager
from zylar.persistence.repositories import WorkerInstanceRepository

logger = logging.getLogger("ZYLAR-WorkerRunner")


class _MetricsHandler(BaseHTTPRequestHandler):
    """Internal HTTP handler serving Prometheus scrape format and health probes."""

    def do_GET(self) -> None:
        if self.path == "/metrics":
            collector = get_metrics_collector()
            payload = collector.get_prometheus_text().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path in ("/healthz", "/livez"):
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy standard library HTTP server access logs
        pass


class IngestionRunner:
    """Standalone worker runner orchestrating ingestion batches, enrichment, heartbeats, and lifecycle."""

    def __init__(
        self,
        worker_name: str | None = None,
        session_factory: sessionmaker[Session] | None = None,
        database_manager: DatabaseManager | None = None,
        es_client: Elasticsearch | None = None,
        ingestion_worker: CheckpointedIngestionWorker | None = None,
        settings: Settings | None = None,
        poll_interval_seconds: float = 10.0,
        heartbeat_interval_seconds: float = 10.0,
        metrics_port: int | None = None,
        enrichment_enabled: bool | None = None,
        enrichment_max_per_cycle: int | None = None,
        enrichment_cycle_budget_seconds: float | None = None,
    ) -> None:
        self.worker_instance_id: str = str(uuid.uuid4())
        self._settings = settings or get_settings()
        self.worker_name: str = (worker_name or self._settings.worker_name).strip()
        self.hostname: str = socket.gethostname()
        self._poll_interval = poll_interval_seconds
        self._heartbeat_interval = heartbeat_interval_seconds
        self._metrics_port = metrics_port or self._settings.worker_metrics_port
        self._enrichment_enabled = (
            self._settings.enrichment_enabled
            if enrichment_enabled is None
            else bool(enrichment_enabled)
        )
        self._enrichment_max_per_cycle = (
            int(self._settings.enrichment_max_per_cycle)
            if enrichment_max_per_cycle is None
            else max(0, int(enrichment_max_per_cycle))
        )
        self._enrichment_cycle_budget_seconds = (
            float(self._settings.enrichment_cycle_budget_seconds)
            if enrichment_cycle_budget_seconds is None
            else max(0.0, float(enrichment_cycle_budget_seconds))
        )

        self._database_manager = database_manager
        self._session_factory = session_factory
        if self._session_factory is None:
            if self._database_manager is None:
                self._database_manager = DatabaseManager(
                    self._settings,
                    pool_size=self._settings.worker_db_pool_size,
                    max_overflow=self._settings.worker_db_max_overflow,
                )
            self._session_factory = self._database_manager.session_factory

        self._es_client = es_client
        self._ingestion_worker = ingestion_worker

        self._is_draining: bool = False
        self._stop_event = threading.Event()
        self._stop_heartbeat_event = threading.Event()
        self._heartbeat_thread: threading.Thread | None = None
        self._metrics_server: ThreadingHTTPServer | None = None
        self._metrics_thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def is_draining(self) -> bool:
        return self._is_draining

    def should_continue_polling(self) -> bool:
        return not self._is_draining and not self._stop_event.is_set()

    def request_drain(self) -> None:
        """Signals worker to finish active work and refuse subsequent polling cycles."""
        logger.info(
            "Worker '%s' (%s) drain requested. Stopping new ingestion cycles.",
            self.worker_name,
            self.worker_instance_id,
        )
        self._is_draining = True
        self._stop_event.set()

    def _heartbeat_tick(self) -> None:
        """Emits a single heartbeat to PostgreSQL worker_instances with independent session."""
        if self._session_factory is None or self._stop_heartbeat_event.is_set():
            return
        status = "STOPPING" if self._is_draining else "ACTIVE"
        try:
            with self._session_factory() as session:
                with session.begin():
                    repo = WorkerInstanceRepository(session)
                    repo.register_or_heartbeat(
                        worker_instance_id=self.worker_instance_id,
                        worker_name=self.worker_name,
                        hostname=self.hostname,
                        status=status,
                    )
        except Exception as exc:
            logger.warning(
                "Heartbeat emission failed for worker '%s' (%s) [%s]: %s",
                self.worker_name,
                self.worker_instance_id,
                type(exc).__name__,
                sanitize_exception_message(exc, max_len=256),
            )

    def _heartbeat_loop(self) -> None:
        """Continuous background loop emitting periodic heartbeats."""
        while not self._stop_heartbeat_event.is_set() and not self._stop_event.is_set():
            self._stop_heartbeat_event.wait(self._heartbeat_interval)
            if self._stop_heartbeat_event.is_set() or self._stop_event.is_set():
                break
            self._heartbeat_tick()

    def start_heartbeat(self) -> None:
        """Starts the dedicated background heartbeat thread."""
        with self._lock:
            if self._heartbeat_thread is None:
                self._stop_heartbeat_event.clear()
                self._heartbeat_thread = threading.Thread(
                    target=self._heartbeat_loop,
                    name=f"worker-heartbeat-{self.worker_instance_id[:8]}",
                    daemon=True,
                )
                self._heartbeat_thread.start()
                logger.info(
                    "Heartbeat thread started for worker '%s' (%s) [interval=%ds].",
                    self.worker_name,
                    self.worker_instance_id,
                    self._heartbeat_interval,
                )

    def stop_heartbeat(self, timeout: float = 5.0) -> None:
        """Stops the heartbeat loop and joins the background thread with timeout."""
        thread = None
        with self._lock:
            self._stop_heartbeat_event.set()
            thread = self._heartbeat_thread
            self._heartbeat_thread = None

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                logger.warning(
                    "Heartbeat thread for worker '%s' did not terminate within %.1fs timeout",
                    self.worker_instance_id,
                    timeout,
                )

    def start_metrics_server(self) -> None:
        """Starts the internal HTTP server providing Prometheus metrics."""
        with self._lock:
            if self._metrics_server is None:
                try:
                    self._metrics_server = ThreadingHTTPServer(
                        ("0.0.0.0", self._metrics_port),
                        _MetricsHandler,
                    )
                    self._metrics_thread = threading.Thread(
                        target=self._metrics_server.serve_forever,
                        name="worker-metrics-http",
                        daemon=True,
                    )
                    self._metrics_thread.start()
                    logger.info(
                        "Worker metrics HTTP server listening on http://0.0.0.0:%d/metrics",
                        self._metrics_port,
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to start worker metrics server on port %d [%s]: %s",
                        self._metrics_port,
                        type(exc).__name__,
                        sanitize_exception_message(exc, max_len=256),
                    )

    def stop_metrics_server(self, timeout: float = 5.0) -> None:
        """Shuts down the internal metrics HTTP server and joins the background thread."""
        server = None
        thread = None
        with self._lock:
            server = self._metrics_server
            thread = self._metrics_thread
            self._metrics_server = None
            self._metrics_thread = None

        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except Exception as exc:
                logger.warning(
                    "Error shutting down worker metrics server [%s]: %s",
                    type(exc).__name__,
                    sanitize_exception_message(exc, max_len=256),
                )

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                logger.warning(
                    "Worker metrics thread did not terminate within %.1fs timeout",
                    timeout,
                )

    def _get_worker(self) -> CheckpointedIngestionWorker:
        if self._ingestion_worker is None:
            if self._es_client is None:
                self._es_client = Elasticsearch(**self._settings.elasticsearch_client_kwargs)
            self._ingestion_worker = CheckpointedIngestionWorker(
                stream_id="elasticsearch-soc-events",
                worker_id=f"{self.worker_name}:{self.worker_instance_id[:8]}",
                es_client=self._es_client,
                settings=self._settings,
                session_factory=self._session_factory,
            )
        return self._ingestion_worker

    def run_enrichment_cycle(self) -> list[dict[str, Any]]:
        """Processes a bounded batch of pending post-commit enrichments outside ingestion leases.

        Runs after ingestion completes (including when ingestion is IDLE) so pending work
        recovers after restarts without starving ingestion or blocking graceful shutdown.
        """
        if (
            not self._enrichment_enabled
            or self._enrichment_max_per_cycle <= 0
            or self._enrichment_cycle_budget_seconds <= 0.0
            or self._session_factory is None
            or not self.should_continue_polling()
        ):
            return []

        owner_id = f"{self.worker_name}:{self.worker_instance_id[:8]}"
        deadline = time.monotonic() + self._enrichment_cycle_budget_seconds
        outcomes: list[dict[str, Any]] = []

        for _ in range(self._enrichment_max_per_cycle):
            if not self.should_continue_polling():
                break
            if time.monotonic() >= deadline:
                break
            try:
                outcome = enrich_incident_post_commit(
                    self._session_factory,
                    owner_id=owner_id,
                    settings=self._settings,
                    max_attempts=int(self._settings.enrichment_max_attempts),
                    lease_seconds=int(self._settings.enrichment_lease_seconds),
                    regenerate_report=True,
                    cycle_deadline_monotonic=deadline,
                )
            except Exception as exc:
                safe_err = sanitize_exception_message(exc, max_len=256)
                logger.warning(
                    "Post-commit enrichment cycle error for worker '%s' [%s]: %s",
                    self.worker_instance_id,
                    type(exc).__name__,
                    safe_err,
                )
                get_metrics_collector().record_enrichment_attempt("runner_error")
                outcomes.append({"status": "RUNNER_ERROR", "error": safe_err})
                break

            outcomes.append(outcome)
            if outcome.get("status") in ("NONE_ELIGIBLE", "CIRCUIT_OPEN", "CAPACITY_EXHAUSTED"):
                break

        return outcomes

    def run_report_reconciliation_cycle(self, max_per_cycle: int = 5) -> list[dict[str, Any]]:
        """Runs bounded report publication recovery independently of enrichment status."""
        if self._session_factory is None or not self.should_continue_polling():
            return []
        try:
            return reconcile_pending_reports(
                self._session_factory,
                max_per_cycle=max_per_cycle,
            )
        except Exception as exc:
            safe_err = sanitize_exception_message(exc, max_len=256)
            logger.warning(
                "Report reconciliation cycle error for worker '%s' [%s]: %s",
                self.worker_instance_id,
                type(exc).__name__,
                safe_err,
            )
            return [{"status": "RUNNER_ERROR", "error": safe_err}]

    def run_poll_cycle(self) -> IngestionBatchResult:
        """Executes ingestion first, records telemetry, then runs bounded post-commit enrichment."""
        if self._is_draining:
            return IngestionBatchResult(
                stream_id="elasticsearch-soc-events",
                status="DRAINING",
                events_read=0,
                events_processed=0,
            )

        worker = self._get_worker()
        result = worker.run_poll_cycle()

        if self._session_factory is not None:
            try:
                with self._session_factory() as session:
                    with session.begin():
                        repo = WorkerInstanceRepository(session)
                        if repo.get(self.worker_instance_id) is None:
                            repo.register_or_heartbeat(
                                worker_instance_id=self.worker_instance_id,
                                worker_name=self.worker_name,
                                hostname=self.hostname,
                                status="STOPPING" if self._is_draining else "ACTIVE",
                            )
                        if result.status == "SUCCESS":
                            repo.record_cycle_success(
                                worker_instance_id=self.worker_instance_id,
                                processed_count=result.events_processed,
                            )
                        elif result.status in (
                            "TRANSIENT_FAILURE",
                            "PERMANENT_FAILURE",
                            "LEASE_LOST",
                            "COMMIT_UNCERTAIN",
                        ):
                            repo.record_cycle_failure(
                                worker_instance_id=self.worker_instance_id,
                                error_code=result.status,
                            )
            except Exception as exc:
                logger.warning(
                    "Failed to record cycle telemetry for worker '%s' [%s]: %s",
                    self.worker_instance_id,
                    type(exc).__name__,
                    sanitize_exception_message(exc, max_len=256),
                )

        # Always drain a bounded slice of pending post-commit enrichments AND reconcile
        # missing/outdated report artifacts AFTER ingestion commits and releases its lease.
        if self.should_continue_polling():
            self.run_enrichment_cycle()
        if self.should_continue_polling():
            self.run_report_reconciliation_cycle()

        return result

    def shutdown(self) -> None:
        """Performs graceful shutdown, recording STOPPED status and releasing resources."""
        logger.info(
            "Initiating graceful shutdown for worker '%s' (%s)...",
            self.worker_name,
            self.worker_instance_id,
        )
        self.request_drain()
        self._stop_event.set()

        # Stop heartbeat thread and metrics server first to prevent racing with status transition
        self.stop_heartbeat()
        self.stop_metrics_server()

        # Update database status to STOPPED
        if self._session_factory is not None:
            try:
                with self._session_factory() as session:
                    with session.begin():
                        repo = WorkerInstanceRepository(session)
                        if repo.get(self.worker_instance_id) is None:
                            repo.register_or_heartbeat(
                                worker_instance_id=self.worker_instance_id,
                                worker_name=self.worker_name,
                                hostname=self.hostname,
                                status="STOPPED",
                            )
                        else:
                            repo.record_shutdown(self.worker_instance_id)
                logger.info(
                    "Worker '%s' status transitioned to STOPPED.",
                    self.worker_instance_id,
                )
            except Exception as exc:
                logger.warning(
                    "Failed to update worker shutdown status in database [%s]: %s",
                    type(exc).__name__,
                    sanitize_exception_message(exc, max_len=256),
                )

        if self._database_manager is not None:
            try:
                self._database_manager.dispose()
                logger.info("Worker database connection pool disposed.")
            except Exception as exc:
                logger.warning(
                    "Error disposing worker database manager [%s]: %s",
                    type(exc).__name__,
                    sanitize_exception_message(exc, max_len=256),
                )

        if self._es_client is not None:
            try:
                self._es_client.close()
                logger.info("Worker Elasticsearch client closed.")
            except Exception as exc:
                logger.warning(
                    "Error closing worker Elasticsearch client [%s]: %s",
                    type(exc).__name__,
                    sanitize_exception_message(exc, max_len=256),
                )

    def run(self) -> None:
        """Runs the continuous ingestion polling loop until drained or interrupted."""
        logger.info(
            "Starting Zylar Ingestion Runner '%s' (ID: %s)...",
            self.worker_name,
            self.worker_instance_id,
        )
        self.start_metrics_server()
        self._heartbeat_tick()
        self.start_heartbeat()

        try:
            while self.should_continue_polling():
                self.run_poll_cycle()
                if self.should_continue_polling():
                    self._stop_event.wait(self._poll_interval)
        finally:
            self.shutdown()


def main() -> None:
    """CLI entry point for `python -m zylar.ingestion.runner`."""
    settings = get_settings()
    configure_logging(settings)

    runner = IngestionRunner(settings=settings)

    def handle_signal(sig: int, frame: FrameType | None) -> None:
        sig_name = "SIGINT" if sig == signal.SIGINT else "SIGTERM"
        logger.info("Received signal %s. Commencing graceful drain.", sig_name)
        runner.request_drain()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    runner.run()


if __name__ == "__main__":
    main()
