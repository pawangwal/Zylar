from __future__ import annotations

import json
import logging
import os
import re
import threading
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import anyio
import ollama
from apscheduler.schedulers.background import BackgroundScheduler
from elasticsearch import Elasticsearch
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from elasticsearch.exceptions import ConnectionTimeout, NotFoundError, TransportError
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from orchestrator.workflow_graph import build_workflow
from pydantic import BaseModel, Field

from zylar.analysis.correlation_service import CorrelationGraphResult, build_correlation_graph
from zylar.core.logging import configure_logging
from zylar.core.metrics import get_metrics_collector
from zylar.core.redaction import sanitize_exception_message
from zylar.core.security import (
    Role,
    UserPrincipal,
    create_access_token,
    get_current_user,
    get_login_throttler,
    get_user_store,
    require_roles,
    sanitize_audit_details,
)
from zylar.core.settings import get_settings
from zylar.domain.workflow import WorkflowRequest
from zylar.ingestion.engine import CheckpointedIngestionWorker
from zylar.persistence.database import (
    DatabaseManager,
    get_database_manager,
    get_session,
)
from zylar.persistence.exceptions import IdempotencyConflictError
from zylar.persistence.repositories import OffenderHistoryRepository
from zylar.persistence.unit_of_work import UnitOfWork

settings = get_settings()
configure_logging(settings)
logger = logging.getLogger("ZYLAR-Autonomous")

_workflow_semaphore = threading.BoundedSemaphore(settings.max_workflow_concurrency)

ES_HOST = str(settings.elasticsearch_url).rstrip("/")
REPORTS_DIR: str | None = None


def _get_reports_dir() -> str:
    return REPORTS_DIR if REPORTS_DIR is not None else get_settings().reports_dir


def check_for_threats() -> None:
    """Delegates autonomous ingestion check to CheckpointedIngestionWorker."""
    worker = getattr(app.state, "ingestion_worker", None)
    if worker is not None:
        worker.run_poll_cycle()
    else:
        logger.info("Autonomous ingestion skipped: scheduler/worker disabled in API process.")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manages application startup, shared database manager pool, and clean scheduler shutdown."""
    if not hasattr(app.state, "db_manager") or app.state.db_manager is None:
        db_manager = get_database_manager(settings)
        app.state.db_manager = db_manager
        logger.info("Shared PostgreSQL DatabaseManager initialized on app.state.")
    else:
        db_manager = app.state.db_manager

    if not hasattr(app.state, "es_client") or app.state.es_client is None:
        es_client = Elasticsearch(**settings.elasticsearch_client_kwargs)
        app.state.es_client = es_client
        logger.info("Shared Elasticsearch client initialized on app.state.")

    scheduler: BackgroundScheduler | None = None
    if settings.enable_ingestion_scheduler:
        worker = CheckpointedIngestionWorker(
            stream_id="elasticsearch-soc-events",
            settings=settings,
            session_factory=db_manager.session_factory,
        )
        app.state.ingestion_worker = worker

        scheduler = BackgroundScheduler(timezone="UTC")
        scheduler.add_job(worker.run_poll_cycle, "interval", seconds=30, id="threat_scan")
        scheduler.start()
        app.state.scheduler = scheduler
        logger.info("Autonomous checkpointed ingestion scheduler started in lifespan context.")
    else:
        app.state.ingestion_worker = None
        app.state.scheduler = None
        logger.info("Ingestion scheduler disabled in this process (API-only mode).")

    yield

    if scheduler is not None:
        try:
            scheduler.shutdown(wait=False)
            logger.info("Autonomous background scheduler shut down cleanly.")
        except Exception as exc:
            logger.warning(
                "Error during scheduler shutdown [%s]: %s",
                type(exc).__name__,
                sanitize_exception_message(exc, max_len=256),
            )

    if getattr(app.state, "es_client", None) is not None:
        try:
            app.state.es_client.close()
            logger.info("Shared Elasticsearch client closed.")
        except Exception as exc:
            logger.warning(
                "Error during Elasticsearch client closure [%s]: %s",
                type(exc).__name__,
                sanitize_exception_message(exc, max_len=256),
            )
        finally:
            app.state.es_client = None

    try:
        db_manager.dispose()
        logger.info("Shared PostgreSQL DatabaseManager connection pool disposed.")
    except Exception as exc:
        logger.warning(
            "Error during database manager disposal [%s]: %s",
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )


app = FastAPI(
    title="ZYLAR API - Autonomous Cybersecurity Platform",
    lifespan=lifespan,
)


_CORRELATION_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]{1,128}$")


@app.middleware("http")
async def correlation_id_middleware(request: Request, call_next: Any) -> Any:
    """Attaches, validates, and propagates an X-Correlation-ID header across request/response life-cycle."""
    raw_corr_id = request.headers.get("X-Correlation-ID")
    if not raw_corr_id or not raw_corr_id.strip():
        corr_id = f"req-{uuid.uuid4().hex[:12]}"
    else:
        clean_id = raw_corr_id.strip()
        if not _CORRELATION_ID_PATTERN.match(clean_id):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "error": "Invalid X-Correlation-ID header; must be 1-128 alphanumeric, hyphen, underscore, or dot characters.",
                    "correlation_id": f"req-{uuid.uuid4().hex[:12]}",
                },
                headers={"X-Correlation-ID": f"req-{uuid.uuid4().hex[:12]}"},
            )
        corr_id = clean_id

    request.state.correlation_id = corr_id
    response = await call_next(request)
    response.headers["X-Correlation-ID"] = corr_id
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    corr_id = getattr(request.state, "correlation_id", f"req-{uuid.uuid4().hex[:12]}")
    headers = dict(exc.headers or {})
    headers["X-Correlation-ID"] = corr_id
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail, "correlation_id": corr_id},
        headers=headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    corr_id = getattr(request.state, "correlation_id", f"req-{uuid.uuid4().hex[:12]}")
    sanitized_errors = []
    for err in exc.errors():
        err_dict = dict(err)
        # Scrub raw input to prevent secret or password reflection
        err_dict.pop("input", None)
        sanitized_errors.append(err_dict)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "Validation Error",
            "details": jsonable_encoder(sanitized_errors),
            "correlation_id": corr_id,
        },
        headers={"X-Correlation-ID": corr_id},
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    corr_id = getattr(request.state, "correlation_id", f"req-{uuid.uuid4().hex[:12]}")
    logger.error("Unhandled server exception [%s]: %s", corr_id, type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "Internal server error", "correlation_id": corr_id},
        headers={"X-Correlation-ID": corr_id},
    )


class TokenRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    expires_in: int


def get_client_ip(request: Request) -> str:
    """Extracts client IP, respecting X-Forwarded-For only when the immediate peer is in trusted_proxies."""
    remote_host = request.client.host if request.client else "127.0.0.1"
    trusted = set(settings.trusted_proxies)
    if remote_host in trusted:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            hops = [ip.strip() for ip in forwarded.split(",") if ip.strip()]
            for ip in reversed(hops):
                if ip not in trusted:
                    return ip
    return remote_host


@app.post("/api/auth/token", response_model=TokenResponse)
async def login_for_access_token(req: TokenRequest, request: Request) -> TokenResponse:
    """Authenticates against the trusted identity store and returns a signed access token."""
    client_ip = get_client_ip(request)
    canonical_username = req.username.strip().lower()
    throttler = get_login_throttler()

    # Check both IP and canonicalized user throttles before authenticating
    throttler.check_rate_limit(f"ip:{client_ip}")
    throttler.check_rate_limit(f"user:{canonical_username}")

    user_store = get_user_store()
    principal = user_store.authenticate(canonical_username, req.password)
    if not principal:
        throttler.record_failure(f"ip:{client_ip}")
        throttler.record_failure(f"user:{canonical_username}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    throttler.record_success(f"ip:{client_ip}")
    throttler.record_success(f"user:{canonical_username}")

    token = create_access_token(principal.subject, principal.role)
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        role=str(principal.role),
        expires_in=settings.token_expire_minutes * 60,
    )


@app.get("/health/live")
async def health_live() -> dict[str, Any]:
    """Liveness probe indicating the service process is up and responsive."""
    return {
        "status": "alive",
        "timestamp": datetime.now(UTC).isoformat(),
    }


def get_elasticsearch_client(request: Request) -> Elasticsearch:
    """Retrieves the lifespan-managed Elasticsearch client from app.state.

    Falls back to a temporary client if accessed outside of a running lifespan context.
    """
    es_client: Elasticsearch | None = getattr(request.app.state, "es_client", None)
    if es_client is not None:
        return es_client
    return Elasticsearch(**settings.elasticsearch_client_kwargs)


@app.get("/health/ready")
async def health_ready(request: Request, response: Response) -> dict[str, Any]:
    """Readiness probe checking real operational readiness of dependencies.

    Checks Elasticsearch and PostgreSQL database. Treats Ollama as an optional
    dependency: if Ollama is unreachable, status is 'degraded' (HTTP 200) because
    the workflow operates safely with deterministic fallbacks. If critical dependencies
    fail, returns HTTP 503 Service Unavailable.

    Free of secrets and internal infrastructure connection details.
    """
    checks: dict[str, str] = {}
    is_ready = True
    is_degraded = False

    # 1. Check Elasticsearch strictly via lifespan-managed client (with test fallback)
    es_client: Elasticsearch | None = getattr(request.app.state, "es_client", None)
    try:
        if es_client is not None:
            es_ok = await anyio.to_thread.run_sync(es_client.ping)
        else:
            es = Elasticsearch(**settings.elasticsearch_client_kwargs)
            try:
                es_ok = await anyio.to_thread.run_sync(es.ping)
            finally:
                es.close()
        if es_ok:
            checks["elasticsearch"] = "healthy"
        else:
            checks["elasticsearch"] = "unhealthy"
            is_ready = False
    except Exception:
        checks["elasticsearch"] = "unhealthy"
        is_ready = False

    # 2. Check Database connectivity (PostgreSQL) strictly using lifespan-managed pool
    db_mgr: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    if db_mgr is None:
        logger.error("Readiness probe failed: app.state.db_manager is not initialized by lifespan.")
        checks["database"] = "unhealthy"
        is_ready = False
    else:
        try:
            db_ok = await anyio.to_thread.run_sync(db_mgr.check_connection)
            if db_ok:
                checks["database"] = "healthy"
            else:
                checks["database"] = "unhealthy"
                is_ready = False
        except Exception as exc:
            logger.warning("Database readiness probe error: %s", type(exc).__name__)
            checks["database"] = "unhealthy"
            is_ready = False

    # 3. Check Ollama (degraded optional dependency)
    try:

        def check_ollama() -> bool:
            client = ollama.Client(host=str(settings.ollama_url), timeout=2.0)
            client.list()
            return True

        ollama_ok = await anyio.to_thread.run_sync(check_ollama)
        checks["ollama"] = "healthy" if ollama_ok else "degraded"
    except Exception:
        checks["ollama"] = "degraded"
        is_degraded = True

    # 4. Report Autonomous Scheduler health check if configured
    sched = getattr(request.app.state, "scheduler", None)
    if sched is not None:
        sched_running = getattr(sched, "running", False)
        checks["scheduler"] = "healthy" if sched_running else "stopped"

    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        overall_status = "unhealthy"
    elif is_degraded:
        overall_status = "degraded"
    else:
        overall_status = "ready"

    return {
        "status": overall_status,
        "checks": checks,
        "timestamp": datetime.now(UTC).isoformat(),
    }


@app.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics() -> PlainTextResponse:
    """Exposes operational, ingestion, and SOC detection metrics in Prometheus exposition format."""
    text = get_metrics_collector().get_prometheus_text()
    return PlainTextResponse(text, media_type="text/plain; version=0.0.4; charset=utf-8")


@app.get("/api/ingestion/status")
async def get_ingestion_status(
    request: Request,
    current_user: Annotated[UserPrincipal, Depends(get_current_user)],
) -> dict[str, Any]:
    """Returns ingestion checkpoint progress, watermark lag, dead-letter queue, and scheduler metrics."""
    db_mgr: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    session_factory = db_mgr.session_factory if db_mgr else None

    def query_status() -> dict[str, Any]:
        with UnitOfWork(session_factory) as uow:
            assert uow.checkpoints is not None
            cp = uow.checkpoints.get("elasticsearch-soc-events")
            lag = uow.checkpoints.get_checkpoint_lag_seconds("elasticsearch-soc-events")
            dead_letters = uow.checkpoints.get_dead_letter_count("elasticsearch-soc-events")
            active_workers: list[dict[str, Any]] = []
            if uow.workers is not None:
                worker_models = uow.workers.get_active_workers(stale_threshold_seconds=60.0)
                now_utc = datetime.now(UTC)
                for w in worker_models:
                    hb_lag = (
                        (now_utc - w.last_heartbeat_at).total_seconds()
                        if w.last_heartbeat_at
                        else None
                    )
                    active_workers.append(
                        {
                            "worker_instance_id": w.worker_instance_id,
                            "worker_name": w.worker_name,
                            "hostname": w.hostname,
                            "status": w.status,
                            "last_heartbeat_at": (
                                w.last_heartbeat_at.isoformat() if w.last_heartbeat_at else None
                            ),
                            "heartbeat_lag_seconds": hb_lag,
                            "last_successful_cycle_at": (
                                w.last_successful_cycle_at.isoformat()
                                if w.last_successful_cycle_at
                                else None
                            ),
                            "last_failed_cycle_at": (
                                w.last_failed_cycle_at.isoformat()
                                if w.last_failed_cycle_at
                                else None
                            ),
                            "last_error_code": w.last_error_code,
                        }
                    )

        sched = getattr(request.app.state, "scheduler", None)
        sched_running = sched is not None and getattr(sched, "running", False)
        worker = getattr(request.app.state, "ingestion_worker", None)
        worker_status = dict(worker.get_worker_status()) if worker else {}
        if worker_status.get("last_error"):
            worker_status["last_error"] = sanitize_audit_details(str(worker_status["last_error"]))
        scheduler_info = {
            "status": "active" if sched_running else ("offline" if sched is None else "stopped"),
            "running": sched_running,
            **worker_status,
        }

        if cp is None:
            return {
                "stream_id": "elasticsearch-soc-events",
                "status": "UNINITIALIZED",
                "last_processed_timestamp": None,
                "last_processed_id": None,
                "batch_sequence": 0,
                "events_processed_count": 0,
                "lag_seconds": None,
                "dead_letters_count": 0,
                "retry_count": 0,
                "last_error": None,
                "lease_owner": None,
                "lease_generation": None,
                "lease_expires_at": None,
                "scheduler": scheduler_info,
                "active_workers": active_workers,
                "workers_count": len(active_workers),
            }

        return {
            "stream_id": cp.stream_id,
            "status": cp.status,
            "last_processed_timestamp": cp.last_processed_timestamp.isoformat(),
            "last_processed_id": cp.last_processed_id,
            "batch_sequence": cp.batch_sequence,
            "events_processed_count": cp.events_processed_count,
            "lag_seconds": lag,
            "dead_letters_count": dead_letters,
            "retry_count": cp.retry_count,
            "last_error": sanitize_audit_details(cp.last_error) if cp.last_error else None,
            "lease_owner": cp.lease_owner,
            "lease_generation": cp.lease_generation,
            "lease_expires_at": (
                cp.lease_expires_at.isoformat() if cp.lease_expires_at else None
            ),
            "scheduler": scheduler_info,
            "active_workers": active_workers,
            "workers_count": len(active_workers),
        }

    return await anyio.to_thread.run_sync(query_status)


@app.get("/api/threat-graph")
async def get_threat_graph(
    request: Request,
    current_user: Annotated[UserPrincipal, Depends(get_current_user)],
    minutes: Annotated[int, Query(ge=1, le=1440)] = 15,
    max_events: Annotated[int, Query(ge=1, le=1000)] = 500,
) -> dict[str, Any]:
    """Generates the canonical bounded SOC threat correlation graph using the Task 3 correlation service."""
    try:
        es = get_elasticsearch_client(request)
        now = datetime.now(UTC)
        past = now - timedelta(minutes=minutes)
        query = {
            "query": {"range": {"timestamp": {"gte": past.isoformat(), "lte": now.isoformat()}}},
            "size": max_events,
            "sort": [{"timestamp": {"order": "desc"}}],
        }
        try:
            res = await anyio.to_thread.run_sync(
                lambda: es.search(index=settings.elasticsearch_index, body=query)
            )
            logs = [
                hit["_source"]
                for hit in res.get("hits", {}).get("hits", [])
                if isinstance(hit.get("_source"), dict)
            ]
        except NotFoundError:
            logs = []
        logs = logs[:max_events]
        graph_result: CorrelationGraphResult = await anyio.to_thread.run_sync(
            lambda: build_correlation_graph(logs)
        )
        return {
            "dot_graph": graph_result.dot_representation,
            "total_nodes": graph_result.node_count,
            "total_edges": graph_result.edge_count,
            "top_entities": list(graph_result.top_entities),
            "centrality_score": graph_result.centrality_score,
            "input_event_count": graph_result.input_event_count,
            "processed_event_count": graph_result.processed_event_count,
            "event_limit_reached": graph_result.event_limit_reached,
            "node_limit_reached": graph_result.node_limit_reached,
            "edge_limit_reached": graph_result.edge_limit_reached,
            "truncated": graph_result.is_truncated,
        }
    except (ESConnectionError, ConnectionTimeout, TransportError, OSError) as exc:
        corr_id = getattr(request.state, "correlation_id", "unknown")
        logger.error(
            "Upstream search backend error building threat graph [%s] (%s): %s",
            corr_id,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to retrieve log telemetry from search backend for threat correlation graph.",
        ) from exc
    except Exception as exc:
        corr_id = getattr(request.state, "correlation_id", "unknown")
        logger.error(
            "Failed to build threat graph [%s] (%s): %s",
            corr_id,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error while computing threat correlation graph.",
        ) from exc


@app.post("/api/workflow/run")
async def run_workflow(
    req: WorkflowRequest,
    request: Request,
    current_user: Annotated[UserPrincipal, Depends(require_roles(Role.ANALYST, Role.ADMIN))],
) -> dict[str, Any]:
    """Triggers the agentic workflow on a bounded event batch under configured concurrency cap."""
    collector = get_metrics_collector()
    raw_logs = [ev.model_dump(mode="json") for ev in req.events]
    collector.record_events_received(len(raw_logs))

    if not _workflow_semaphore.acquire(blocking=False):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Workflow concurrency limit reached; please retry shortly.",
            headers={"Retry-After": "1"},
        )

    t0 = datetime.now(UTC)
    db_mgr: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    workflow_state: dict[str, Any] = {"raw_logs": raw_logs}
    if db_mgr is not None:
        workflow_state["session_factory"] = db_mgr.session_factory
    try:
        graph = build_workflow()
        # Execute synchronous LangGraph workflow on bounded worker pool
        final_state = await anyio.to_thread.run_sync(graph.invoke, workflow_state)
        duration_sec = (datetime.now(UTC) - t0).total_seconds()
        collector.record_workflow_execution("success", duration_sec)
        collector.record_workflow_events_completed(len(raw_logs))

        rule_matches = final_state.get("rule_matches", [])
        if isinstance(rule_matches, list):
            for rm in rule_matches:
                if isinstance(rm, dict) and "rule_id" in rm:
                    collector.record_detection_rule_fired(str(rm["rule_id"]))
                elif hasattr(rm, "rule_id"):
                    collector.record_detection_rule_fired(str(rm.rule_id))

        return {
            "incident_id": final_state.get("incident_id"),
            "attack_classification": final_state.get("attack_classification"),
            "risk_score": final_state.get("risk_score"),
            "risk_category": final_state.get("risk_category"),
            "mitigation_plan": final_state.get("mitigation_plan"),
        }
    except IdempotencyConflictError as exc:
        duration_sec = (datetime.now(UTC) - t0).total_seconds()
        collector.record_workflow_execution("failed", duration_sec)
        corr_id = getattr(request.state, "correlation_id", "unknown")
        logger.warning(
            "Workflow idempotency conflict [%s]: %s",
            corr_id,
            sanitize_audit_details(str(exc)),
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The workflow conflicts with an existing request.",
        ) from exc
    except Exception as exc:
        duration_sec = (datetime.now(UTC) - t0).total_seconds()
        collector.record_workflow_execution("failed", duration_sec)
        corr_id = getattr(request.state, "correlation_id", "unknown")
        logger.error(
            "Workflow execution error [%s] (%s): %s",
            corr_id,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Workflow execution failed due to an internal processing error.",
        ) from exc
    finally:
        _workflow_semaphore.release()


@app.get("/api/logs/recent")
async def get_recent_logs(
    request: Request,
    current_user: Annotated[UserPrincipal, Depends(get_current_user)],
    minutes: Annotated[int, Query(ge=1, le=1440)] = 5,
) -> dict[str, Any]:
    """Fetches recent logs from Elasticsearch for authenticated users."""
    try:
        es = get_elasticsearch_client(request)
        now = datetime.now(UTC)
        past = now - timedelta(minutes=minutes)
        query = {
            "query": {"range": {"timestamp": {"gte": past.isoformat(), "lte": now.isoformat()}}},
            "size": 1000,
            "sort": [{"timestamp": {"order": "desc"}}],
        }
        try:
            res = await anyio.to_thread.run_sync(
                lambda: es.search(index=settings.elasticsearch_index, body=query)
            )
            return {"logs": [hit["_source"] for hit in res["hits"]["hits"]]}
        except NotFoundError:
            return {"logs": []}
    except Exception as exc:
        corr_id = getattr(request.state, "correlation_id", "unknown")
        logger.error(
            "Failed to query recent logs [%s] (%s): %s",
            corr_id,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to retrieve recent logs from search backend.",
        ) from exc


MAX_REPORT_FILE_BYTES = 1 * 1024 * 1024  # 1 MiB per JSON report
MAX_REPORT_RESPONSE_BYTES = 8 * 1024 * 1024  # 8 MiB aggregate response payload cap
MAX_REPORT_SCAN_ENTRIES = 200  # Used solely when explicit include_legacy=True


def _read_bounded_contained_file(root: Any, relpath: str, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Reads a strictly contained, non-symlink regular file under `root` up to `max_bytes`.

    Uses `dir_fd` + `O_NOFOLLOW` on POSIX to eliminate TOCTOU symlink swaps.
    Returns `(bytes_or_none, error_reason_or_none)`.
    """
    import stat as _stat
    from pathlib import Path

    reparse = getattr(_stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    parts = Path(relpath).parts
    if not parts or Path(relpath).is_absolute() or any(p in ("", ".", "..") for p in parts):
        return None, "PATH_REJECTED"

    def _is_link(st: os.stat_result) -> bool:
        return _stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse)

    try:
        root_path = Path(root)
        if not root_path.exists() or _is_link(os.lstat(root_path)):
            return None, "PATH_REJECTED"
        resolved_root = root_path.resolve(strict=True)
    except FileNotFoundError:
        return None, "FILE_MISSING"
    except OSError:
        return None, "PATH_REJECTED"

    if os.name == "posix":
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fds_to_close: list[int] = []
        try:
            cur_fd = os.open(str(resolved_root), dir_flags)
            fds_to_close.append(cur_fd)
            for comp in parts[:-1]:
                next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
                fds_to_close.append(next_fd)
                cur_fd = next_fd
            file_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
            try:
                fst = os.fstat(file_fd)
                if not _stat.S_ISREG(fst.st_mode):
                    return None, "PATH_REJECTED"
                if fst.st_size > max_bytes:
                    return None, "SIZE_EXCEEDED"
                with os.fdopen(file_fd, "rb") as fh:
                    raw = fh.read(max_bytes + 1)
                file_fd = -1
                if len(raw) > max_bytes:
                    return None, "SIZE_EXCEEDED"
                return raw, None
            finally:
                if file_fd >= 0:
                    os.close(file_fd)
        except FileNotFoundError:
            return None, "FILE_MISSING"
        except OSError:
            return None, "PATH_REJECTED"
        finally:
            for fd in reversed(fds_to_close):
                try:
                    os.close(fd)
                except OSError:
                    pass

    # Windows path: check every path component with lstat for reparse/symlink points
    try:
        cur = resolved_root
        for comp in parts:
            cur = cur / comp
            st = os.lstat(cur)
            if _is_link(st):
                return None, "PATH_REJECTED"
        if not _stat.S_ISREG(st.st_mode):
            return None, "PATH_REJECTED"
        if st.st_size > max_bytes:
            return None, "SIZE_EXCEEDED"
        cur.resolve(strict=True).relative_to(resolved_root)
        with open(cur, "rb") as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None, "SIZE_EXCEEDED"
        return raw, None
    except FileNotFoundError:
        return None, "FILE_MISSING"
    except (OSError, ValueError):
        return None, "PATH_REJECTED"


@app.get("/api/reports")
async def get_reports(
    request: Request,
    current_user: Annotated[UserPrincipal, Depends(get_current_user)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=10000)] = 0,
    include_legacy: Annotated[bool, Query()] = False,
) -> dict[str, Any]:
    """Fetches authoritative, DB-paginated incident reports from committed `report_artifacts` pointers.

    - Never scans the filesystem or exposes uncommitted/orphaned/rejected artifacts by default.
    - Verifies full 64-char SHA-256 content digests before returning report JSON.
    - Enforces per-file (`1 MiB`) and aggregate response (`8 MiB`) byte caps.
    - Historical root-level flat JSON reports require explicit `include_legacy=true`.
    """
    import hashlib as _hashlib
    from pathlib import Path

    from sqlalchemy import func, select

    from zylar.persistence.models import IncidentModel, ReportArtifactModel

    db_mgr: DatabaseManager | None = getattr(request.app.state, "db_manager", None)

    def read_reports() -> tuple[list[dict[str, Any]], int, int, list[dict[str, Any]]]:
        import stat as _stat

        root = Path(_get_reports_dir())
        reparse = getattr(_stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        try:
            root_st = os.lstat(root)
            if _stat.S_ISLNK(root_st.st_mode) or bool(getattr(root_st, "st_file_attributes", 0) & reparse):
                raise ValueError("Refusing to access symlink/reparse REPORTS_DIR root.")
        except FileNotFoundError:
            pass
        safe_id_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
        imm_rel_re = re.compile(
            r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}/v([1-9][0-9]*)\.[0-9a-f]{12}(?:[0-9a-f]{52})?\.(json|pdf)$"
        )

        def _verify_pdf_file_exists(relpath: str) -> tuple[bool, str | None]:
            """Lightweight containment + lstat check for PDF availability (no full read)."""
            from pathlib import Path

            if not imm_rel_re.fullmatch(relpath):
                return False, "PATH_REJECTED"
            parts = Path(relpath).parts
            if not parts or Path(relpath).is_absolute() or any(p in ("", ".", "..") for p in parts):
                return False, "PATH_REJECTED"
            try:
                cur = root.resolve(strict=True)
                resolved_root = cur
                for comp in parts:
                    cur = cur / comp
                    st = os.lstat(cur)
                    if _stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse):
                        return False, "PATH_REJECTED"
                if not _stat.S_ISREG(st.st_mode):
                    return False, "PATH_REJECTED"
                cur.resolve(strict=True).relative_to(resolved_root)
                return True, None
            except FileNotFoundError:
                return False, "FILE_MISSING"
            except (OSError, ValueError):
                return False, "PATH_REJECTED"

        def _build_format_meta(
            art_row: Any | None,
            *,
            desired_ver: int | None,
            fs_verified: bool,
            fs_reason: str | None = None,
        ) -> dict[str, Any]:
            if art_row is None:
                return {
                    "status": "UNAVAILABLE",
                    "availability": "unavailable",
                    "version": 0,
                    "desired_version": desired_ver,
                    "stale": desired_ver is not None and desired_ver > 0,
                    "filesystem_verified": False,
                    "sha256": None,
                    "error_code": None,
                }
            pub_ver = int(art_row.current_version or 0)
            st_val = str(art_row.status)
            stale = desired_ver is not None and pub_ver < desired_ver
            if st_val == "PENDING":
                availability = "pending_regeneration"
            elif st_val == "FAILED":
                availability = "failed"
            elif st_val == "AVAILABLE":
                if fs_reason in ("DIGEST_MISMATCH", "DIGEST_INVALID", "INVALID_JSON"):
                    availability = "integrity_failure"
                elif fs_reason == "FILE_MISSING":
                    availability = "missing_file"
                elif fs_reason is not None:
                    availability = "integrity_failure"
                elif not fs_verified:
                    availability = "unavailable"
                elif stale:
                    availability = "stale"
                else:
                    availability = "available"
            else:
                availability = "unavailable"
            return {
                "status": st_val,
                "availability": availability,
                "version": pub_ver,
                "desired_version": desired_ver,
                "stale": stale,
                "filesystem_verified": fs_verified,
                "sha256": art_row.content_sha256,
                "error_code": art_row.error_code or fs_reason,
            }

        loaded: list[dict[str, Any]] = []
        unavailable: list[dict[str, Any]] = []
        skipped = 0
        bytes_used = 0
        seen_ids: set[str] = set()

        def _query_db_reports(
            session: Any,
        ) -> tuple[list[tuple[str, int | None]], int, dict[str, Any], dict[str, Any]]:
            # Select distinct incidents that have at least one JSON or PDF report artifact
            # (so a failed JSON never hides an independently published PDF).
            order_ts = func.coalesce(IncidentModel.timestamp, func.max(ReportArtifactModel.updated_at))
            total_db = int(
                session.execute(
                    select(func.count(func.distinct(ReportArtifactModel.incident_id)))
                ).scalar()
                or 0
            )
            page_id_rows = (
                session.execute(
                    select(
                        ReportArtifactModel.incident_id,
                        IncidentModel.report_content_version,
                    )
                    .outerjoin(
                        IncidentModel,
                        IncidentModel.incident_id == ReportArtifactModel.incident_id,
                    )
                    .group_by(
                        ReportArtifactModel.incident_id,
                        IncidentModel.timestamp,
                        IncidentModel.report_content_version,
                    )
                    .order_by(order_ts.desc(), ReportArtifactModel.incident_id.desc())
                    .offset(offset)
                    .limit(limit)
                )
                .all()
            )
            page_entries = [(str(r[0]), int(r[1]) if r[1] is not None else None) for r in page_id_rows]
            inc_ids = [p[0] for p in page_entries]
            json_by_id: dict[str, Any] = {}
            pdf_by_id: dict[str, Any] = {}
            if inc_ids:
                all_rows = (
                    session.execute(
                        select(ReportArtifactModel).where(
                            ReportArtifactModel.incident_id.in_(inc_ids)
                        )
                    )
                    .scalars()
                    .all()
                )
                for a_row in all_rows:
                    if str(a_row.format) == "json":
                        json_by_id[str(a_row.incident_id)] = a_row
                    elif str(a_row.format) == "pdf":
                        pdf_by_id[str(a_row.incident_id)] = a_row
            return page_entries, total_db, json_by_id, pdf_by_id

        def _db_has_incident_artifact(session: Any, inc_id: str) -> bool:
            return (
                session.execute(
                    select(ReportArtifactModel.id)
                    .where(ReportArtifactModel.incident_id == inc_id)
                    .limit(1)
                ).scalar_one_or_none()
                is not None
            )

        if db_mgr is not None:
            with db_mgr.session_factory() as session:
                page_entries, total, json_by_id, pdf_by_id = _query_db_reports(session)
        else:
            with get_session() as session:
                page_entries, total, json_by_id, pdf_by_id = _query_db_reports(session)

        for inc_id, desired_ver in page_entries:
            seen_ids.add(inc_id)
            row = json_by_id.get(inc_id)
            pdf_row = pdf_by_id.get(inc_id)

            pdf_fs_ok = False
            pdf_fs_err: str | None = None
            if pdf_row is not None and str(pdf_row.status) == "AVAILABLE" and pdf_row.artifact_relpath:
                pdf_fs_ok, pdf_fs_err = _verify_pdf_file_exists(str(pdf_row.artifact_relpath))
            pdf_meta = _build_format_meta(
                pdf_row,
                desired_ver=desired_ver,
                fs_verified=pdf_fs_ok,
                fs_reason=pdf_fs_err,
            )

            # JSON missing/failed/pending, but PDF is independently available -> keep PDF visible
            if row is None or str(row.status) != "AVAILABLE" or not row.artifact_relpath:
                json_meta = _build_format_meta(
                    row,
                    desired_ver=desired_ver,
                    fs_verified=False,
                    fs_reason=None,
                )
                if pdf_meta["availability"] in ("available", "stale"):
                    loaded.append(
                        {
                            "incident_id": inc_id,
                            "report_content_version": desired_ver,
                            "artifacts": {"json": json_meta, "pdf": pdf_meta},
                        }
                    )
                else:
                    skipped += 1
                    reason = str(
                        (row.error_code if row is not None else None)
                        or (row.status if row is not None else "JSON_UNAVAILABLE")
                    )
                    unavailable.append({"incident_id": inc_id, "format": "json", "reason": reason})
                continue

            relpath = str(row.artifact_relpath or "")
            expected_sha = str(row.content_sha256 or "").strip().lower()
            if not safe_id_re.fullmatch(inc_id) or not imm_rel_re.fullmatch(relpath):
                skipped += 1
                unavailable.append({"incident_id": inc_id, "format": "json", "reason": "PATH_REJECTED"})
                continue
            if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
                skipped += 1
                unavailable.append({"incident_id": inc_id, "format": "json", "reason": "DIGEST_INVALID"})
                continue

            raw, read_err = _read_bounded_contained_file(root, relpath, MAX_REPORT_FILE_BYTES)
            if read_err is not None or raw is None:
                skipped += 1
                unavailable.append(
                    {"incident_id": inc_id, "format": "json", "reason": read_err or "READ_FAILED"}
                )
                continue

            if bytes_used + len(raw) > MAX_REPORT_RESPONSE_BYTES:
                skipped += 1
                unavailable.append(
                    {"incident_id": inc_id, "format": "json", "reason": "RESPONSE_SIZE_LIMIT"}
                )
                continue

            actual_sha = _hashlib.sha256(raw).hexdigest().lower()
            if actual_sha != expected_sha:
                skipped += 1
                unavailable.append(
                    {"incident_id": inc_id, "format": "json", "reason": "DIGEST_MISMATCH"}
                )
                continue

            try:
                parsed_doc = json.loads(raw.decode("utf-8"))
            except Exception:
                skipped += 1
                unavailable.append(
                    {"incident_id": inc_id, "format": "json", "reason": "INVALID_JSON"}
                )
                continue
            if not isinstance(parsed_doc, dict):
                skipped += 1
                unavailable.append(
                    {"incident_id": inc_id, "format": "json", "reason": "INVALID_JSON"}
                )
                continue

            bytes_used += len(raw)
            json_meta = _build_format_meta(
                row,
                desired_ver=desired_ver,
                fs_verified=True,
                fs_reason=None,
            )
            parsed_doc["artifacts"] = {
                "json": json_meta,
                "pdf": pdf_meta,
            }
            loaded.append(parsed_doc)

        # Explicit opt-in backward compatibility for historical flat filesystem reports only.
        # Deduplicates against ALL DB report_artifacts rows (not just the current page).
        if include_legacy and root.exists() and len(loaded) < limit:
            remaining_budget = max(0, MAX_REPORT_RESPONSE_BYTES - bytes_used)
            scanned = 0
            for entry in sorted(root.iterdir()):
                if scanned >= MAX_REPORT_SCAN_ENTRIES or len(loaded) >= limit:
                    break
                scanned += 1
                if entry.suffix.lower() != ".json" or not safe_id_re.fullmatch(entry.stem):
                    continue
                if entry.stem in seen_ids:
                    continue
                if db_mgr is not None:
                    with db_mgr.session_factory() as session:
                        if _db_has_incident_artifact(session, entry.stem):
                            continue
                else:
                    with get_session() as session:
                        if _db_has_incident_artifact(session, entry.stem):
                            continue
                raw, read_err = _read_bounded_contained_file(
                    root, entry.name, min(MAX_REPORT_FILE_BYTES, remaining_budget)
                )
                if read_err is not None or raw is None:
                    skipped += 1
                    continue
                try:
                    parsed_doc = json.loads(raw.decode("utf-8"))
                except Exception:
                    skipped += 1
                    continue
                if not isinstance(parsed_doc, dict):
                    skipped += 1
                    continue
                parsed_doc.setdefault("source", "legacy_filesystem")
                loaded.append(parsed_doc)
                remaining_budget -= len(raw)

        return loaded, total, skipped, unavailable

    try:
        reports, total, skipped, unavailable = await anyio.to_thread.run_sync(read_reports)
        return {
            "reports": reports,
            "total": total,
            "limit": limit,
            "offset": offset,
            "skipped": skipped,
            "unavailable_artifacts": unavailable,
        }
    except Exception as exc:
        corr_id = getattr(request.state, "correlation_id", "unknown")
        logger.error(
            "Failed to read reports [%s] (%s): %s",
            corr_id,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve incident reports.",
        ) from exc


def get_top_offenders(limit: int = 5) -> dict[str, list[dict[str, Any]]]:
    """Retrieves top offending IPs and users from PostgreSQL storage."""
    with get_session() as session:
        repo = OffenderHistoryRepository(session)
        return repo.get_top_offenders(limit)


@app.get("/api/offenders")
async def get_offenders(
    request: Request,
    current_user: Annotated[UserPrincipal, Depends(get_current_user)],
    limit: Annotated[int, Query(ge=1, le=100)] = 5,
) -> dict[str, Any]:
    """Fetches top offenders from persistent storage for authenticated users."""
    try:
        data = await anyio.to_thread.run_sync(get_top_offenders, limit)
        return {"status": "success", "data": data}
    except Exception as exc:
        corr_id = getattr(request.state, "correlation_id", "unknown")
        logger.error(
            "Failed to fetch offenders [%s] (%s): %s",
            corr_id,
            type(exc).__name__,
            sanitize_exception_message(exc, max_len=256),
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to retrieve offender statistics from storage backend.",
        ) from exc
