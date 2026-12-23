# Zylar System Architecture (Phase 8 Historical Snapshot — Pre-Phase-9 Hardening)

**Snapshot Baseline:** `phase-7.9-p0-operational-hardening` @ `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5` (historical Phase 8 snapshot; see Phase 9 notes below)  
**Purpose:** Preserves the **Phase 8 snapshot** of system architecture, verified contracts, and drift observed at `7dc5102`. Several items changed during Phase 9 (for example: dashboard now honors `effective_api_url` / `ZYLAR_API_URL`, Prometheus scrapes `/metrics`, and both `api` and `worker` mount `reports_data`). For the intended end-state architecture, see [target-state.md](target-state.md). For qualification status, see [production-readiness.md](../remediation/production-readiness.md).

> [!WARNING]
> This file describes **current source behavior including unresolved defects**. Zylar is **not currently production-qualified**; do not treat documented components as verified operational guarantees.

---

## 1. Executive Architecture Overview

Zylar is a **modular monolith with independently deployed runtime processes**, combining deterministic rule detection, batch-local statistical anomaly detection (`IsolationForest`), NetworkX entity correlation, deterministic weighted risk scoring, and optional local Ollama LLM enrichment.

```mermaid
flowchart TD
    subgraph SearchTier["Event Source / Search Tier"]
        ES["Elasticsearch 8.x\n(default index: zylar-logs)"]
    end

    subgraph RuntimeTier["Runtime Processes (Current Code)"]
        Worker["Ingestion Worker\n(zylar.ingestion.runner)\n:9102 /metrics, /healthz, /livez"]
        API["FastAPI Backend\n(api/main.py :8000)\n/health/live, /health/ready, /metrics"]
        UI["Streamlit Dashboard\n(dashboard/app.py :8501)\n[ignores ZYLAR_API_URL]"]
    end

    subgraph AnalysisTier["Analysis & Optional Enrichment"]
        Rules["Deterministic Rules\n(src/zylar/analysis/detection_rules.py)"]
        IF["IsolationForest\n(agents/anomaly_agent.py)\n[batch-local fit_predict]"]
        Risk["Risk Scoring Engine\n(src/zylar/analysis/risk_scoring.py)"]
        Graph["Correlation Service\n(src/zylar/analysis/correlation_service.py)"]
        LLM["Ollama (Optional)\n(ZYLAR_OLLAMA_URL, default timeout 10s)\n[no circuit breaker implemented]"]
    end

    subgraph StorageTier["Storage & Monitoring"]
        PG["PostgreSQL 16.x\n(Alembic 0001-0004)"]
        Prom["Prometheus\n(prometheus.yml currently scrapes /api/metrics - BROKEN)"]
        Reports["Local FS reports/\n[no shared Compose volume]"]
    end

    ES -->|"range >= watermark, search_after"| Worker
    Worker --> Rules
    Worker --> IF
    Worker --> Risk
    Worker --> Graph
    Worker -.->|"optional enrichment"| LLM
    Worker --> PG
    Worker --> Reports
    API --> PG
    API --> ES
    API --> Reports
    API -.->|"optional enrichment / /health/ready"| LLM
    UI -->|"HTTP (currently uses api_host:api_port)"| API
    Prom -.->|"BROKEN path /api/metrics"| API
    Prom -->|"port 9102 /metrics"| Worker
```

---

## 2. Verified Subsystems & Current Contracts

### 2.1 Dual-Storage Persistence
- **PostgreSQL 16 (`src/zylar/persistence/models.py`):**
  - Alembic revisions (`alembic/versions/`): `0001_initial_schema` → `0002_checkpointed_ingestion` → `0003_ingestion_hardening` → `0004_identity_and_heartbeats`.
  - Core tables and key verified fields:
    - `incidents`: `id` (**UUID PK** — no sequence), `incident_id` (`String(64)` unique), `idempotency_key` (`String(128)` unique), `status` (`NEW`, `TRIAGED`, `INVESTIGATING`, `RESOLVED`, `CLOSED`, `FALSE_POSITIVE`).
    - `incident_event_refs`: `id` (`BigInteger` PK), `incident_id` (`UUID` FK), `event_source` (`String(64)` — note domain model allows `128`, `ZYL-SUP-015`), `source_ip`, `destination_port`, `user_identifier`, `event_timestamp`. *(Tables `incident_source_ips` and `incident_user_identifiers` do not exist.)*
    - `ip_history`, `user_history`, `risk_history`.
    - `audit_logs`: `id` (`BigInteger` PK), `timestamp` (`DateTime(tz=True)` — *not* `created_at`), `actor` (`NOT NULL`), `action` (`NOT NULL`), `incident_id` (nullable `UUID` FK), `correlation_id` (`NOT NULL`), `details` (`JSONB`).
    - `ingestion_checkpoints`: `stream_id` PK, `last_processed_timestamp`, `last_processed_id`, `status` (`IDLE`, `PROCESSING`, `RETRYING`, `FAILED` — **no `PENDING`**), `lease_owner` (*not* `lease_token`), `lease_expires_at`, `lease_generation` (`BigInteger`).
    - `dead_letter_events`: `status` (`QUARANTINED`, `REPROCESSED`, `DISCARDED`).
    - `users`: `id` (**UUID PK** — no sequence), `username` (`username = lower(username)` check), `hashed_password`, `role` (`'admin'`, `'analyst'`, `'viewer'` — lowercase), `disabled`.
    - `worker_instances`: `worker_instance_id` PK, `worker_name`, `hostname`, `status` (`STARTING`, `ACTIVE`, `DEGRADED`, `STOPPING`, `STOPPED`).
- **Elasticsearch 8:**
  - Default index (`src/zylar/core/settings.py:59`): **`zylar-logs`** (env `ZYLAR_ELASTICSEARCH_INDEX`), *not* `security-events-*`.
  - Auth & TLS settings (`src/zylar/core/settings.py:60-76`): `ZYLAR_ELASTICSEARCH_URL`, `ZYLAR_ELASTICSEARCH_USERNAME`, `ZYLAR_ELASTICSEARCH_PASSWORD`, `ZYLAR_ELASTICSEARCH_API_KEY`, `ZYLAR_ELASTICSEARCH_CA_CERTS`, `ZYLAR_ELASTICSEARCH_VERIFY_CERTS`. Distinguish authentication (`basic_auth`/`api_key`) from transport security (HTTPS + TLS cert verification).

### 2.2 Runtime Processes & Endpoints
- **`api` (`api/main.py`, default port `8000`):**
  - `POST /api/auth/token`, `GET /health/live`, `GET /health/ready`, `GET /metrics`, `GET /api/ingestion/status`, `GET /api/threat-graph`, `POST /api/workflow/run`, `GET /api/logs/recent`, `GET /api/reports`, `GET /api/offenders`.
  - In `compose.yaml`, `ZYLAR_ENABLE_INGESTION_SCHEDULER="false"`. Note: `api/main.py` re-compiles `build_workflow()` per request and ignores `settings.max_workflow_concurrency` (`ZYL-SUP-016`).
- **`worker` (`src/zylar/ingestion/runner.py`, internal port `9102`):**
  - Internal HTTP routes: `/metrics`, `/healthz`, `/livez`.
  - `CheckpointedIngestionWorker` (`src/zylar/ingestion/engine.py`) defaults to `lease_duration_seconds=60` and raises `StaleLeaseError` (not `FencedLeaseError`).
  - Current defect: pre-screens events with `analyze_logs_node` + `detect_anomalies_node` and then re-runs them inside `build_workflow()` (`ZYL-SUP-016`), and currently invokes optional LLM enrichment **before** commit (target post-commit contract in [target-state.md](target-state.md) §3).
- **`dashboard` (`dashboard/app.py`, port `8501`):**
  - Calls FastAPI directly over HTTP. Current defects: ignores `ZYLAR_API_URL`, pre-populates bootstrap admin password and auto-logs in, calls missing `DEFAULT_RISK_POLICY.get_category_for_score`, renders raw errors and zero fallbacks (`ZYL-SUP-006`–`008`, `026`).
- **`migration` & `bootstrap-admin` (one-shot Compose jobs):**
  - `migration` executes `alembic upgrade head` under `zylar_migration`.
  - `bootstrap-admin` runs `scripts/bootstrap_admin.py` (uses advisory lock `742109`). Current defect: retains fallback dev credentials without production validation (`ZYL-SUP-009`).
- **Ollama (optional external process):**
  - Settings: `ZYLAR_OLLAMA_URL` (default `http://127.0.0.1:11434`), `ZYLAR_OLLAMA_MODEL` (default `mistral`).
  - Timeout currently reuses `ZYLAR_REQUEST_TIMEOUT_SECONDS` (default `10s`). No `ollama_request_timeout_seconds` setting and no circuit breaker exist (`ZYL-SUP-018`).

### 2.3 PostgreSQL Role Model (`scripts/sql/00_init_roles.sql`)
- **`zylar_migration`:** Owns `public` schema and objects; executes DDL/migrations.
- **`zylar_app`:** Intended DML-only role:
  - `audit_logs`: `SELECT, INSERT` (no `UPDATE`, no `DELETE`).
  - `incidents`, `ip_history`, `user_history`, `risk_history`, `ingestion_checkpoints`, `dead_letter_events`, `worker_instances`: `SELECT, INSERT, UPDATE` (**no `DELETE`**).
  - `incident_event_refs`: `SELECT, INSERT` (no `UPDATE`, no `DELETE`).
  - `users`: `SELECT`, column-restricted `INSERT (id, username, hashed_password, disabled, created_at, updated_at)` (excludes `role`), column-restricted `UPDATE (disabled, updated_at)`.
  - Sequences: `USAGE` only.
- **`zylar_read`:** `SELECT` on operational tables plus `public.users_public_view` (excludes `hashed_password`); `REVOKE ALL` on `public.users`.
- **Known fresh-DB blocker (`ZYL-SUP-005`):** `scripts/sql/init-postgres.sh` executes `00_init_roles.sql` *before* Alembic creates tables; `IF EXISTS` guards plus `ALTER DEFAULT PRIVILEGES ... REVOKE ALL` result in zero table grants for `zylar_app`/`zylar_read` on a fresh database. Runtime enforcement against a fresh boot has **not** been verified.

---

## 3. Known Architecture & Configuration Discrepancies

Summary of drift tracked in [findings-register.md](../remediation/findings-register.md):
- `compose.yaml` passes `ZYLAR_JWT_SECRET` instead of `ZYLAR_AUTH_SIGNING_KEY` (`ZYL-SUP-001`).
- `Dockerfile.api` / `Dockerfile.worker` omit `agents/` and `orchestrator/`; `simulator` lacks `log_generator/` (`ZYL-SUP-002`).
- `compose.yaml` probes `/api/health`; `docker/prometheus.yml` scrapes `/api/metrics` (`ZYL-SUP-003`).
- Elasticsearch healthcheck is unauthenticated despite `xpack.security.enabled=true` (`ZYL-SUP-004`).
- No shared writable report volume between `api` and `worker` (`ZYL-SUP-025`).
- `pyproject.toml` wheels only `src/zylar` while runtime modules sit outside `src/zylar` (`ZYL-SUP-002`).
- `api/main.py` currently uses `ZYLAR_ELASTICSEARCH_USERNAME=elastic` superuser default in `compose.yaml:119,157` rather than a dedicated least-privilege runtime ES identity.
- Two incompatible event hashing implementations and `source` (`128`) vs `event_source` (`64`) length mismatch (`ZYL-SUP-015`).

## 4. Historical Reference

- Prior Phase 4 DB design record: [phase-4-database-architecture.md](phase-4-database-architecture.md) *(historical; not fully reconciled in Phase 8 — scheduled for Phase 11 `P11.08`)*.
- ADRs: [docs/adr/README.md](../adr/README.md) *(preserved untouched in Phase 8)*.
