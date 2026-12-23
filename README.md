# Zylar — AI-Assisted SOC Platform

[![CI Verification](https://github.com/pawangwal/Zylar/actions/workflows/ci.yml/badge.svg)](https://github.com/pawangwal/Zylar/actions)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/downloads/release/python-3130/)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791.svg)](https://www.postgresql.org/)
[![Elasticsearch 8](https://img.shields.io/badge/Elasticsearch-8.17-005571.svg)](https://www.elastic.co/)
[![Docker Compose](https://img.shields.io/badge/Docker%20Compose-v2-2496ED.svg)](https://docs.docker.com/compose/)

Zylar is an AI-assisted Security Operations Center (SOC) platform under active development, implemented as a modular monolith with independently deployed API, ingestion worker, and dashboard processes.

It combines deterministic attack detection, entity correlation, explainable risk scoring, PostgreSQL-backed incident persistence, Elasticsearch-based event retrieval, and optional local LLM enrichment.

Security decisions and incident identity are intended to remain deterministic and authoritative. LLM-generated summaries and mitigation recommendations are advisory and require human review.

> **Current status: NOT QUALIFIED FOR PRODUCTION.**
> **Phase 9 — Conditionally Closed (Non-Production Milestone)** as of `2026-12-23` at frozen technical baseline `80853d6642023c47d529ccedcd4a2ea695a83c37` (merged to `main` at `618d29d`). Phases 10–13 remain open and are not yet authorized to start.
>
> **Explicit prohibitions:** Production deployment and populated persistent-database upgrades are **prohibited** pending remediation of mandatory **`P10.04`** dead-letter/migration defects (see [Known Limitations & Open Backlog](#known-limitations--open-backlog)). See [remediation-roadmap.md](docs/remediation/remediation-roadmap.md) and [production-readiness.md](docs/remediation/production-readiness.md) for current release gates and verification evidence.

---

## System Architecture

Zylar separates interactive serving, background ingestion, and persistent storage across dedicated runtime processes defined in [compose.yaml](compose.yaml):

```text
  Elasticsearch 8.17 (`zylar-logs`)
        |                       \
        | watermark polling      \ read-only queries (`/api/logs/recent`)
        v                         v
+----------------------------------+     +----------------------------------+
| Ingestion Worker (`worker`)      |     | FastAPI Backend API (`api`)      |
| - Internal only (no host port)   |     | - Bound: 127.0.0.1:8000          |
| - Lease fencing columns          |     | - JWT auth & RBAC                |
| - Probes/metrics: :9102/         |     | - Health: /health/live, /ready   |
|   {healthz,livez,metrics}        |     | - Metrics: /metrics              |
+----------------+-----------------+     | - Scheduler disabled in Compose  |
                 |                       +--------+---------------+---------+
                 |                                |               ^
                 | writes incidents,              | reads/writes  | HTTP API only
                 | checkpoints, DLQ,              | state         | (`ZYLAR_API_URL`)
                 | heartbeats                     v               |
                 +----------------------> PostgreSQL 16           |
                                          (authoritative state)   |
                                          - incidents, audit_logs |
                                          - checkpoints, leases   |
                                          - DLQ & user identities |
                                                          +-------+--------+
                                                          | Streamlit UI   |
                                                          | (`dashboard`)  |
                                                          | 127.0.0.1:8501 |
                                                          +----------------+

  Optional `monitoring` profile:
  - Prometheus (127.0.0.1:9090) scrapes `api` (:8000/metrics) & `worker` (:9102/metrics)
  - Kibana (127.0.0.1:5601) connects to Elasticsearch (runtime unverified; P12.04)
```

One-shot initialization services in `compose.yaml`:

- `migration` — runs `alembic upgrade head` as `zylar_migration`.
- `grant-roles` — runs `scripts/setup_postgres_roles.py --grants-only` to apply least-privilege table grants.
- `bootstrap-admin` — runs `scripts/bootstrap_admin.py` to create the initial admin account.
- `init-elasticsearch` — runs `scripts/setup_elasticsearch_index.py --verify-only` by default (does not silently create/recreate missing indices).

Optional Compose profiles:

- `monitoring` — `prometheus` and `kibana` (Kibana runtime verification deferred to `P12.04`).
- `sim` — `simulator` (`python -m log_generator.simulate_attacks`).

---

## Security & Design Highlights (Current State)

- **PostgreSQL role separation:** *Implemented:* `zylar_migration` (schema owner / Alembic), `zylar_app` (runtime DML for `api` and `worker`), and `zylar_read` (read-only audit role); fresh-DB grants and `0004→0005` upgrades are verified in Phase 9 CI ([progress-tracker.md](docs/remediation/progress-tracker.md) `P9.04`). *Pending hardening:* backup/migration edge cases and broader invariants remain in Phase 10 (`P10.01`, `P10.02`, `P10.04`, `P10.07`).
- **Process separation & lease fencing:** *Implemented:* `api` runs with `ZYLAR_ENABLE_INGESTION_SCHEDULER=false` in Compose while `worker` handles ingestion using `lease_owner`, `lease_generation`, and `lease_expires_at` columns ([progress-tracker.md](docs/remediation/progress-tracker.md) `P9.02`, `P9.09`). *Pending hardening:* full transactional UoW, late-event, and multi-worker concurrency guarantees remain in Phase 10 (`P10.01`–`P10.04`).
- **Auth & RBAC:** *Implemented & API-verified:* JWT authentication signed with `ZYLAR_AUTH_SIGNING_KEY` (minimum length enforced in staging/production), required claims (`exp`, `iat`, `sub`, `iss`, `aud`), DB-backed disablement/role checks, and roles `'admin'`, `'analyst'`, and `'viewer'` ([progress-tracker.md](docs/remediation/progress-tracker.md) `P9.03`). *Deferred:* Playwright/browser visual verification of the dashboard is deferred to `P12.05`.
- **Optional local LLM containment:** *Implemented:* Ollama enrichment (`ollama_url` default `http://127.0.0.1:11434`, `ollama_model` default `mistral`) is advisory-only with bounded request timeout (`request_timeout_seconds` default `10`) and Pydantic schema / deterministic fallback ([progress-tracker.md](docs/remediation/progress-tracker.md) `P9.08`). *Not yet implemented:* circuit breaker and post-commit enrichment decoupling (`P10.05` / `ZYL-SUP-018` in [findings-register.md](docs/remediation/findings-register.md)).
- **Local-only development defaults:** `compose.yaml` binds published ports to `127.0.0.1` and uses development-only placeholders that are rejected when running in `staging` or `production` mode. Elasticsearch TLS (`xpack.security.http.ssl.enabled=true`) must be enabled for non-development deployments.

---

## Verified API Endpoints

From `api/main.py`:

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/auth/token` | Issue JWT access token |
| `GET` | `/health/live` | Liveness probe |
| `GET` | `/health/ready` | Readiness probe (dependency checks) |
| `GET` | `/metrics` | Prometheus metrics |
| `GET` | `/api/ingestion/status` | Ingestion/checkpoint status |
| `GET` | `/api/threat-graph` | Entity correlation graph |
| `POST` | `/api/workflow/run` | Trigger synchronous workflow |
| `GET` | `/api/logs/recent` | Recent Elasticsearch events |
| `GET` | `/api/reports` | Generated incident reports |
| `GET` | `/api/offenders` | Recurring offender records |

Internal worker endpoints (no host port published): `:9102/healthz`, `:9102/livez`, and `:9102/metrics`.

---

## Local Development Quickstart (Docker Compose)

> [!WARNING]
> This Compose setup is for **local development and non-production evaluation only**. Do not expose these development defaults to untrusted networks or upgrade populated persistent databases until `P10.04` is resolved.

### 1. Prerequisites

- Docker & Docker Compose v2.20+
- Sufficient host RAM for PostgreSQL 16 and Elasticsearch 8.17 (`ES_JAVA_OPTS=-Xms1g -Xmx1g`)
- Local Python 3.13 + `uv` if running tests/linters outside containers

### 2. Configure environment

```bash
cp .env.example .env
# Customize local credentials before starting; never commit .env.
```

### 3. Initialize a fresh development Elasticsearch index (once)

`init-elasticsearch` runs with `--verify-only` by default so existing deployments never recreate a missing index silently. **Only for a fresh, disposable local development setup**, start `postgres` and `elasticsearch`, wait until both report `healthy` in `docker compose ps`, and run:

```bash
docker compose up -d postgres elasticsearch
docker compose ps
# Wait until postgres and elasticsearch both show "healthy", then:
docker compose run --rm init-elasticsearch python scripts/setup_elasticsearch_index.py --allow-create
```

### 4. Start core services

```bash
docker compose up -d
docker compose ps
```

### 5. Local service URLs (bound to `127.0.0.1`)

- **Dashboard:** http://127.0.0.1:8501
- **API docs:** http://127.0.0.1:8000/docs
- **API liveness / readiness:** http://127.0.0.1:8000/health/live and http://127.0.0.1:8000/health/ready
- **API metrics:** http://127.0.0.1:8000/metrics

---

## Verification Commands (Matching CI)

Zylar targets **Python 3.13** (`>=3.13,<3.14`) with locked dependencies in `uv.lock`.

```bash
# Install locked dev environment (Python 3.13)
uv sync --frozen --extra dev --python 3.13
uv lock --check --python 3.13
uv pip check --python .venv/bin/python              # Linux/macOS
# uv pip check --python .venv\Scripts\python.exe    # Windows PowerShell

# Lint (matches .github/workflows/ci.yml scope)
ruff check src/zylar api dashboard agents scripts tests alembic/versions/0005_user_lc_and_source_len.py alembic/versions/0006_dead_letter_doc_key.py

# Type check (current CI scope)
mypy src/zylar

# Read-only Alembic history check
alembic history
```

### Running `pytest`

Full CI verification requires live **PostgreSQL 16** and **Elasticsearch 8.17.2** services and runs fail-closed with:

- `ZYLAR_REQUIRE_POSTGRES=1`
- `ZYLAR_REQUIRE_ELASTICSEARCH=1` (for ES+PG checkpoint regressions)
- Disposable, isolated test databases — **never** run tests against a shared operational database (`zylar_db`).

```bash
# Full suite (ensure isolated PG/ES env vars are set in your shell or secret store)
pytest -rs

# PostgreSQL-marked integration tests only
pytest -m postgres -rs
```

Without `ZYLAR_REQUIRE_POSTGRES=1`, PostgreSQL integration tests may skip if no database is reachable.

### Scripts & Operational Drills

Scripts such as `scripts/demo_scenario.py` and `scripts/drills/backup_and_restore_drill.py` exist in the repository for development and remediation work, but **end-to-end operational DR qualification is not yet completed** (`ZYL-SUP-011`, `P10.07`, `P12.06`, `P12.08`). When running database tools manually, supply credentials via environment variables, `PGPASSFILE`, or secret manager injection — never pass plaintext passwords on the command line.

---

## Known Limitations & Open Backlog

Phase 9 is **Conditionally Closed (non-production milestone only)** at frozen technical baseline `80853d6642023c47d529ccedcd4a2ea695a83c37`. No reproducible production performance benchmark exists in the repository; performance qualification is deferred to Phase 12 (`P12.01`/`P12.02`).

**Mandatory `P10.04` carry-forward defects (must be resolved before production deployment or populated-DB upgrades):**

1. **Legacy dead-letter doc identity collision** (`alembic/versions/0006_dead_letter_doc_key.py:54`) — legacy backfill copies `event_id` into `source_doc_id`, risking collision with a later document whose Elasticsearch `_id` matches that value.
2. **Populated-DB upgrade collision** (`alembic/versions/0006_dead_letter_doc_key.py:83`) — upgrade fails closed on legacy duplicate `(stream_id, raw_event_hash)` NULL-ID rows or whitespace variants instead of deterministically disambiguating them.
3. **Oversized Elasticsearch `_id` overflow key** (`src/zylar/persistence/repositories.py:810`) — `_id` values > 256 characters fall back to payload hash instead of hashing the full `doc_id`.

**Deferred Phase 12 verifications (mandatory before production qualification, not necessarily before authorized Phase 10 development):**

- **Kibana monitoring-profile runtime verification** (`P12.04`, `ZYL-SUP-024`).
- **Playwright / browser-level visual dashboard verification** (`P12.05`).

See [docs/remediation/progress-tracker.md](docs/remediation/progress-tracker.md) §7 for the full list of carried-forward items across Phases 10–12.

---

## Documentation

### Governance & Remediation Programme
- [AGENTS.md](AGENTS.md) — repository engineering rules and baseline invariants
- [docs/README.md](docs/README.md) — full documentation index
- [docs/remediation/remediation-roadmap.md](docs/remediation/remediation-roadmap.md) — Phases 8–13 roadmap (52 work packages)
- [docs/remediation/findings-register.md](docs/remediation/findings-register.md) — canonical findings register
- [docs/remediation/progress-tracker.md](docs/remediation/progress-tracker.md) — work-package status and Phase 9 exit record
- [docs/remediation/production-readiness.md](docs/remediation/production-readiness.md) — readiness assessment and 14 release gates

### Architecture, Security & Engineering Standards
- [docs/architecture/system-architecture.md](docs/architecture/system-architecture.md)
- [docs/architecture/target-state.md](docs/architecture/target-state.md)
- [docs/architecture/threat-model.md](docs/architecture/threat-model.md)
- [docs/security-and-secrets-policy.md](docs/security-and-secrets-policy.md)
- [docs/engineering/requirements.md](docs/engineering/requirements.md)
- [docs/engineering/testing-strategy.md](docs/engineering/testing-strategy.md)
- [docs/engineering/definition-of-done.md](docs/engineering/definition-of-done.md)
- [docs/adr/README.md](docs/adr/README.md) — preserved Architectural Decision Records

### Operational Runbooks
*(Commands are marked `UNVERIFIED` until executed end-to-end in `P12.08`.)*
- [docs/runbooks/database-migration-and-rollback.md](docs/runbooks/database-migration-and-rollback.md)
- [docs/runbooks/disaster-recovery-and-backup.md](docs/runbooks/disaster-recovery-and-backup.md)
- [docs/runbooks/elasticsearch-outage-and-recovery.md](docs/runbooks/elasticsearch-outage-and-recovery.md)
- [docs/runbooks/incident-investigation-runbook.md](docs/runbooks/incident-investigation-runbook.md)
- [docs/runbooks/llm-degradation-and-deterministic-fallback.md](docs/runbooks/llm-degradation-and-deterministic-fallback.md)
- [docs/runbooks/secret-rotation-and-credential-hygiene.md](docs/runbooks/secret-rotation-and-credential-hygiene.md)
- [docs/runbooks/worker-failover-and-recovery.md](docs/runbooks/worker-failover-and-recovery.md)
