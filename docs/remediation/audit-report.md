# Zylar — Consolidated Engineering Audit Report

**Audit Baseline Date:** 2026-12-20  
**Branch:** `phase-7.9-p0-operational-hardening`  
**HEAD Commit:** `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5`  
**Working-Tree State:** Dirty (**13 staged**, **7 unstaged modified**, **3 untracked** files; preserved untouched)  
**Assessment Method:** Read-only static inspection of source, configuration, Dockerfiles, scripts, CI, and documentation. **No `.env` or secret-bearing file was read. No runtime execution, database connection, container build, migration, drill, or test execution was performed in Phase 8.**

---

## 1. Evidence Provenance & Source Availability

| Source | Availability | Evidence Tier | Handling |
| :--- | :--- | :--- | :--- |
| Live repository working tree (`phase-7.9-p0-operational-hardening` @ `7dc5102`) | **Available** | Primary (static source) | Inspected read-only; exact repo-relative `path:line` citations recorded |
| Existing reports under `docs/reports/` | **Available** | Historical recorded artifact | Preserved; not re-executed in Phase 8 |
| Original 38-finding audit (`ZYL-001`–`ZYL-038`) | **Unavailable** | Missing primary artifact | Allocation counts preserved verbatim as **unverified metadata**; no descriptions or mappings fabricated |
| `Pasted markdown (3).md` (QA audit summary source) | **Unavailable** | Missing source artifact | Secondary roadmap summary claims not directly verifiable in repo are labeled `Unverified` |
| `Pasted markdown (4).md` (Deployment/doc audit summary source) | **Unavailable** | Missing source artifact | Secondary claims validated against live source before registration; uninspected items labeled `Unverified` |
| `Pasted markdown (5).md` (Analysis/dashboard/AI audit summary source) | **Unavailable** | Missing source artifact | Secondary claims validated against live source before registration; uninspected items labeled `Unverified` |

> [!IMPORTANT]
> Summaries included in the roadmap prompt are **secondary evidence**, not substitutes for original source artifacts. Only defects directly verified against inspected repository files are registered as `Source-confirmed` in [findings-register.md](findings-register.md).

---

## 2. Executive Finding Summary (Static Phase 8 Baseline)

| Classification | Count | Notes |
| :--- | :---: | :--- |
| Original finding allocation (`ZYL-001`–`ZYL-038`) | 38 *(unverified metadata)* | Source audit unavailable; **not** counted as 38 independently verified defects |
| Independently confirmed supplementary findings (`ZYL-SUP-*`) | **26** | All `Source-confirmed` (except `022` artifact-confirmed) against live repo files (`phase-7.9-p0-operational-hardening` @ `7dc5102`) |
| — Critical | **2** | `ZYL-SUP-001`, `006` *(recalibrated in Phase 8 corrective pass; see [findings-register.md](findings-register.md) §2)* |
| — High | **18** | `ZYL-SUP-002`–`005`, `007`–`017`, `019`, `021`, `023` |
| — Medium | **6** | `ZYL-SUP-018`, `020`, `022`, `024`, `025`, `026` |
| — Low | **0** | Scope prioritized release-blocking, security, integrity, and correctness defects |
| Runtime-confirmed findings | **0** | No runtime commands executed during documentation-only Phase 8 |

---

## 3. Repository Baseline Snapshot (`P8.01`)

- **Branch:** `phase-7.9-p0-operational-hardening`
- **HEAD:** `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5` (`feat(phase-7): complete production readiness, operational runbooks, and reconciliation`)
- **Staged index-entries SHA-256 (pre-Phase 8 `git ls-files -s`):** `64365230bdaf7a28a4410c2f0c310638434cc113b766f1a886157c9053de57d5` *(represents staged index entries output, not a byte-for-byte hash of `.git/index`)*
- **External untracked archive observed before corrective pass:** `docs.zip` (preserved untouched; created externally for independent review)
- **Immutable source provenance:** SHA-256 fingerprints for all 36 inspected evidence source files and all 20 pre-existing dirty paths are captured in the sanitized Phase 8 corrective evidence bundle (revalidate `[WT]` files before Phase 9 editing).
- **Staged files (13):** `README.md`, `api/main.py` (`MM`), `compose.yaml`, `scripts/bootstrap_admin.py` (`AM`), `scripts/demo_scenario.py`, `src/zylar/core/security.py` (`MM`), `src/zylar/ingestion/engine.py`, `src/zylar/persistence/unit_of_work.py`, `tests/integration/test_compose_smoke.py`, `tests/unit/test_persistence_uow.py`, `tests/unit/test_phase_7_9_p0_hardening.py`, `tests/unit/test_risk_scoring.py`, `tests/unit/test_security.py`
- **Unstaged modified files (7):** `api/main.py`, `scripts/bootstrap_admin.py`, `src/zylar/core/security.py`, `src/zylar/persistence/models.py`, `src/zylar/persistence/repositories.py`, `tests/api/test_auth_rbac.py`, `tests/unit/test_worker_runner.py`
- **Untracked files (3):** `scripts/drills/worker_crash_drill.py`, `tests/integration/test_worker_crash_drill.py`, `tests/unit/test_track_b_lifecycle.py`
- **Pre-existing overlap with authorized Phase 8 documentation paths:** **None**
- **Alembic revisions (`alembic/versions/`):**
  1. `0001_initial_schema` (down: `None`)
  2. `0002_checkpointed_ingestion` (down: `0001_initial_schema`)
  3. `0003_ingestion_hardening` (down: `0002_checkpointed_ingestion`)
  4. `0004_identity_and_heartbeats` (down: `0003_ingestion_hardening`)
- **Existing FastAPI routes (`api/main.py`):**
  - `POST /api/auth/token` (`api/main.py:229`)
  - `GET /health/live` (`api/main.py:262`)
  - `GET /health/ready` (`api/main.py:282`)
  - `GET /metrics` (`api/main.py:371`)
  - `GET /api/ingestion/status` (`api/main.py:378`)
  - `GET /api/threat-graph` (`api/main.py:481`)
  - `POST /api/workflow/run` (`api/main.py:539`)
  - `GET /api/logs/recent` (`api/main.py:585`)
  - `GET /api/reports` (`api/main.py:614`)
  - `GET /api/offenders` (`api/main.py:653`)
- **Worker internal HTTP routes (`src/zylar/ingestion/runner.py:37-50`):** `/metrics`, `/healthz`, `/livez` (port `9102` default)

> [!NOTE]
> `api/main.py`, `scripts/bootstrap_admin.py`, `src/zylar/core/security.py`, `src/zylar/persistence/models.py`, `src/zylar/persistence/repositories.py`, `compose.yaml`, `README.md`, and `src/zylar/ingestion/engine.py` are modified in the current dirty working tree. Any `ZYL-SUP-*` evidence citing those files reflects the **working-tree content at baseline capture**, not purely HEAD `7dc5102`.

---

## 4. Audit Findings by Engineering Domain

Detailed 16-field records live in [findings-register.md](findings-register.md).

### 4.1 Deployment, Packaging & Compose (`ZYL-SUP-001`–`005`, `024`, `025`)
- **JWT env var mismatch (`ZYL-SUP-001`):** `compose.yaml:122` injects `ZYLAR_JWT_SECRET`, whereas `src/zylar/core/settings.py:125` reads `ZYLAR_AUTH_SIGNING_KEY`.
- **Missing container runtime modules (`ZYL-SUP-002`):** `pyproject.toml:48` wheels only `src/zylar`; `docker/Dockerfile.api:30-35` and `docker/Dockerfile.worker:30-31` omit `agents/` and `orchestrator/` despite top-level imports (`api/main.py:23`, `src/zylar/ingestion/engine.py:18-25`), and `simulator` uses `Dockerfile.worker` without `log_generator/` (`compose.yaml:240-245`).
- **Wrong healthcheck & Prometheus paths (`ZYL-SUP-003`):** `compose.yaml:136` probes `/api/health`; `docker/prometheus.yml:7` scrapes `/api/metrics`; actual routes are `/health/live`, `/health/ready`, and `/metrics`.
- **Unauthenticated ES healthcheck (`ZYL-SUP-004`):** `compose.yaml:55,65` enables X-Pack security but checks `/_cluster/health` with no credentials.
- **Fresh-DB PostgreSQL grant gap (`ZYL-SUP-005`):** `scripts/sql/init-postgres.sh:6-10` runs `scripts/sql/00_init_roles.sql` at container initialization before Alembic creates tables. Table grants use `IF EXISTS` guards (`00_init_roles.sql:109,129,138,146,183,192`) and `ALTER DEFAULT PRIVILEGES ... REVOKE ALL` (`94-99`). Meanwhile `tests/integration/test_postgres_role_privileges.py:61-67` masks this by running `alembic upgrade head` *before* `00_init_roles.sql`, and skips when PostgreSQL is unavailable (`31-34`).
- **Kibana credential reuse (`ZYL-SUP-024`):** `compose.yaml:225-226` configures `kibana_system` with `${ZYLAR_ELASTICSEARCH_PASSWORD:-elastic_password_123}`.
- **No shared writable report storage (`ZYL-SUP-025`):** `compose.yaml:106-175` defines no shared volume for `/app/reports` across `api` and `worker`.

### 4.2 Auth, Bootstrap, Dashboard & Security Containment (`ZYL-SUP-006`–`010`, `012`, `013`)
- **Dashboard auto-login & cached secret (`ZYL-SUP-006`):** `dashboard/app.py:225-239,254-271` pre-populates bootstrap credentials, auto-authenticates, and caches bearer tokens indefinitely with no expiry/401/credential-change invalidation.
- **Dashboard API discovery (`ZYL-SUP-007`):** `dashboard/app.py:248` ignores `ZYLAR_API_URL` (`compose.yaml:182`) and builds `http://{settings.api_host}:{settings.api_port}`.
- **Dashboard runtime defect & raw errors (`ZYL-SUP-008`):** `dashboard/app.py:495` calls nonexistent `DEFAULT_RISK_POLICY.get_category_for_score(risk)`; line `404` renders raw exception strings.
- **Bootstrap & role-setup script gaps (`ZYL-SUP-009`):** `scripts/bootstrap_admin.py:36,125,135,147` keeps fallback dev creds without production validation and logs raw exceptions. `scripts/setup_postgres_roles.py:171-174,218-243` uses SQL string substitution, lacks production password checks, lacks `.lower()` username normalization (vs `chk_users_username_lowercase` at `src/zylar/persistence/models.py:356`), lacks advisory lock, and logs raw `psycopg.Error`.
- **JWT & throttling gaps (`ZYL-SUP-010`):** `src/zylar/core/security.py:106-148` does not re-check disabled-user status on bearer-token verification or enforce explicit `require` options for `iat`/`exp`/`sub`; `api/main.py:236,242,251` keys `LoginThrottler` on un-normalized `req.username`.
- **Prompt injection & weak LLM validation (`ZYL-SUP-012`):** `agents/classifier_agent.py:98-112` and `agents/mitigation_agent.py:21-52` embed untrusted JSON directly into prompts without size bounds or untrusted-data isolation; `mitigation_agent.py:51-52` accepts unvalidated list elements.
- **Report path containment, rendering & listing (`ZYL-SUP-013`):** `agents/report_agent.py:171-215` writes directly to `REPORTS_DIR / f"{authoritative_id}.json|pdf"` without path validation, temp-file atomic publish, or Unicode-capable PDF font; `api/main.py:619-633` performs unbounded `os.listdir` reads and swallows JSON errors.

### 4.3 Detection, Domain Contracts, Persistence & Workflow (`ZYL-SUP-014`–`020`, `026`)
- **Detection rule defects & fallback divergence (`ZYL-SUP-014`):** `src/zylar/analysis/detection_rules.py` fires port scan with no rejection status (`271-280`), blurs firewall rejects/ports 22/3389 into brute force (`242-245`), uses broad substring matching for ransomware/encryption (`171,203-207`), buckets missing entities into `"unknown"` (`210-211,248-249`), does not deduplicate repeated events inside sliding windows, and lacks password spraying. `agents/classifier_agent.py:47-66` implements divergent fallback heuristics.
- **Source-field length & hashing divergence (`ZYL-SUP-015`):** `src/zylar/domain/events.py:55` allows `source` up to 128 chars while `src/zylar/persistence/models.py:117` enforces `event_source String(64)`. Hashing diverges between `src/zylar/domain/events.py:18-24` (sorted JSON) and `agents/report_agent.py:72-74` (pipe-delimited string).
- **Duplicate workflow execution & unused concurrency limit (`ZYL-SUP-016`):** `src/zylar/ingestion/engine.py:378-381,414-416` runs `analyze_logs_node` and `detect_anomalies_node` twice per anomalous batch; `build_workflow()` compiles on every call (`engine.py:147`, `api/main.py:553`); `settings.max_workflow_concurrency` (`settings.py:118`) is unused in `api/main.py`.
- **Report identity / replay fragility (`ZYL-SUP-017`):** `agents/report_agent.py:231,288-291,329-350` returns `candidate_incident_id` under `defer_persistence=True`, includes `attack_classification` (which may come from LLM) in `idempotency_key`, and falls back to unstable UUID keys when events/IDs are missing.
- **LLM timeout & circuit-breaker drift (`ZYL-SUP-018`):** No circuit breaker exists in `agents/classifier_agent.py` or `agents/mitigation_agent.py`; timeout defaults to `request_timeout_seconds` = `10` (`src/zylar/core/settings.py:55`), contradicting documented `5.0s` circuit-breaker claims.
- **SQLite migration verifies after commit (`ZYL-SUP-019`):** `scripts/migrate_sqlite_to_postgres.py:873-876` calls `session.commit()` before `verify_record_level_correspondence(...)`.
- **Simulator import side effects (`ZYL-SUP-020`):** `log_generator/simulate_attacks.py:17,24-27` constructs `Elasticsearch` at import time and swallows index-creation errors.
- **Dashboard zero fallbacks & API resource bounds (`ZYL-SUP-026`):** `dashboard/app.py:424-456` defaults unavailable `events_processed_count`/`dead_letters_count` to `0`; `api/main.py:597` hardcodes `"size": 1000` in `/api/logs/recent`; `api/main.py:345` constructs a fresh `ollama.Client` on every `/health/ready` request.

### 4.4 Disaster Recovery, CI/CD & AI/ML (`ZYL-SUP-011`, `021`–`023`)
- **Backup & restore drill defects (`ZYL-SUP-011`):** `scripts/drills/backup_and_restore_drill.py:175` inserts into nonexistent `audit_logs.created_at` while omitting `NOT NULL` `correlation_id`; lines `236-244,273-281` pass plaintext DB passwords in CLI arguments, omit `timeout=`, and log raw stderr.
- **Isolation Forest batch-local fit/predict (`ZYL-SUP-021`):** `agents/anomaly_agent.py:53-64` fits and predicts on the same batch using only `ip_frequency` and `status_num`.
- **Recorded ransomware score calibration gap (`ZYL-SUP-022`):** Existing synthetic report `docs/reports/phase-6-detection-evaluation.md:58-70` records `10/10` ransomware scenarios at `38.0/100` (Low), `0` High, and `0` Critical across 150 synthetic scenarios. Separately, root `README.md:153-160` claims `synthetic-baseline-v1` latencies (`14.2–48.5 ms`) and `100%` accuracy with **zero matching artifacts found in `docs/reports/`, `scripts/`, or `tests/`**.
- **Narrow CI gates (`ZYL-SUP-023`):** `.github/workflows/ci.yml:44-53` runs `ruff` and `mypy` only on `src/zylar`; `pyproject.toml:58-59` sets `fail_under = 0`; no container build/smoke test or security scan exists; PostgreSQL tests can skip when unreachable.

---

## 5. Unverified Secondary-Summary Claims (Require Future Inspection)

The following items appeared in the roadmap prompt summaries of unavailable files (`Pasted markdown (3/4/5).md`) and were **not** exhaustively inspected in Phase 8. They remain **`Unverified`** until their owning implementation phase inspects them directly:

| Topic | Source Summary | Verification Target |
| :--- | :--- | :--- |
| Tautological mock tests, shared FastAPI test state pollution, duplicate settings/security test files | `Pasted markdown (3).md` (unavailable) | Phase 9 (`P9.09`) & Phase 11 (`P11.06`) |
| Sequential tests labeled as concurrent worker tests | `Pasted markdown (3).md` (unavailable) | Phase 10 (`P10.03`, `P10.08`) |
| SQLite→PostgreSQL duplicate `risk_history` inserts & status mismatches | `Pasted markdown (4).md` (unavailable) | Phase 10 (`P10.07`) |
| Quadratic sliding-window performance & correlation graph truncation bugs | `Pasted markdown (5).md` (unavailable) | Phase 11 (`P11.03`) & Phase 12 (`P12.02`) |
| `UnitOfWork` post-commit hook behavior and full rollback injection coverage | `Pasted markdown (5).md` (unavailable) | Phase 10 (`P10.01`) |
| Untracked `scripts/drills/worker_crash_drill.py` and `tests/unit/test_track_b_lifecycle.py` behavior | Working tree untracked files | Phase 10 (`P10.03`, `P10.08`) |
| Full `docs/architecture/phase-4-database-architecture.md` drift audit | Historical architecture doc | Phase 11 (`P11.08`) |
| Exact synthetic corpus threshold mirroring in `scripts/generate_synthetic_corpus.py` | `Pasted markdown (5).md` (unavailable) | Phase 13 (`P13.01`, `P13.06`) |
| Live container runtime non-root UID, resource limits, and filesystem permissions | `Pasted markdown (4).md` (unavailable) | Phase 9 (`P9.02`) & Phase 12 (`P12.03`) |

---

## 6. CodeRabbit & Review Status

- **CodeRabbit automated review:** `NOT PERFORMED` (not invoked in Phase 8; does not block documentation baseline).
- **Runtime / CI verification:** `NOT EXECUTED` (Phase 8 is strictly documentation-only).
