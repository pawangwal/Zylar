# Zylar — Target-State Architecture

**Status:** Intended target architecture (remediation target across Phases 9–13; **not yet implemented**).  
**Companion Current-State Doc:** [system-architecture.md](system-architecture.md)

---

## 1. Architectural Decision

Retain Zylar as a **modular monolith with independently deployed runtime processes**. Do **not** rewrite or introduce distributed brokers/orchestrators.

- **PostgreSQL 16:** Authoritative transactional store (incidents, event refs, checkpoints, leases, worker instances, dead-letter events, offender/risk history, users, audit logs, and optional minimal enrichment/artifact status).
- **Elasticsearch 8:** Searchable raw event source (authenticated, TLS-verified in staging/production; separate runtime identity from cluster superuser).
- **FastAPI (`api`):** Authenticated HTTP/RBAC service boundary, bounded workflows, concurrency caps, read APIs, health probes (`/health/live`, `/health/ready`), metrics (`/metrics`).
- **Ingestion Worker (`worker`):** Dedicated background process executing leased, fenced, idempotent at-least-once event processing.
- **Dashboard (`dashboard`):** Thin Streamlit UI over FastAPI with explicit operator authentication (no direct DB, secret, or LLM access).
- **Ollama:** Optional, bounded, advisory-only local enrichment dependency. Never authoritative for identity, authorization, deterministic detection, incident identity, durable commit, or automatic execution.

### Excluded Components (Non-Goals)
Microservices decomposition, Kubernetes, Kafka/RabbitMQ, Redis, Celery, vector databases, RAG platforms, multi-agent framework replacement, autonomous remediation / firewall mutation, self-modifying code, automated online retraining, full dashboard rewrite, multi-tenancy, and multi-region deployment. *(Expanding beyond these exclusions requires a validated requirement, an ADR, **and explicit human approval**.)*

---

## 2. Logical Layer Boundaries (Not Mandatory Directory Restructuring)

| Layer | Responsibility | Must Not Contain |
| :--- | :--- | :--- |
| Domain | Entities, value objects, invariants, canonical identity/hashing | Database or HTTP dependencies |
| Analysis | Deterministic detection, correlation, versioned risk policies | API handlers or global DB sessions |
| Application | Single-pass workflow orchestration and use cases | Infrastructure client details |
| Persistence | ORM models, repositories, explicit Unit of Work transactions | Presentation logic |
| Infrastructure | Elasticsearch, Ollama, filesystem artifact adapters | Business policy decisions |
| API | Auth/RBAC, validation, concurrency caps, HTTP contracts | Duplicated analysis logic |
| Worker | Scheduling, lease acquisition/renewal/fencing, lifecycle drain | Independent rule implementations |
| Dashboard | Presentation and authenticated API consumption | Direct DB, secret, or LLM access |

---

## 3. Canonical Processing & Post-Commit Enrichment Flow (Target)

**Resolution of prior Section 3 vs Section 4 conflict (`P0-R07`):** Optional LLM enrichment runs **strictly AFTER the authoritative deterministic PostgreSQL commit**, never before it.

```mermaid
flowchart TD
    Ingest["1. Event Ingestion\n(fetch, validate, normalize once, deduplicate)"] --> Analysis["2. Deterministic Analysis\n(rules, correlation, versioned risk policy,\nLLM-independent canonical identity)"]
    Analysis --> Tx["3. Atomic PostgreSQL Transaction\n(fenced by lease_owner + lease_generation = G\nvalidated under FOR UPDATE lock)"]
    subgraph AtomicTx["PostgreSQL Unit of Work"]
        Tx --> Inc["Persist authoritative incident\n(unique idempotency_key)"]
        Inc --> Refs["Insert incident_event_refs, offender & risk history"]
        Refs --> DLQ["Persist quarantined DLQ records"]
        DLQ --> Audit["Append sanitized audit_logs"]
        Audit --> CP["Advance monotonic checkpoint watermark"]
    end
    AtomicTx -->|"Any error / StaleLeaseError"| Rollback["ROLLBACK\n(previous committed watermark preserved)"]
    AtomicTx -->|"COMMIT acknowledged"| Enrich["4. Optional Post-Commit LLM Enrichment\n(bounded deadline, circuit breaker, recoverable;\nadvisory-only, never alters identity/score)"]
    AtomicTx -->|"COMMIT acknowledged"| Artifact["5. Derived Report Artifact Publication\n(idempotent, temp file + atomic rename,\nstatus-tracked & regenerable)"]
    Enrich -.->|"optional update of advisory summary"| Artifact
```

- **Why post-commit (canonical recommendation):** Prevents Ollama outages or slow inference from blocking durable deterministic incident persistence or exhausting the worker's lease budget. Uses zero new infrastructure (a minimal PostgreSQL enrichment state column/table suffices if durable async retry is needed).
- **Documented alternative (NOT selected):** *Pre-commit inline LLM enrichment* (current prototype behavior in `orchestrator/workflow_graph.py`). Tradeoffs: couples durable commit latency and availability to Ollama, consumes lease time during HTTP inference, and risks nondeterministic classification/idempotency if LLM outputs feed keys. Retained as a documented comparison only; final implementation confirmation occurs in Phase 10 (`P10.05`) / Phase 13 (`P13.04`).

---

## 4. Explicit Target Contracts

### 4.1 Lease Acquisition, Clock, Fencing & Checkpoint Contract (`P0-F01`, `P0-F02`, `P0-R08`)
1. **Database clock semantics (`NOW()` vs `clock_timestamp()`):**
   - PostgreSQL `NOW()` / `CURRENT_TIMESTAMP` returns the **transaction start timestamp** and stays frozen for the entire transaction. A transaction that blocks waiting on a `FOR UPDATE` row lock can hold a stale `NOW()` value earlier than actual lease expiry.
   - Therefore, after acquiring the checkpoint row lock (`SELECT ... FOR UPDATE`), evaluate lease expiry and retry cooldown against a **fresh post-lock database clock reading** (`SELECT clock_timestamp() AS db_now` — UTC `TIMESTAMPTZ`), never against worker local wall clock and never assuming `NOW()` reflects elapsed lock-wait time.
   - **Validity enforcement boundary (Finding C clarified):** Evaluate validity (a) at acquisition/renewal post-lock admission, and (b) inside the final atomic write transaction **immediately after acquiring the `FOR UPDATE` checkpoint row lock and before durable mutations begin**, requiring **both** unexpired lease (`lease_expires_at > :db_now`) **and** minimum remaining commit headroom (`lease_expires_at - :db_now >= min_commit_headroom`). Enforce explicit `lock_timeout` and `statement_timeout` (with `statement_timeout < min_commit_headroom`; exact numeric budgets tuned in `P10.03`/`P12.01`) so any lock wait or mutation overrun aborts **before** `COMMIT`. *(This selects the lock-acquisition + headroom/timeout contract; Phase 10 must test both lock-wait-past-expiry and statement-timeout overrun.)*
   - **Transaction waiting past expiry:** If a transaction blocks on a row lock until after `lease_expires_at` (or leaves insufficient commit headroom, or exceeds `lock_timeout`), post-lock `clock_timestamp()` detects expiry (or `lock_timeout` aborts the wait), the worker raises `StaleLeaseError`, rolls back the entire transaction, and must re-acquire a fresh lease on a subsequent cycle.
   - **Timestamp checks are necessary but NOT sufficient:** Clock comparisons alone cannot prove ownership correctness (e.g., clock jumps, delayed commits). **Ownership (`lease_owner = W`) and monotonic generation (`lease_generation = G`) fencing enforced under `FOR UPDATE` at the authoritative write boundary remain mandatory.**
2. **Lease acquisition predicate & status eligibility (`FOR UPDATE` row lock; Finding B corrected):**
   - **Mandatory combined status, ownership, expiry, and cooldown predicate (evaluated with post-lock `:db_now = clock_timestamp()`):**
     - `status = 'FAILED'` is excluded from automatic takeover (requires explicit operator recovery).
     - `status = 'PROCESSING'` requires an **explicitly expired non-null lease** even if `lease_owner IS NULL` (preventing silent takeover of an inconsistent row whose `PROCESSING` lease has not expired or lacks an expiry timestamp).
     ```sql
     status <> 'FAILED'
     AND (
         (
             status IN ('IDLE', 'RETRYING')
             AND (
                 lease_owner IS NULL
                 OR (
                     lease_expires_at IS NOT NULL
                     AND lease_expires_at <= :db_now
                 )
             )
         )
         OR (
             status = 'PROCESSING'
             AND lease_expires_at IS NOT NULL
             AND lease_expires_at <= :db_now
         )
     )
     AND (
         next_retry_at IS NULL
         OR next_retry_at <= :db_now
     )
     ```
   - An owned, unexpired lease is **never** acquirable merely because `next_retry_at` has elapsed or is `NULL`. An owned lease with `lease_expires_at IS NULL` must **not** authorize takeover.
   - On acquisition: atomically increment `lease_generation` monotonically (`G = G + 1`), set `lease_owner = W`, set `lease_expires_at = :db_now + lease_duration`, and set `status = 'PROCESSING'`.

   **Lease acquisition truth table:**

   | `status` | Lease state (`lease_owner`, `lease_expires_at`) | Retry cooldown (`next_retry_at`) | Expected |
   | :--- | :--- | :--- | :---: |
   | `IDLE` / `RETRYING` | Unowned (`lease_owner IS NULL`) | Elapsed or `NULL` | **Allow** |
   | `IDLE` / `RETRYING` / `PROCESSING` | Expired (`lease_expires_at IS NOT NULL` & `<= :db_now`) | Elapsed or `NULL` | **Allow** |
   | `PROCESSING` | Unowned (`lease_owner IS NULL`), unexpired (`> :db_now`) or `NULL` expiry | Elapsed or `NULL` | **Reject** *(inconsistent state; requires expiry or recovery)* |
   | Any eligible | Active (owned & `lease_expires_at > :db_now`) | Elapsed or `NULL` | **Reject** |
   | Any eligible | Active (owned & `lease_expires_at > :db_now`) | Pending (`> :db_now`) | **Reject** |
   | Any eligible | Unowned (`lease_owner IS NULL`) | Pending (`> :db_now`) | **Reject** |
   | Any eligible | Expired (`lease_expires_at IS NOT NULL` & `<= :db_now`) | Pending (`> :db_now`) | **Reject** |
   | Any eligible | Owned, expiry missing (`lease_owner IS NOT NULL`, `lease_expires_at IS NULL`) | Elapsed or `NULL` | **Reject** |
   | `FAILED` | Any | Any | **Reject** *(requires explicit recovery)* |

3. **Renewal:** Allowed only under `FOR UPDATE` when `lease_owner = W AND lease_generation = G AND lease_expires_at IS NOT NULL AND lease_expires_at > :db_now` (where `:db_now = clock_timestamp()` after lock acquisition). Update `lease_expires_at = :db_now + lease_duration`. Failed renewal means lost lease — worker must abort before committing.
4. **Transaction duration vs lease budget:** Never hold database row locks across Elasticsearch or Ollama network calls. Re-verify remaining lease headroom with post-lock `clock_timestamp()` inside the commit transaction.
5. **Authoritative write-boundary fencing:** Inside the single atomic commit transaction, lock the checkpoint row (`SELECT ... FOR UPDATE`), take fresh `:db_now = clock_timestamp()`, verify `lease_owner = W AND lease_generation = G AND lease_expires_at IS NOT NULL AND lease_expires_at > :db_now AND (lease_expires_at - :db_now) >= min_commit_headroom`, persist incident/refs/history/DLQ/audit, and advance the compound cursor under bounded `statement_timeout < min_commit_headroom`. Any mismatch or timeout raises `StaleLeaseError` (or cancels the statement) and rolls back the **entire** transaction.
6. **Monotonic compound cursor advancement & boundary semantics:** `(last_processed_timestamp, last_processed_id)` advances strictly forward during normal worker execution: an event is eligible iff `(event_ts > last_processed_timestamp) OR (event_ts = last_processed_timestamp AND last_processed_id IS NULL) OR (event_ts = last_processed_timestamp AND cursor_id > last_processed_id)`. Setting `last_processed_id = NULL` makes the boundary **inclusive** for all events at `last_processed_timestamp` (preventing silent skips of events sharing the boundary timestamp).
7. **Release & expiry races:** `release_lease` checks `lease_owner = W AND lease_generation = G` under `FOR UPDATE`; a stale worker cannot clear a successor's lease.
8. **Commit-outcome uncertainty & crash recovery:** If connection drops mid-`COMMIT`, the worker cannot assume success or failure. On recovery, the next lease holder re-reads the committed watermark and replays from `(last_processed_timestamp, last_processed_id)` — **idempotency guarantees** on `idempotency_key` and `uq_incident_source_event` prevent duplicate durable records regardless of whether the prior commit succeeded.
9. **Mandatory Phase 10 verification:** Real concurrent multi-connection / subprocess PostgreSQL tests in Phase 10 (`P10.03`, `P10.08`), **including a test where Transaction B blocks waiting on a checkpoint `FOR UPDATE` lock until the lease expires** and verifies post-lock `clock_timestamp()` + fencing rejects unauthorized progress.

### 4.2 Idempotent Replay & Authoritative Incident Identity
- **Delivery model:** At-least-once event processing with idempotent, transactionally consistent PostgreSQL commits (never claim cross-store "exactly-once").
- **Canonical event identity & hashing:** One shared SHA-256 function across domain, ingestion, and reporting layers (resolving `ZYL-SUP-015`).
- **Incident idempotency key:** Derived strictly from canonical event identities and deterministic classification — **never** from LLM output or random UUIDs (resolving `ZYL-SUP-017`).
- **Replay behavior:** Conflict on `idempotency_key` returns the **existing authoritative persisted `incident_id`** without incrementing `ip_history`/`user_history` recurrence counts or duplicating `risk_history`.

### 4.3 Derived Report Artifact Recovery Contract (`P0-R09`, `P0-F06`)
Atomic temp-file rename prevents readers from observing torn files, **not** post-commit crash loss, power loss, or concurrent stale overwrites. Implementation mechanisms are deferred to Phase 10 (`P10.06`) — no new services or dependencies required — and must satisfy these target invariants:

- **Authoritative source:** Persisted PostgreSQL `incidents` row + `incident_event_refs` + `risk_policy_version` + persisted factor breakdown.
- **Per-format availability & metadata:** Track `artifact_schema_version`, `content_version` (monotonic integer incremented when enrichment/regeneration changes output), and **independent per-format state** (`json_status` and `pdf_status`, each in `PENDING`, `AVAILABLE`, `FAILED`, plus error code and updated timestamp) so a PDF rendering failure does not misreport a valid JSON artifact as unavailable (or vice versa).
- **Concurrent regeneration & same-version publication policy (Finding D clarified):** Publication must serialize per `(incident_id, format)` and store the published SHA-256 content digest. A candidate is promoted **only if** `candidate_content_version > current_published_version` (strictly newer). If `candidate_content_version == current_published_version`, treat it as an idempotent no-op when the SHA-256 digest matches, or reject/log a conflict if different bytes claim the same version. Stale writes (`candidate_content_version < current_published_version`) are always rejected. Temp filenames must be unique per attempt (e.g., PID/UUID suffix inside the same directory) so concurrent writers never collide on a shared temp path.
- **Crash after rename before DB status update (reconciliation):** If a process crashes after atomic filesystem publish while DB status remains `PENDING`, a bounded reconciliation/regeneration path validates existing artifact integrity (checksum/schema version/incident ID match) and either promotes status to `AVAILABLE` or regenerates safely from PostgreSQL without duplicating the incident.
- **Filesystem & directory durability:** Write complete content to same-directory temp file, call `fsync(file_fd)`, atomically replace target (`os.replace`), and **`fsync(dir_fd)`** on platforms supporting directory fsync (explicitly document Windows/platform limitations if applicable) so renames survive sudden power loss.
- **Race-resistant path containment & symlink handling:** Validate `incident_id` against a strict allowlist (e.g., `^ZYLAR-INC-[A-F0-9]+$` or canonical persisted ID pattern), reject path separators/traversal, open target directory safely without following symlinks on every path component where supported (`dir_fd` + `O_NOFOLLOW` on POSIX; verify resolved canonical target and reject reparse points/symlinks on Windows — avoid check-then-use `os.path.exists` + `open` races).
- **Required Phase 10 (`P10.06`) acceptance tests:** Concurrent two-process regeneration, stale-version enrichment finishing late, simulated crash between rename and DB status update, JSON-succeeds / PDF-fails partial availability, symlink swap/traversal rejection, and Unicode/long-text rendering.

### 4.4 ML Anomaly Advisory Authority Contract (`P0-R10`)
- **Unvalidated / experimental model rule:** While `IsolationForest` remains uncalibrated against an independent evaluation corpus (`ZYL-SUP-021`), it must **not** independently create incidents, override deterministic classifications, or increase risk severity/score. Keep it disabled by default or strictly shadow/telemetry-only until Phase 13 (`P13.03`) proves measurable lift over deterministic rules.
- **Permitted influence (if validated in Phase 13):** Advisory lead signal annotated with model version and score; severity floors and authoritative classification remain governed by deterministic evidence and versioned risk policy.
- **Missing-model / cold-start / disabled behavior:** Explicit deterministic fallback; disabling ML must produce identical deterministic rule classification and risk scores for identical inputs.

---

## 5. Deferred Decisions

- Multi-tenancy and multi-region deployment (pending validated requirements + ADR + human approval).
- SQLite-to-PostgreSQL migration script retention vs retirement (decide in Phase 10 `P10.07`).
- Shared report storage mechanism across containers (shared writable volume vs DB-backed artifact bytes/metadata; finalize in Phase 9 `P9.02` / Phase 10 `P10.06`).
- Zero-downtime dual-key JWT / dual-role DB rotation (defer unless HA requirement emerges).
- Enabling `IsolationForest` in production scoring (only after Phase 13 `P13.03` validation).
