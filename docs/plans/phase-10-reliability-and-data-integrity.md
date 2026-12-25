# Phase 10 — Reliability and Data Integrity (Consolidated Implementation Plan)

**Status:** Locally remediated, integrated, and qualified (`M10.1`–`M10.8` + consolidated `P10-EXIT-01`–`P10-EXIT-14` remediation) on branch `phase-10-reliability-integrity` (`E:\ML Projects\Zylar-Phase-10`) — independent Security review `PASS`, independent Database review `PASS WITH CONDITIONS`; awaiting explicit push/PR approval, hosted CI (incl. Elasticsearch regression & container image builds), and CodeRabbit qualification. **No production deployment authorization is granted.**
**Baseline:** `main` @ `d8c9c49d3292c1b63f59099f2a6b43fbc57880b5` (Phase 9 conditionally closed — non-production)
**Target Database:** PostgreSQL `16.8-alpine` (no PG 17 `transaction_timeout`; uses shrinking per-statement `statement_timeout` + `lock_timeout` + `idle_in_transaction_session_timeout` + `min_commit_headroom`)
**Canonical Programme Docs:** [remediation-roadmap.md](../remediation/remediation-roadmap.md), [findings-register.md](../remediation/findings-register.md), [progress-tracker.md](../remediation/progress-tracker.md), [target-state.md](../architecture/target-state.md), [definition-of-done.md](../engineering/definition-of-done.md)

> **Authorization Boundary:** Local implementation, isolated testing, independent reviews, remediation, and logically atomic local commits on `phase-10-reliability-integrity`. **No push, no PR, no merge, no persistent user DB mutations, and no production deployment** until Gate 2 qualification and explicit approval.

---

## 1. Objectives and Non-Goals

**Objectives (`P10.01`–`P10.08`):**
- Harden backup/restore, crash drill, demo isolation, and fail-closed PostgreSQL initialization (`M10.1`).
- Enforce explicit-commit-only `UnitOfWork` ownership and full cleanup (`M10.2`).
- Implement PostgreSQL post-lock `clock_timestamp()` lease admission, fencing, lock ordering, and PG 16-compatible deadlines (`M10.3`).
- Eliminate DLQ identity collisions, prefix spoofing, legacy `0006` upgrade failures, and silent permanent-error retry storms (`M10.4`).
- Establish canonical event hashing, LLM-independent idempotency, legitimate multi-incident overlap semantics, and deadlock-free offender upserts (`M10.5`).
- Separate durable deterministic incident persistence from Ollama availability via post-commit, bounded, circuit-broken, PG-recoverable enrichment (`M10.6`).
- Publish immutable versioned report artifacts with DB-controlled publication pointers, POSIX/Windows path safety, and vendored Unicode PDF rendering (`M10.7`).
- Complete full regression, reliability/crash drills, SQLite migration script disposition, independent reviews, and doc reconciliation (`M10.8`).

**Explicit Non-Goals:** Microservices, Kubernetes, Kafka/RabbitMQ, Redis, Celery, vector DBs, RAG, autonomous remediation, online retraining, multi-tenancy, multi-region, Phase 11 packaging consolidation, Phase 12 Kibana/Playwright/full DR/benchmarks, Phase 13 ML calibration.

---

## 2. Verified Baseline & Untracked File Reconciliation

- Original workspace `E:\ML Projects\Zylar`: `main` == `origin/main` == `d8c9c49d3292c1b63f59099f2a6b43fbc57880b5`, 27 CRLF/stat-cache `.M` entries (empty `git diff --name-status`), 1 untracked local diff (`phase10_m10_1_changes.diff`, `KEEP_LOCAL_ONLY`).
- Isolated worktree `E:\ML Projects\Zylar-Phase-10`: `phase-10-reliability-integrity` @ `d8c9c49`, containing verified M10.1 work (9 modified tracked files + 1 new `scripts/drills/_safety.py`, `KEEP_AND_INTEGRATE`).
- Stale `prunable` worktree metadata entries left untouched (not pruned).

---

## 3. Milestones, Dependencies & Finding Ownership

```mermaid
flowchart LR
    M1["M10.1\nBackup/Drills/Init"] --> M4["M10.4\nDLQ & 0006/0007"]
    M2["M10.2\nExplicit UoW"] --> M3["M10.3\nDB-Clock Fencing"]
    M3 --> M4
    M2 --> M5["M10.5\nCanonical Identity & Replay"]
    M5 --> M6["M10.6\nPost-Commit LLM Enrichment"]
    M1 --> M7["M10.7\nImmutable Reports & Unicode PDF"]
    M5 --> M7
    M4 --> M8["M10.8\nQualification & Docs"]
    M6 --> M8
    M7 --> M8
```

| Milestone | Findings / Refs | Key Acceptance Criteria |
| :--- | :--- | :--- |
| **`M10.1`** | `ZYL-SUP-011-A/B/C`, P9 §7.4 drill/demo/psql items, `ADR-P10-07` | Real PG 16.8 11-table digest/sequence/schema/smoke parity; `0o600` `PGPASSFILE`/dump; zero argv/env creds; fail-closed `init-postgres.sh` + real `psql` backslash/apostrophe round-trip; `demo_scenario.py` never deletes `ip_history`. |
| **`M10.2`** | `P10.01`, `P10-R06` | `UnitOfWork.__exit__()` rolls back uncommitted; `report_agent.py:411` commits explicitly; `users`/`workers` cleared; re-entry guarded; `commit()` error rolls back & clears post-commit queue; real PG rollback-injection tests. |
| **`M10.3`** | `P10.03`, `P10-R02` | Lock `ingestion_checkpoints` `FOR UPDATE` first; post-lock `SELECT clock_timestamp()`; exact `target-state.md` §4.1.2 predicate (excludes `FAILED`, unowned `PROCESSING`, same-worker active steal); monotonic cursor; `lock_timeout` + `idle_in_transaction_session_timeout` + `min_commit_headroom` + shrinking `statement_timeout`; `StaleLeaseError` → `LEASE_LOST`; 5 multi-connection PG 16.8 timelines. |
| **`M10.4`** | `P10.04`, `P10-R01`, P9 §7.2 (3 Open Major) | Controlled amendment of `0006` + conditional forward `0007`; preserve every legacy `event_id` verbatim; disjoint namespaces (`es:`, `es_hash:`, `legacy-pk:`, `payload_hash:`); >64 KiB poison stub instead of batch abort; honor `is_transient`; fresh/populated-0005/0006/interrupted migration tests. |
| **`M10.5`** | `P10.02`, `P10-R03`, `ZYL-SUP-015-B`, `017-A/B` | Single canonical SHA-256 helper in `zylar.domain.events`; LLM-independent full SHA-256 `idempotency_key` (no random UUID); legitimate multi-incident overlap supported via deterministic event-group + rule identity; `diag.constraint_name` handling; authoritative persisted `incident_id` passed to reports; normalized/deduped/sorted `OffenderHistoryRepository.record_offenses()` with non-regressing `last_seen`. |
| **`M10.6`** | `P10.05`, `P10-R05`, `ZYL-SUP-018` | Commit deterministic incident **before** Ollama; release lease/DB conn before model calls; remove `AttackCategory.NONE` from LLM enum; case-insensitive delimiter/BiDi stripping + `num_predict`; dedicated connect/read/total deadlines; thread-safe circuit breaker; minimal PG-backed `enrichment_status` / attempts / lease / retry columns (`0008`); crash-recovery sweep. |
| **`M10.7`** | `P10.06`, `P10-R04`, `ZYL-SUP-013-B/C`, `017-B`, `025` | Immutable versioned `<incident_id>/v<N>.<ext>` + PG `report_artifacts` table (`0009`) with DB-controlled publication pointer, independent `json_status`/`pdf_status`, SHA-256, `content_version` CAS; unique temp + `fsync(file)` + `os.replace` + `fsync(dir)` (POSIX); POSIX `dir_fd`+`O_NOFOLLOW` & Windows reparse checks; bounded `/api/reports`; checksum-pinned open-license Unicode TTF font (bundled inside repo/image) + `multi_cell` + extraction test. |
| **`M10.8`** | `P10.07`, `P10.08`, `ZYL-SUP-019` | Full regression suite, PG concurrency/crash/migration/LLM/report matrix, SQLite migration script disposition (repair vs retire — preserve unless confirmed unnecessary), write-time secret redaction (`settings.py`, `security.py`, `database.py`, `uow`, `engine`), doc & findings reconciliation, comprehensive independent Gate 2 reviews. |

---

## 4. Architecture Decisions Summary

1. **`ADR-P10-01` (Migration `0006` + `0007`):** Controlled amendment of `0006` so stuck `0005` DBs upgrade atomically without losing rows, plus conditional idempotent forward `0007` reconciliation for DBs already stamped at `0006`. Disjoint `source_doc_id` namespaces eliminate attacker prefix spoofing.
2. **`ADR-P10-02` (Multi-Incident Overlap):** Keep `uq_incident_source_event` scoped per `incident_id` so a source event can participate in multiple legitimate incidents. Deterministic `idempotency_key` derives from sorted canonical event identities (plus deterministic rule ID when rule-specific; never LLM output, never random UUID, never deploy/policy version).
3. **`ADR-P10-03` (Recoverable Enrichment):** Minimal PostgreSQL-backed enrichment columns on `incidents` (`enrichment_status`, `enrichment_attempts`, `enrichment_next_retry_at`, `enrichment_owner`, `enrichment_lease_expires_at`, `enrichment_last_error`) — zero Redis/Celery/Kafka.
4. **`ADR-P10-04` (Immutable Reports):** `<REPORTS_DIR>/<incident_id>/v<N>.<ext>` immutable versioned files + `report_artifacts` table with atomic DB CAS publication pointer per `(incident_id, format)`.
5. **`ADR-P10-05` (Unicode PDF Font):** Use vendored/bundled open-license TrueType font with verified SHA-256 checksum inside `src/zylar/assets/fonts/` (fallback verified via `fpdf2` font loading + `pypdf`/text check).
6. **`ADR-P10-06` (SQLite Script):** Repair verification-before-commit & `status` preservation in `scripts/migrate_sqlite_to_postgres.py` rather than deleting unconfirmed legacy migration capability; mark legacy/unsupported-by-default in docs pending stakeholder confirmation.
7. **`ADR-P10-07` (`init-postgres.sh`):** Fail closed on unset/empty/whitespace `ZYLAR_ENVIRONMENT`, use `psql -X`, enforce ≥16-char distinct non-placeholder passwords in `staging`/`production`.

---

## 5. Unavailable Historical Evidence & Restrictions

- Original 38-finding audit (`ZYL-001`–`ZYL-038`) and `Pasted markdown (3/4/5).md` remain unavailable and are never fabricated.
- Phase 12 deferrals (`P12.04` Kibana, `P12.05` Playwright, `P12.06` full cross-store DR) and Phase 13 AI/ML qualification remain open programme-level gates.
- Production deployment remains **prohibited**.
