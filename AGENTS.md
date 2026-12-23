# Zylar — Agent & Engineering Instructions

This file defines repository-level engineering rules for AI coding agents and human contributors working on **Zylar**.

## 1. Instruction Precedence & Gate Enforcement

1. **Precedence:** Platform/tool security rules and global engineering governance > explicit authorized human instructions *(which remain subject to security and tool constraints)* > `AGENTS.md` > repository docs.
2. **Stop conditions:** Stop immediately when required human approval, Gate 1/Gate 2 reviews, or mandatory prerequisites are missing or failed.
3. **Canonical programme documents:**
   - Roadmap: [docs/remediation/remediation-roadmap.md](docs/remediation/remediation-roadmap.md) (**Phase 8–13** continuous numbering, formerly Phase 0–5; 52 work packages)
   - Findings register: [docs/remediation/findings-register.md](docs/remediation/findings-register.md)
   - Progress tracker: [docs/remediation/progress-tracker.md](docs/remediation/progress-tracker.md)
   - Readiness assessment: [docs/remediation/production-readiness.md](docs/remediation/production-readiness.md) (**Not qualified**)
   - Target contracts: [docs/architecture/target-state.md](docs/architecture/target-state.md)
   - **Numbering rule:** Preserve immutable historical Phase 1–7 plans (`docs/plans/`), reports (`docs/reports/`), and ADRs (`docs/adr/`) unchanged — do **not** extend legacy Phase 7.x numbering. All new remediation work uses the authorized continuous programme numbering **Phases 8–13** (`P8.01`–`P13.07`). Historical review IDs (`P0-F*`, `P0-R*`) and finding IDs (`ZYL-*`, `ZYL-SUP-*`) remain stable.

## 2. Architectural Invariants & Scope Control

- Retain Zylar as a **modular monolith with independently deployed runtime processes** (`api`, `worker`, `dashboard`, one-shot `migration`, one-shot `bootstrap-admin`, PostgreSQL 16, Elasticsearch 8, optional Ollama). Follow logical layer and transaction contracts in [docs/architecture/target-state.md](docs/architecture/target-state.md) — do not duplicate evolving contract details here.
- **Authoritative boundaries:** PostgreSQL owns durable transactional state; Elasticsearch owns searchable raw security logs; Dashboard calls FastAPI only; Ollama is optional, post-commit (target), advisory-only enrichment with zero authority over identity, auth, deterministic detection, durable state, or automatic execution.
- **Explicit non-goals:** microservices, Kubernetes, Kafka/RabbitMQ, Redis, Celery, vector DBs, RAG platforms, multi-agent framework replacement, autonomous remediation/firewall mutation, self-modifying code, online model retraining, full dashboard rewrite, multi-tenancy, multi-region.
- **Scope-expansion rule:** Introducing any excluded technology or major new dependency requires **(1) a validated requirement, (2) an approved ADR, AND (3) explicit human approval**. Justify every new runtime/dev dependency before adding it.
- **High-risk scope management:** Produce a scoped change plan and obtain Gate 1 approval (`security-review` and/or `database-review` as applicable) before editing auth, secrets, RBAC, DB roles, migrations, Compose/deployment, or destructive scripts.

## 3. Repository Boundaries, Secrets & Working-Tree Safety

- **Secrets:** Never read, print, copy, commit, or expose `.env`, private keys, tokens, or credentials in logs, CLI arguments, diffs, or generated reports. Use `.env.example`, `src/zylar/core/settings.py`, and protected credential files (`PGPASSFILE` / secret manager injection).
- **Working-tree protection:** Never run `git stash`, `git reset`, `git clean`, destructive checkout/restore, or unapproved branches/commits/pushes. Capture and compare a **before/after baseline** (branch, HEAD, staged index entries, file fingerprints) around multi-file edits.
- **Preserve historical evidence:** Do not rewrite or delete `docs/adr/`, `docs/plans/`, or `docs/reports/`.

## 4. Engineering Discipline & Baseline Observations

- **Verify against live source, never docs alone:** Always check live code before editing or documenting. Values below are **baseline observations at `phase-7.9-p0-operational-hardening` @ `7dc5102`** (they may evolve during remediation — confirm in source before use):
  - API probes/metrics: `/health/live`, `/health/ready`, `/metrics`; worker internal port: `:9102/{metrics,healthz,livez}`.
  - Auth signing key env var: `ZYLAR_AUTH_SIGNING_KEY` (not `ZYLAR_JWT_SECRET`).
  - Elasticsearch default index: `zylar-logs`.
  - Alembic revisions at baseline: `0001_initial_schema` through `0004_identity_and_heartbeats`.
  - Checkpoint statuses: `IDLE`, `PROCESSING`, `RETRYING`, `FAILED` (no `PENDING`); lease columns: `lease_owner`, `lease_generation`, `lease_expires_at`.
  - Roles: `'admin'`, `'analyst'`, `'viewer'` (lowercase); `incidents.id` & `users.id` are `UUID` (no integer sequences); `audit_logs` uses `timestamp` (not `created_at`) with `NOT NULL` `actor`, `action`, `correlation_id`.
  - Packaging note: `pyproject.toml` wheels `src/zylar` only while runtime code also lives in `api/`, `agents/`, `orchestrator/`, `dashboard/`, `log_generator/`, `scripts/` (consolidation tracked in `P11.01`).
- **Failure handling & timeouts:** Enforce explicit bounded timeouts on external I/O, never swallow exceptions silently, and propagate sanitized actionable errors.
- **Database safety:** Never run tests or destructive commands against shared operational databases (`zylar_db`). Use disposable isolated databases. Keep multi-step mutations atomic and fenced by `(lease_owner, lease_generation)`.

## 5. Testing & Evidence Discipline

- Run relevant tests alongside every implementation package (not only at the end of a phase). Use real PostgreSQL for locking, privilege, migration, and concurrency invariants.
- **Exact reporting:** Record exact commands executed, exit codes, passed/failed/skipped counts, skip reasons, commit SHA, and working-tree provenance (`[WT]` vs `[HEAD]`). Distinguish `Source-confirmed`, `Runtime-confirmed`, `Probable`, and `Unverified`. Never claim unexecuted or skipped checks passed.
- **Baseline verification commands (run only when authorized for the active phase):**
  - `ruff check src/zylar api dashboard agents scripts tests alembic/versions/0005_user_lc_and_source_len.py alembic/versions/0006_dead_letter_doc_key.py` *(matches current CI scope in `.github/workflows/ci.yml`)*
  - `mypy src/zylar` *(current CI scope)*
  - `alembic history` *(read-only)* / `alembic current` *(reachable DB)* / `alembic upgrade head` *(state-mutating; authorized disposable/target DB only)*
  - `pytest` *(PG tests currently skip if unreachable — fix fail-closed in P9.09)*
  - `python -m pip wheel --no-deps --wheel-dir dist .` *(verify installed artifact outside repo CWD)*

## 6. Definition of Done

Follow [docs/engineering/definition-of-done.md](docs/engineering/definition-of-done.md), which separates **Phase 8 documentation completion (12-item checklist)** from **implementation completion (15-item checklist)** and distinguishes `IMPLEMENTED`, `VERIFIED`, `APPROVED`, and `CLOSED`.
