# Zylar Documentation Index

**Programme Status:** Phase 8 **CLOSED** (`12/12` approved 2026-12-20; `12/52` programme `23.1%`). Phase 9 authorized (in progress).  
**Production Qualification:** **NOT QUALIFIED** — see [remediation/production-readiness.md](remediation/production-readiness.md).

---

## 1. Repository Governance & Remediation Programme

| Document | Purpose | Status |
| :--- | :--- | :--- |
| [../AGENTS.md](../AGENTS.md) | Repository engineering rules, canonical identifiers, verification commands | Active (Phase 8 draft) |
| [remediation/audit-report.md](remediation/audit-report.md) | Consolidated static audit report, baseline snapshot, missing-source disclosures | Active (Phase 8 draft) |
| [remediation/findings-register.md](remediation/findings-register.md) | Canonical register (`ZYL-SUP-001`–`026`: 2C/18H/6M, child criteria, closure owners) + unverified `ZYL-001`–`038` allocations | Active (Phase 8 corrective) |
| [remediation/remediation-roadmap.md](remediation/remediation-roadmap.md) | Canonical Phase 8 + Phases 9–13 roadmap (52 WPs, deps, 10→14 gate map) | Active (Phase 8 corrective) |
| [remediation/progress-tracker.md](remediation/progress-tracker.md) | Work-package & finding tracker (`12/12` P8 `CLOSED`, `12/52` = `23.1%`; 26 `ZYL-SUP-*` `OPEN`) | Active (Phase 8 closed) |
| [remediation/production-readiness.md](remediation/production-readiness.md) | Evidence-based readiness status, 14 release gates, full root `README.md` (1–175) review | Active (Phase 8 corrective) |

## 2. Architecture & Security

| Document | Purpose | Status |
| :--- | :--- | :--- |
| [architecture/system-architecture.md](architecture/system-architecture.md) | Current implemented system architecture & verified contracts (incl. known defects) | Active (reconciled P8) |
| [architecture/target-state.md](architecture/target-state.md) | Target modular-monolith boundaries, transaction flow, decision authority | Active (target design) |
| [architecture/threat-model.md](architecture/threat-model.md) | Reconciled STRIDE threat model with unresolved threats | Active (reconciled P8) |
| [security-and-secrets-policy.md](security-and-secrets-policy.md) | Secrets hygiene, ES auth vs TLS boundary, PG role policy, rotation rules | Active (reconciled P8) |
| [architecture/phase-4-database-architecture.md](architecture/phase-4-database-architecture.md) | Prior Phase 4 DB architecture document | Historical (reconcile in P11.08) |

## 3. Engineering Standards

| Document | Purpose | Status |
| :--- | :--- | :--- |
| [engineering/requirements.md](engineering/requirements.md) | Functional requirements, correctness invariants, provisional NFRs | Active (Phase 8 draft) |
| [engineering/testing-strategy.md](engineering/testing-strategy.md) | Verification matrix, marker taxonomy, PG-vs-SQLite rules, CI targets | Active (Phase 8 draft) |
| [engineering/definition-of-done.md](engineering/definition-of-done.md) | 15-item completion checklist, finding lifecycle, Gate 1/2 & CodeRabbit policy | Active (Phase 8 draft) |

## 4. Architectural Decision Records (Preserved)

- [adr/README.md](adr/README.md) — ADR-001 through ADR-006 (preserved untouched in Phase 8; review/supersede as needed in Phase 11 `P11.08`).

## 5. Operational Runbooks (Reconciled; Commands `UNVERIFIED` Until Executed in P12.08)

| Runbook | Scope |
| :--- | :--- |
| [runbooks/database-migration-and-rollback.md](runbooks/database-migration-and-rollback.md) | Alembic migrations, actual revision IDs, backup prereq, rollback cautions |
| [runbooks/disaster-recovery-and-backup.md](runbooks/disaster-recovery-and-backup.md) | Multi-store recovery scope, safe isolated restore default, single-timestamp backups, PITR note |
| [runbooks/elasticsearch-outage-and-recovery.md](runbooks/elasticsearch-outage-and-recovery.md) | Controlled recovery decision tree, verified HTTPS, `zylar-logs`, fenced rewind |
| [runbooks/incident-investigation-runbook.md](runbooks/incident-investigation-runbook.md) | Triage thresholds, `incident_event_refs`, `audit_logs`, secret-safe auth, advisory containment |
| [runbooks/llm-degradation-and-deterministic-fallback.md](runbooks/llm-degradation-and-deterministic-fallback.md) | Actual Ollama env vars/timeout, absent circuit breaker & compose profile disclosure |
| [runbooks/secret-rotation-and-credential-hygiene.md](runbooks/secret-rotation-and-credential-hygiene.md) | Maintenance-window rotation (no unsupported zero-downtime claim), `ZYLAR_AUTH_SIGNING_KEY`, verified HTTPS |
| [runbooks/worker-failover-and-recovery.md](runbooks/worker-failover-and-recovery.md) | `lease_owner`/`lease_generation`, `StaleLeaseError`, compare-and-set manual eviction |

## 6. Historical Plans & Reports (Preserved)

- **Root historical plan:** [zylar-implementation-plan.md](zylar-implementation-plan.md) *(superseded by [remediation/remediation-roadmap.md](remediation/remediation-roadmap.md))*.
- **Plans (`docs/plans/`):** `phase-5-checkpointed-ingestion.md`, `phase-5-hardening-and-security.md`, `phase-6-detection-quality-and-observability.md`, `phase-7-secure-deployment-and-portfolio-readiness.md`.
- **Reports (`docs/reports/`):** `phase-1-implementation-report.md`, `phase-2-implementation-report.md`, `phase-3-implementation-report.md`, `phase-6-detection-evaluation.md`, `phase-6-detection-evaluation.json` *(synthetic evaluation — see `ZYL-SUP-022`)*.

## 7. Deliberately Deferred / Consolidated Docs

To avoid duplicate or empty files, the following are **not** created in Phase 8: `current-state.md` (covered by `architecture/system-architecture.md`), `coding-standards.md` (essential rules in `AGENTS.md` + `definition-of-done.md`), `docs/architecture/decisions/` (`docs/adr/` exists), `docs/operations/` (`docs/runbooks/` exists), `docs/security/security-requirements.md` (`docs/security-and-secrets-policy.md` exists), `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`. Root `README.md` is intentionally held untouched pending explicit authorization (see [remediation/production-readiness.md](remediation/production-readiness.md) §3).
