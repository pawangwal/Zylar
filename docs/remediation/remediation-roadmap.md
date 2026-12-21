# Zylar — Engineering Remediation & Production Readiness Roadmap

**Status:** Canonical programme roadmap (Phase 8 `CLOSED 12/12` on 2026-12-20; Phase 9 `OPEN` — qualification remediation `[WT]` awaiting hosted CI & exit approval; Phases 10–13 not authorized)  
**Structure:** Phase 8 (Documentation & Engineering Baseline) + 5 implementation phases (**52 work packages total**)  
**Target Architecture:** Modular monolith with independently deployed runtime processes — see [target-state.md](../architecture/target-state.md).

**Historical Phase 7 Status:** Historical `docs/plans/phase-7-secure-deployment-and-portfolio-readiness.md` shows 45 unchecked checklist items (0 checked) and no signed completion record; branch `phase-7.9-p0-operational-hardening` reflects continued work. Phase 7 is therefore recorded as **substantially implemented in part; formal acceptance unverified; production readiness negative** — not retroactively certified. Open defects are tracked in Phases 9–13.

**Namespace Note:** Historical review IDs (`P0-F01`–`P0-F07`, `P0-R01`–`P0-R44`) originated under the former Phase 0 naming and remain unchanged. `ZYL-001`–`038` and `ZYL-SUP-001`–`026` also remain unchanged.

---

## 1. Phase Overview & Preliminary Effort Estimates

> [!NOTE]
> Effort estimates are **preliminary planning estimates** for one experienced engineer with AI assistance — **not** committed dates or measured forecasts. Estimates carry high uncertainty while the original 38-finding audit is unavailable, runtime verification has not started, and existing dirty-tree application changes remain unreviewed.

| Phase | Primary Objective | Work Packages | Original Allocation *(unverified metadata; source audit unavailable)* | Preliminary Estimate | Proposed Branch *(deferred until post-P8 review)* |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **Phase 8** | Documentation & engineering baseline | **12** (`P8.01`–`P8.12`) | — (documentation only) | 2–4 days | `remediation/phase-8-documentation` |
| **Phase 9** | Security & functional correctness | **9** (`P9.01`–`P9.09`) | `ZYL-001`–`010`, `015`, `023`, `035` (13) | 8–14 days | `remediation/phase-9-security-correctness` |
| **Phase 10** | Reliability & data integrity | **8** (`P10.01`–`P10.08`) | `ZYL-011`–`013`, `016`, `020`, `024`, `037` (7) | 8–14 days | `remediation/phase-10-reliability-integrity` |
| **Phase 11** | Architecture & code quality | **8** (`P11.01`–`P11.08`) | `ZYL-017`, `021`, `022`, `025`, `028`–`030`, `033`, `036` (9) | 6–10 days | `remediation/phase-11-architecture-quality` |
| **Phase 12** | Performance & operational readiness | **8** (`P12.01`–`P12.08`) | `ZYL-026`, `027`, `032`, `034`, `038` (5) | 7–12 days | `remediation/phase-12-operational-readiness` |
| **Phase 13** | AI/ML & advanced capabilities | **7** (`P13.01`–`P13.07`) | `ZYL-014`, `018`, `019`, `031` (4) | 8–15 days | `remediation/phase-13-ai-ml` |
| **Total** | **Complete remediation programme** | **52** | **38 *(unverified allocation)*** | **39–69 days** *(47–83 days w/ 20% contingency)* | — |

---

## 2. Recommended Dependency Ordering

```mermaid
flowchart LR
    P8["Phase 8 Docs"] --> Git["Dirty-Tree Review & Disposition"]
    Git --> G1["Gate 1: Security + DB Design Review"]
    G1 --> P901["P9.01 Config/Secrets"]
    P901 --> P904["P9.04 PG Roles/Bootstrap"]
    P901 --> P902["P9.02 Container Startup"]
    P904 --> P902
    P904 --> P903["P9.03 Auth/RBAC"]
    P903 --> P905["P9.05 Dashboard"]
    P901 --> P906["P9.06 Domain + Concurrency Cap"]
    P906 --> P907["P9.07 Detection"]
    P906 --> P908["P9.08 LLM/Report Containment"]
    P902 --> P909["P9.09 CI & Regression Gate"]
    P905 --> P909
    P907 --> P909
    P908 --> P909
    P909 --> P10Pre["Min Backup/Restore Verified\n(before consequential P10 migrations)"]
    P10Pre --> P10["Phase 10 Reliability"]
    P10 --> P11["Phase 11 Architecture"]
    P11 --> P12["Phase 12 Operational Qualification"]
    P12 --> P13["Phase 13 AI/ML & Integrated Release Qualification"]
```

*Note:* Develop regression tests **alongside** each work package (`P9.01`–`P9.08`, `P10.01`–`P10.07`); `P9.09` and `P10.08` enforce consolidated CI/suite gates rather than postponing test creation to the end of a phase.

---

## 3. Work Package Dependency & Acceptance Matrix (All 52 Packages)

### Phase 8 — Documentation & Engineering Baseline (`P8.01`–`P8.12`, Docs Only)

| ID | Work Package | Prereqs | Primary Deliverable & Exit Criterion |
| :--- | :--- | :--- | :--- |
| `P8.01` | Repository baseline | None | Sanitized before/after baseline snapshot, branch/HEAD, staged index-entry SHA-256, file fingerprints |
| `P8.02` | Audit consolidation | `P8.01` | `audit-report.md` with static evidence & missing-source disclosures |
| `P8.03` | Findings register | `P8.02` | `findings-register.md`: 26 `ZYL-SUP-*`, independent severity/priority/blocking, child criteria, separate 38 unverified alloc |
| `P8.04` | Engineering roadmap | `P8.03` | `remediation-roadmap.md`: 52 WPs, explicit deps, closure ownership, 10→14 gate mapping |
| `P8.05` | Progress tracker | `P8.04` | `progress-tracker.md`: separated authored / verified / approved / closed states |
| `P8.06` | Repository instructions | `P8.01` | `AGENTS.md`: governance precedence, baseline-label discipline, ADR+human approval rule |
| `P8.07` | Architecture baseline | `P8.03` | `system-architecture.md` + `target-state.md`: consistent post-commit LLM, lease, artifact, ML contracts |
| `P8.08` | Threat model | `P8.03` | `threat-model.md`: STRIDE with granular Evidence Stage & trust boundaries 0–7 |
| `P8.09` | Requirements baseline | `P8.07` | `requirements.md`: FR traceability table, invariants, provisional NFRs + TBD metrics |
| `P8.10` | Testing strategy | `P8.09` | `testing-strategy.md`: matrix, markers, fail-closed collection, PG isolation, fault injection, artifact checks |
| `P8.11` | Definition of Done | `P8.10` | `definition-of-done.md`: separate doc 12-item checklist vs impl 15-item checklist |
| `P8.12` | Doc reconciliation | `P8.05`–`P8.11` | `docs/README.md`, `production-readiness.md` (full README review), `security-and-secrets-policy.md`, 7 safe runbooks |

### Phase 9 — Security & Functional Correctness (`P9.01`–`P9.09`)
*Gate 1 prerequisite: `security-review` + `database-review` + explicit human approval.*

| ID | Work Package | Prereqs | Primary Findings Owned / Supported | Acceptance Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `P9.01` | Config & secret management | P8 approved, Gate 1 | **Owns:** `ZYL-SUP-001`; supports `007`, `009-A` | `ZYLAR_AUTH_SIGNING_KEY` aligned; prod/staging fail fast; bind vs client URL separated |
| `P9.02` | Docker & Compose startup | `P9.01`, `P9.04` | **Owns:** `ZYL-SUP-002`, `003`, `004`, `024`, `025` | Fresh + existing-volume Compose boot passes; auth ES healthcheck; `/health/ready`, `/metrics`; shared report volume |
| `P9.03` | Auth, RBAC & identity | `P9.04` | **Owns:** `ZYL-SUP-010` (`010-A/B/C`) | Explicit JWT `require` claims, disablement policy, endpoint RBAC matrix, canonicalized throttle |
| `P9.04` | PG privileges & bootstrap | `P9.01` | **Owns:** `ZYL-SUP-005`, `009` (`009-A/B/C/D`) | Fresh-order PG grants verified; `psycopg.sql`; advisory-locked lowercase bootstrap; redacted errors |
| `P9.05` | Dashboard security & UX | `P9.01`, `P9.03` | **Owns:** `ZYL-SUP-006`, `007`, `008`, `026` (`026-A`) | No auto-login or bootstrap secret in UI; 401/expiry clear; `ZYLAR_API_URL` used; no raw errors / zero fallbacks |
| `P9.06` | API, domain & concurrency cap | `P9.01` | Supports `015-A`, **`016-A` (protective cap pulled into P9)** | `source`/`event_source` aligned; batch/boundary validation; `max_workflow_concurrency` enforced |
| `P9.07` | Deterministic detection | `P9.06` | **Owns:** `ZYL-SUP-014` (`014-A`) | Rule-specific positive/negative fixtures (port scan reject, brute force, spray, ransomware, dedup, unknown) pass |
| `P9.08` | LLM & report containment | `P9.06` | **Owns:** `ZYL-SUP-012` (P9 containment); supports `013-A` | Untrusted prompt bounds & typed schema; report ID allowlist, containment & symlink rejection |
| `P9.09` | Minimum CI, markers & isolation | `P9.02`–`P9.08` | Supports `005`, `023-A` | Disposable PG isolation, pytest markers & mandatory collection checks introduced **here**; fail-closed PG + container smoke |

### Phase 10 — Reliability & Data Integrity (`P10.01`–`P10.08`)
*Gate 1 prerequisite: `database-review` + **minimum verified backup/isolated restore (`ZYL-SUP-011-A/B/C` baseline)** before consequential schema/data migrations.*

| ID | Work Package | Prereqs | Primary Findings Owned / Supported | Acceptance Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `P10.01` | Transactional UoW integrity | P9 exit | — | Rollback injection across incident/refs/history/DLQ/audit/checkpoint leaves zero partial commits |
| `P10.02` | Durable identity & idempotency | `P10.01` | **Owns:** `ZYL-SUP-015`, `017` (`015-B`, `017-A/B`) | Single canonical hash; LLM-independent key; concurrent PG replay returns authoritative ID |
| `P10.03` | Leases, fencing & concurrency | `P10.01` | — | Real concurrent multi-connection PG tests verify `target-state.md` §4.1 contract |
| `P10.04` | Ingestion, late events & DLQ | `P10.02`, `P10.03` | — | Stable equal-timestamp pagination, late-event & poison-batch policy verified |
| `P10.05` | Timeouts, breaker & post-commit LLM | `P10.01`, `P10.03` | **Owns:** `ZYL-SUP-018` *(unsupported link to original `ZYL-019` removed)* | Dedicated LLM deadline, circuit breaker, concurrency maturity, post-commit enrichment design verified |
| `P10.06` | Report durability & recovery | `P10.02`, `P9.08` | **Owns:** `ZYL-SUP-013` (`013-B/C`); supports `017-B`, `025` | Atomic temp publish, `PENDING/AVAILABLE/FAILED` metadata, Unicode PDF, crash regeneration |
| `P10.07` | Migrations & min safe backup | Min backup (`011-A/B/C`) | **Owns:** `ZYL-SUP-019` | Verify before commit (or retire SQLite script via ADR + approval); constraints & backup/restore verified |
| `P10.08` | Reliability test suite & drills | `P10.01`–`P10.07` | — | Subprocess crash-kill, fault-injection matrix & disposable PG isolation suite green |

### Phase 11 — Architecture & Code Quality (`P11.01`–`P11.08`)

| ID | Work Package | Prereqs | Primary Findings Owned / Supported | Acceptance Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `P11.01` | Package & import boundaries | P10 exit | Supports `ZYL-SUP-002` | Canonical wheel installs & runs outside repo CWD; zero circular imports or import-time connections |
| `P11.02` | Workflow orchestration | `P11.01` | **Owns:** `ZYL-SUP-016` (`016-B`) | Single-pass normalize/detect; reusable compiled graph; benign short-circuit |
| `P11.03` | Typed workflow/domain contracts | `P11.01` | Supports `ZYL-SUP-015-B` | `AgentState`, risk breakdown, attack enum, UTC timestamps, report schema, truncation metadata |
| `P11.04` | DI & resource lifecycle | `P11.02` | Supports `ZYL-SUP-026-B` | Explicit lifecycle ownership for PG, ES, Ollama, HTTP client, settings |
| `P11.05` | Detection & risk consolidation | `P11.03` | Supports `ZYL-SUP-014-B` | Unified rule + fallback contract; zero fabricated missing inputs |
| `P11.06` | Test suite consolidation | `P9.09`, `P10.08` | — | Legacy root tests consolidated; duplicate/tautological mocks pruned; markers enforced |
| `P11.07` | Code quality & dead code | `P11.01`–`P11.06` | — | Unused code removed; broad catches replaced; structured sanitized logs; expanded mypy/ruff |
| `P11.08` | Docs & ADR reconciliation | `P11.01`–`P11.07` | — | ADRs updated/superseded; `phase-4-database-architecture.md` reconciled or archived |

### Phase 12 — Performance & Operational Readiness (`P12.01`–`P12.08`)
*Establishes **Operational Qualification** for deterministic SOC functionality (distinct from Phase 13 integrated release qualification). Gate 1/2: `security-review` + `production-readiness` review.*

| ID | Work Package | Prereqs | Primary Findings Owned / Supported | Acceptance Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `P12.01` | Performance & workload baseline | P11 exit, approved NFRs | — | Reproducible benchmarks (full env metadata per `requirements.md` §4) |
| `P12.02` | Algorithm & query optimization | `P12.01` | Supports `013-D`, `026-B` | Query-plan-backed indexes; bounded `/api/reports` & `/api/logs/recent`; sliding-window efficiency |
| `P12.03` | Container & infra hardening | `P9.02`, P11 exit | — | Runtime UID 10001 verified, digest-pinned images, dropped caps, RO rootfs where compatible, TLS, limits, least-priv ES user |
| `P12.04` | Observability & diagnostics | `P12.01` | Supports `003-B` | Bounded-cardinality metrics for lag, lease conflicts, DLQ, tx failures, LLM fallback, report failures |
| `P12.05` | Full CI/CD release pipeline | `P9.09`, `P12.03` | **Owns:** `ZYL-SUP-023` (`023-B`) | 6-stage pipeline: static, security scans, unit/API, fail-closed PG + collection check, built wheel/image smoke, release; coverage ratchet toward 80% |
| `P12.06` | Full cross-store DR qualification | `P10.07`, `P12.03` | **Owns:** `ZYL-SUP-011` (`011-A/B/C`) | PG + ES + artifacts + config + secret restore drill measured against provisional/approved RPO & RTO |
| `P12.07` | Deployment, upgrade & rollback | `P12.03`, `P12.06` | — | Fresh, existing-volume, controlled replacement, upgrade, secret rotation & rollback tested |
| `P12.08` | Operational runbook execution | `P12.06`, `P12.07` | — | All 7 runbooks executed on disposable infra; verified commands & evidence attached |

### Phase 13 — AI/ML & Advanced Capabilities (`P13.01`–`P13.07`)
*Establishes **Integrated Release Qualification** by revalidating applicable Phases 9–12 gates with the intended AI/ML configuration enabled.*

| ID | Work Package | Prereqs | Primary Findings Owned / Supported | Acceptance Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `P13.01` | Evaluation dataset redesign | P12 exit | — | Benign, hard negatives, boundaries, mixed, dupes, malformed, slow, spray, unseen, prompt-injection; strict splits; synthetic labeled |
| `P13.02` | Risk scoring calibration | `P13.01` | **Owns:** `ZYL-SUP-022` | Versioned policy reviewed against hard negatives; impact vs confidence separated; explainability persisted |
| `P13.03` | Anomaly detection lifecycle | `P13.01` | **Owns:** `ZYL-SUP-021` | Separate train/inference, versioned artifacts, drift monitor, proven lift over rules — else kept disabled/experimental |
| `P13.04` | LLM enrichment maturity | `P13.01`, `P10.05` | Supports `012`, `018` | Versioned prompts, pinned model, minimized inputs, evidence-vs-inference label, injection/hallucination eval |
| `P13.05` | Detection eval & quality gates | `P13.01`–`P13.04` | Supports `014-C` | Per-class P/R/F1/FPR/FNR, confusion matrix, severity dist, latency, ML lift, schema compliance, fallback rate |
| `P13.06` | Simulator & eval tooling | `P13.01` | **Owns:** `ZYL-SUP-020` | Lazy client, explicit ES errors, seeded canonical scenarios, calls real production engines |
| `P13.07` | Final integrated qualification | `P13.01`–`P13.06` | — | All applicable P9–P12 gates revalidated with intended AI/ML config enabled |

---

## 4. Mapping 10-Gate Review Skill to Canonical 14 Release Gates (`P0-R18`)

The workspace `production-readiness` audit uses 10 standardized engineering gates. It maps to Zylar's 14 release gates in [production-readiness.md](production-readiness.md) §2 without dropping any requirement:

| 10-Gate Audit Category | Maps to Canonical 14 Release Gates |
| :--- | :--- |
| 1. Scope & Architecture | Gate 3 (Deployment), Gate 11 (Documentation) |
| 2. Build & Packaging | Gate 3 (Deployment), Gate 10 (CI/CD) |
| 3. Configuration & Secrets | Gate 1 (Security), Gate 3 (Deployment) |
| 4. Security & Auth/RBAC | Gate 1 (Security), Gate 2 (Authentication) |
| 5. Data & Migrations | Gate 4 (Database), Gate 5 (Ingestion) |
| 6. Reliability & Concurrency | Gate 5 (Ingestion), Gate 6 (Detection) |
| 7. Performance & Capacity | Gate 7 (Performance) |
| 8. Observability & Alerts | Gate 8 (Observability) |
| 9. Backup, DR & Rollback | Gate 9 (Recovery), Gate 11 (Documentation) |
| 10. Tests, CI & Sign-Off | Gate 10 (CI/CD), Gate 12 (AI/ML), Gate 13 (Review), Gate 14 (Release Approval) |

---

## 5. Cross-Phase Split Matrix, Complete Old-to-New Mapping & Non-Goals

- **Cross-phase splits:** Packaging (`P9.02`→`P11.01`), container security (`P9.02`→`P12.03`), PG privileges (`P9.04`→`P12.06`/`P12.07`), backup safety (`P10.07` min→`P12.06` full), concurrency cap (`P9.06`→`P10.05`→`P11.02`), prompt injection (`P9.08`→`P13.04`), LLM timeouts (`P10.05`→`P13.04`), idempotency (`P10.02`→`P11.03`), detection (`P9.07`→`P11.05`→`P13.05`), risk (`P9.05`→`P13.02`), reports (`P9.08`→`P10.06`→`P12.02`), test infra (`P9.09`→`P10.08`→`P11.06`), CI/CD (`P9.09`→`P12.05`).
- **Explicit non-goals (require validated requirement + ADR + explicit human approval to override):** Microservices, Kubernetes, Kafka/RabbitMQ, Redis, Celery, vector DB, RAG, multi-agent framework replacement, autonomous remediation / firewall mutation, self-modifying code, online retraining, full dashboard rewrite, multi-tenancy, multi-region.

### Complete Work-Package Traceability Map (Former Phases 0–5 → Phases 8–13; 52/52)

| Phase Mapping | Old ID | New ID |
| :--- | :--- | :--- |
| Former Phase 0 → **Phase 8** *(12)* | `P0.01`, `P0.02`, `P0.03`, `P0.04`, `P0.05`, `P0.06`, `P0.07`, `P0.08`, `P0.09`, `P0.10`, `P0.11`, `P0.12` | `P8.01`, `P8.02`, `P8.03`, `P8.04`, `P8.05`, `P8.06`, `P8.07`, `P8.08`, `P8.09`, `P8.10`, `P8.11`, `P8.12` |
| Former Phase 1 → **Phase 9** *(9)* | `P1.01`, `P1.02`, `P1.03`, `P1.04`, `P1.05`, `P1.06`, `P1.07`, `P1.08`, `P1.09` | `P9.01`, `P9.02`, `P9.03`, `P9.04`, `P9.05`, `P9.06`, `P9.07`, `P9.08`, `P9.09` |
| Former Phase 2 → **Phase 10** *(8)* | `P2.01`, `P2.02`, `P2.03`, `P2.04`, `P2.05`, `P2.06`, `P2.07`, `P2.08` | `P10.01`, `P10.02`, `P10.03`, `P10.04`, `P10.05`, `P10.06`, `P10.07`, `P10.08` |
| Former Phase 3 → **Phase 11** *(8)* | `P3.01`, `P3.02`, `P3.03`, `P3.04`, `P3.05`, `P3.06`, `P3.07`, `P3.08` | `P11.01`, `P11.02`, `P11.03`, `P11.04`, `P11.05`, `P11.06`, `P11.07`, `P11.08` |
| Former Phase 4 → **Phase 12** *(8)* | `P4.01`, `P4.02`, `P4.03`, `P4.04`, `P4.05`, `P4.06`, `P4.07`, `P4.08` | `P12.01`, `P12.02`, `P12.03`, `P12.04`, `P12.05`, `P12.06`, `P12.07`, `P12.08` |
| Former Phase 5 → **Phase 13** *(7)* | `P5.01`, `P5.02`, `P5.03`, `P5.04`, `P5.05`, `P5.06`, `P5.07` | `P13.01`, `P13.02`, `P13.03`, `P13.04`, `P13.05`, `P13.06`, `P13.07` |

*(No work packages were added, removed, or reordered — exact 1:1 rename of 52 work packages.)*
