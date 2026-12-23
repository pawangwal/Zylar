# Zylar — Remediation Progress Tracker

**Baseline:** `phase-7.9-p0-operational-hardening` @ `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5` (preserved) | **Qualified Implementation SHA:** `209499c1ee805e1c5698da97ba079842499c7c84` (`phase-9-ci-qualification`)  
**Last Updated:** 2026-12-22 (**Phase 8 CLOSED; Phase 9 `VERIFIED — AWAITING FINAL APPROVAL` (`9/9` Phase 9 WPs verified: `209499c` hosted CI `51046265395` + Phase 9 Final Exit Review `[WT]` corrections for `R9-01`–`R9-04` and `R9-10`–`R9-12` verified locally on Python 3.13.17 / PG 16.8 / ES 8.17.2; `0/9 CLOSED` pending commit/push approval & human exit approval); Phases 10–13 not started; two Phase 12 deferrals retained conditionally**)

> [!IMPORTANT]
> Separate states are tracked explicitly: **Authored/Implemented** ≠ **Technically Verified** ≠ **Human Approved** ≠ **Closed** (`definition-of-done.md` §1). Phase 9 is **Verified — Awaiting Final Approval** (`0/9 CLOSED` until human sign-off). All **11** purely-Phase-9 `ZYL-SUP-*` parent findings are `VERIFIED` (or `DEFERRED` for `024`), **4** multi-child parents remain `OPEN` with their Phase 9 children verified (`013-A`, `014-A`, `015-A`, `016-A`, `023-A`, `026-A`), and **10** Phase 10–13 parent findings remain `OPEN`.

---

## 1. Master Summary

| Metric | Count | Status Note |
| :--- | :---: | :--- |
| **Historical Phase 7 status** | **Unverified** | Implemented in part/substantially; `phase-7-secure-deployment-and-portfolio-readiness.md` has 45 unchecked tasks (0 checked). Not retroactively certified; open defects tracked in Phases 9–13. |
| **Phase 8 docs authored (`IMPLEMENTED`)** | **12 / 12** | Formerly Phase 0; includes Findings A–D corrections + Phase 8–13 continuous numbering migration |
| **Phase 8 structural & pattern checks** | **12 / 12** | Automated structural checks + selected hazard-pattern scans passed (*does **not** establish operational safety or runtime correctness*) |
| **Phase 8 independent semantic review** | **ACCEPTED** | Final Phase 8 acceptance review accepted Findings A–D corrections and Phase 8–13 renumbering (with `statement_timeout` vs whole-tx deadline noted for `P10.03`) |
| **Phase 8 human approved & closed** | **12 / 12 (`CLOSED`)** | Explicit human exit approval recorded 2026-12-20 |
| **Phase 9 work packages (`VERIFIED`)** | **8 / 9 (`VERIFIED`), 1 / 9 (`PENDING RE-VERIFICATION`)** | Core packages qualified across `209499c` (hosted CI `51046265395`), `6162d42` (`51081808622`), and `12a5f71` (`51311094464`); **`P9.09` remains pending post-fix CI re-verification** after CodeRabbit remediation fixes; **`0/9 CLOSED`** pending final human approval; `P12.04` Kibana & `P12.05` Playwright explicitly deferred |
| **Phase 10–13 work packages (`OPEN`)** | **31 / 31** | Not started / not authorized (`P10`–`P13`) |
| **Overall closed work packages (`CLOSED`)** | **12 / 52 (23.1%)** | Phase 8 closed (`12/12`); Phase 9 (`9/9 VERIFIED`, `0/9 CLOSED`); Phases 10–13 (`0/31`) |
| **Original finding allocations (`ZYL-001`–`038`)** | **38 *(unverified metadata)*** | Source audit unavailable — not verified defects |
| **Confirmed supplementary findings (`ZYL-SUP-*`)** | **14 OPEN / 1 DEFERRED / 11 VERIFIED / 0 CLOSED** | **11** Phase-9-owned findings (`001`, `002`, `004`–`010`, `012`, `025`) `VERIFIED` awaiting approval; `024` `DEFERRED` (`P12.04`); **14** `OPEN` (`003`, `013`–`016`, `023`, `026` with Phase 9 child criteria verified + `011`, `017`–`022` Phases 10–13). Plus `ZYL-P9-001`–`005` (`VERIFIED`). |
| **Production qualification** | **Not qualified** | See [production-readiness.md](production-readiness.md) (Phase 9 functional baseline verified; Phases 10–13 release gates remain open) |
| **CodeRabbit review** | **`COMPLETED — FINDINGS REMEDIATED (#19 OPEN)`** | Initial PR #1 review of `12a5f71` returned 28 threads (6 Major, 22 Minor). 27/28 remediated in post-review commit; **Finding #19 (`dead_letter_events` duplicate malformed `event_id`) remains OPEN — proposed for Phase 10 (`P10.04`), NOT approved as a merge exception.** |
| **Gate 1 governance record** | **Owner-approved retrospective governance exception** | Pre-implementation Gate 1 `security-review` / `database-review` / scoped plan approval **did NOT occur** prior to historical Phase 9 implementation. Owner granted a **retrospective governance exception** with compensating independent security/DB/scope reviews completed on `6162d42`, `12a5f71`, and this CodeRabbit remediation cycle. |
| **Branch protection (`main`)** | **`GAP — NOT CONFIGURED`** | `GET /repos/pawangwal/Zylar/branches/main/protection` returned `404` and `/rulesets` returned `[]`. Absence of GitHub enforcement must not be treated as satisfying required-review policy; configure protection rules separately. |

---

## 2. Work Package Tracker

### Phase 8 — Documentation & Engineering Baseline (`12/12 CLOSED — approved 2026-12-20`)

| ID | Work Package | Deliverable | State | Notes / Authorized Exclusions |
| :--- | :--- | :--- | :---: | :--- |
| `P8.01` | Repository baseline | Sanitized evidence bundle | `CLOSED` | Before/after branch, HEAD, index-entry SHA-256, 20 pre-existing + 36 source + 21 doc fingerprints; approved 2026-12-20 |
| `P8.02` | Audit consolidation | [audit-report.md](audit-report.md) | `CLOSED` | Static evidence; missing sources disclosed; approved 2026-12-20 |
| `P8.03` | Findings register | [findings-register.md](findings-register.md) | `CLOSED` | 26 `ZYL-SUP-*` (2C/18H/6M), independent attrs, 33 child criteria, 38 unverified alloc; approved 2026-12-20 |
| `P8.04` | Engineering roadmap | [remediation-roadmap.md](remediation-roadmap.md) | `CLOSED` | 52 WPs, explicit deps, closure ownership, 10→14 gate map, Phase 8–13 map; approved 2026-12-20 |
| `P8.05` | Progress tracker | [progress-tracker.md](progress-tracker.md) | `CLOSED` | Distinguishes structural, pattern-scan, semantic review, runtime, and approval tiers (`P0-F07`); approved 2026-12-20 |
| `P8.06` | Repository instructions | [AGENTS.md](../../AGENTS.md) | `CLOSED` | Precedence, baseline labels, ADR+human approval rule, historical vs Phase 8–13 rule; approved 2026-12-20 |
| `P8.07` | Architecture baseline | [system-architecture.md](../architecture/system-architecture.md), [target-state.md](../architecture/target-state.md) | `CLOSED` | Post-commit LLM; `P0-F01`/B lease predicate; `P0-F02`/C `clock_timestamp()` + headroom; `P0-F06`/D artifact invariants; approved 2026-12-20 |
| `P8.08` | Threat model | [threat-model.md](../architecture/threat-model.md) | `CLOSED` | Granular Evidence Stage; zones 0–7; approved 2026-12-20 |
| `P8.09` | Requirements baseline | [requirements.md](../engineering/requirements.md) | `CLOSED` | `FR-01`–`FR-16` traceability + provisional NFRs + TBD metrics; approved 2026-12-20 |
| `P8.10` | Testing strategy | [testing-strategy.md](../engineering/testing-strategy.md) | `CLOSED` | Collection check, PG isolation, lock-wait-until-expiry & artifact concurrency tests, RBAC matrix, fault injection; approved 2026-12-20 |
| `P8.11` | Definition of Done | [definition-of-done.md](../engineering/definition-of-done.md) | `CLOSED` | 12-item doc checklist (tier-separated) + 15-item impl checklist + exclusion rules; approved 2026-12-20 |
| `P8.12` | Doc reconciliation | [docs/README.md](../README.md), [production-readiness.md](production-readiness.md), [security-and-secrets-policy.md](../security-and-secrets-policy.md), 7 runbooks | `CLOSED` | All 7 runbooks hardened (incl. Finding A `DRILL_ID`); root `README.md` untouched (authorized exclusion); runbooks `UNVERIFIED` until `P12.08`; approved 2026-12-20 |

### Phase 9 — Security & Functional Correctness (`9/9 VERIFIED — AWAITING FINAL APPROVAL`, `0/9 CLOSED`; implementation SHA `209499c1ee805e1c5698da97ba079842499c7c84`)

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence (`209499c` Hosted CI `51046265395` + Local `zylar_p9_recovery`) |
| :--- | :--- | :--- | :---: | :--- |
| `P9.01` | Config & secret management + Py 3.13 runtime | **Owns:** `001`; supports `007`, `009-A` | `VERIFIED` | `Settings.validate_production_secrets()` drops requirement for `bootstrap_admin_password` in `staging`/`production` (bootstrap decoupled to `scripts/bootstrap_admin.py`); `ZYLAR_AUTH_SIGNING_KEY` enforced; `ZYLAR_DISABLE_ENV_FILE=1` & `ZYLAR_REPORTS_DIR`; `uv lock --check` (0) & `pip check` (0) on Python `3.13` locally + hosted CI `quality` (`51046265395`). |
| `P9.02` | Docker & Compose startup + Py 3.13 images | **Owns:** `002`, `003`, `004`, `024`, `025`; `ZYL-P9-001` | `VERIFIED` | `.dockerignore` excludes `*.zip`; clean worktree builds at `209499c` (`api` `3611c68d62d9`, `worker` `42fffe7f4680`, `dashboard` `0cd1607b16f6`) passed Python `3.13.18`, `pip check`, package imports (`zylar.ingestion.elasticsearch_index`, `log_generator.simulate_attacks`); hosted `container-smoke` (`51046265395`) passed end-to-end; local `zylar_p9_recovery` rebuilt with `init-elasticsearch --verify-only` preserving `pg`/`es`/`reports` volumes and verified `/health/ready`, `/metrics`, `:9102/{healthz,livez,metrics}`, `/_stcore/health`; **Kibana monitoring profile remains `NOT EXECUTED — APPROVED DEFERRAL TO PHASE 12` (`P12.04`)**. |
| `P9.03` | Auth, RBAC & identity | **Owns:** `010` | `VERIFIED` | Required JWT claims (`exp`, `iat`, `sub`, `iss`, `aud`), DB-backed immediate disablement & role verification (`503` on store error), canonical throttler; `tests/api/test_auth_rbac.py` passed in CI `643/643` + local live recovery runtime verified anonymous (`401`), invalid/expired/malformed JWT (`401`), disabled-user token/login (`401`), canonical login (`200`), viewer/analyst/admin RBAC (`viewer` `POST /api/workflow/run` → `403`). |
| `P9.04` | PG privileges & bootstrap | **Owns:** `005`, `009` | `VERIFIED ([WT])` | Isolated ephemeral PG 16 role-privilege & migration tests (`4/4` passed CI + local on `209499c`); `0004→0005` upgrade verified in CI `container-smoke` (`chk_users_username_lowercase` sqlstate `23514`); `bootstrap_admin.py` `--expected-user zylar_migration --require-non-superuser` & `setup_postgres_roles.py --grants-only` passed on local `zylar_p9_recovery` recovery; live `zylar_app` confirmed denied `INSERT` on `users` and `SELECT` on `alembic_version`. `[WT]` adds case-normalized `ZYLAR_ENVIRONMENT` allowlist in `scripts/sql/init-postgres.sh`, savepoint isolation in `UserRepository.create_user()`, and populated-row `0005` PG migration test in `test_postgres_migrations.py` (awaiting PG CI execution). |
| `P9.05` | Dashboard security & UX | **Owns:** `006`, `007`, `008`, `026` (`026-A`) | `VERIFIED (CONDITIONAL)` | Auto-login & bootstrap creds removed (`tests/unit/test_dashboard.py` passed incl. `test_dashboard_source_has_no_bootstrap_secret_or_auto_login`, `test_dashboard_session_validity_and_clear`, `test_sanitize_markdown_and_missing_risk_category`); live `zylar-p9-rec-dashboard` healthy (`/_stcore/health` 200) on `209499c` image using `ZYLAR_API_URL`; **Playwright/browser visual verification remains `NOT EXECUTED — APPROVED DEFERRAL TO PHASE 12` (`P12.05`) and remains a mandatory production release blocker**. |
| `P9.06` | API, domain & concurrency cap | Supports `015-A`, `016-A`; `ZYL-P9-003` | `VERIFIED ([WT])` | `threading.BoundedSemaphore` (`429`), `200` on missing ES index (`test_logs_recent.py`), sanitized `IdempotencyConflictError` → `HTTP 409` (`detail="The workflow conflicts with an existing request."`) verified in `test_api_workflow_conflict.py` & live `/api/workflow/run` (`409` with `correlation_id=req-fe67182f9d7d`), `422` input scrubbing verified live, live `/api/logs/recent`, `/api/threat-graph`, `/api/reports`, `/api/offenders`, `/api/ingestion/status` `200`. `[WT]` sanitizes `scheduler.last_error` in `/api/ingestion/status` (`test_ingestion_status_masks_scheduler_last_error`). |
| `P9.07` | Deterministic detection | **Owns:** `014` (`014-A`) | `VERIFIED` | `RULES_VERSION=2026.12.1`; unit/regression tests passed (`643/643` CI); live worker ingested 5-event synthetic `p9-rt-209499c-bf-000..004` batch -> persisted `Brute Force` incident `ZYLAR-INC-434536E1` (`risk_score=50`, `Medium`, `5` refs) & report files. |
| `P9.08` | LLM & report containment | **Owns:** `012`; supports `013-A` | `VERIFIED ([WT])` | Prompt `<untrusted_telemetry>` bounds, strict Pydantic schema + deterministic Ollama fallback in `classifier_agent.py`, `mitigation_agent.py`, and `[WT]` `threat_agent.py` (`test_threat_agent.py`), `ZYLAR_REPORTS_DIR`, incident ID allowlist & symlink rejection verified (`test_report_agent.py` note: 1 Windows OS symlink creation skip locally, executed & passed `0`-skip on Linux hosted CI `667/667`), cross-container report visibility verified live (`5` JSON+PDF report pairs in `/app/reports` served via `/api/reports`). |
| `P9.09` | Minimum CI, markers & Py 3.13 lock/gate | Supports `005`, `023-A`; `ZYL-P9-002`, `ZYL-P9-004`, `ZYL-P9-005` | `IN_PROGRESS (PENDING CI)` | Hosted CI run `51081808622` (`6162d421`) and `51311094464` (`12a5f71`) passed `quality` and `container-smoke`. Subsequent CodeRabbit remediation fixes (27/28 threads) require full hosted CI (`quality`, `container-smoke`), CodeQL, and CodeRabbit re-verification on the new PR head before returning `P9.09` to `VERIFIED`. Cross-batch `ON CONFLICT (stream_id, event_id) DO NOTHING` DLQ deduplication and null-`event_id` `_last` tie-breaker limitations remain **OPEN** (see §7 below — **NOT approved as a merge exception**). |

### Phase 10 — Reliability & Data Integrity (0/8)

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `P10.01` | Transactional UoW integrity | — | `OPEN` | Not started *(tracks `UnitOfWork.__exit__()` explicit `rollback()` vs clean-exit commit guard and `users`/`workers` reference cleanup)* |
| `P10.02` | Durable identity & idempotency | **Owns:** `015`, `017` | `OPEN` | Not started |
| `P10.03` | Leases, fencing & concurrency | — | `OPEN` | Not started |
| `P10.04` | Ingestion, late events & DLQ | — | `OPEN` | Not started |
| `P10.05` | Timeouts, breaker & post-commit LLM | **Owns:** `018` | `OPEN` | Not started |
| `P10.06` | Report durability & recovery | **Owns:** `013`; supports `017-B`, `025` | `OPEN` | Not started |
| `P10.07` | Migrations & min safe backup | **Owns:** `019`; min `011-A/B/C` prereq | `OPEN` | Not started |
| `P10.08` | Reliability test suite & drills | — | `OPEN` | Not started *(tracks `scripts/drills/worker_crash_drill.py` subprocess credential passing via env var instead of `--db-url` argv and real PG crash-drill CI execution)* |

### Phase 11 — Architecture & Code Quality (0/8)

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `P11.01` | Package & import boundaries | Supports `002` | `OPEN` | Not started |
| `P11.02` | Workflow orchestration | **Owns:** `016` (`016-B`) | `OPEN` | Not started |
| `P11.03` | Typed workflow/domain contracts | Supports `015-B` | `OPEN` | Not started |
| `P11.04` | DI & resource lifecycle | Supports `026-B` | `OPEN` | Not started |
| `P11.05` | Detection & risk consolidation | Supports `014-B` | `OPEN` | Not started |
| `P11.06` | Test suite consolidation | — | `OPEN` | Not started |
| `P11.07` | Code quality & dead code | — | `OPEN` | Not started |
| `P11.08` | Docs & ADR reconciliation | — | `OPEN` | Not started |

### Phase 12 — Performance & Operational Readiness (0/8)

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `P12.01` | Performance & workload baseline | — | `OPEN` | Not started |
| `P12.02` | Algorithm & query optimization | Supports `013-D`, `026-B` | `OPEN` | Not started |
| `P12.03` | Container & infra hardening | — | `OPEN` | Not started |
| `P12.04` | Observability & diagnostics | Supports `003-B` | `OPEN` | Not started |
| `P12.05` | Full CI/CD release pipeline | **Owns:** `023` (`023-B`) | `OPEN` | Not started |
| `P12.06` | Full cross-store DR qualification | **Owns:** `011` (`011-A/B/C`) | `OPEN` | Not started |
| `P12.07` | Deployment, upgrade & rollback | — | `OPEN` | Not started |
| `P12.08` | Operational runbook execution | — | `OPEN` | Not started |

### Phase 13 — AI/ML & Advanced Capabilities (0/7)

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `P13.01` | Evaluation dataset redesign | — | `OPEN` | Not started |
| `P13.02` | Risk scoring calibration | **Owns:** `022` | `OPEN` | Not started |
| `P13.03` | Anomaly detection lifecycle | **Owns:** `021` | `OPEN` | Not started |
| `P13.04` | LLM enrichment maturity | Supports `012`, `018` | `OPEN` | Not started |
| `P13.05` | Detection eval & quality gates | Supports `014-C` | `OPEN` | Not started |
| `P13.06` | Simulator & eval tooling | **Owns:** `020` | `OPEN` | Not started |
| `P13.07` | Final integrated qualification | — | `OPEN` | Not started |

---

## 3. Supplementary Findings Summary (`ZYL-SUP-*`, Recalibrated)

| Severity | Open | In Progress | Implemented | Verified | Deferred | Approved | Closed | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Critical | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| High | 10 | 0 | 0 | 8 | 0 | 0 | 0 | 18 |
| Medium | 4 | 0 | 0 | 1 | 1 | 0 | 0 | 6 |
| Low | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Total** | **14** | **0** | **0** | **11** | **1** | **0** | **0** | **26** |

*Count reconciliation (`26` total): Verified (`11`) = Critical `001, 006`; High `002, 004, 005, 007, 008, 009, 010, 012`; Medium `025`. Deferred (`1`) = Medium `024` (`P12.04`). Open (`14`) = High `003` (`003-A` verified, `003-B` Kibana deferred), `011`, `013` (`013-A` verified), `014` (`014-A` verified), `015` (`015-A` verified), `016` (`016-A` verified), `017`, `019`, `021`, `023` (`023-A` verified); Medium `018`, `020`, `022`, `026` (`026-A` verified). Phase 9 discoveries `ZYL-P9-001`–`005` are `VERIFIED` awaiting exit approval.*

---

## 4. Original Unverified Allocations (`ZYL-001`–`ZYL-038`)

**Original allocation metadata — unverified; source audit unavailable.** Preserved separately in [findings-register.md](findings-register.md) §1 (P9: 13, P10: 7, P11: 9, P12: 5, P13: 4; Total: 38).

---

## 5. Approved Conditional Deferrals to Phase 12

> [!NOTE]
> Neither deferred item below may be represented as `PASS` or `VERIFIED`. All Phase 9 authentication, authorization, RBAC, session expiry, disabled-user rejection, HTTP runtime, and logout requirements remain active and enforced in Phase 9 (`P9.03`, `P9.05`).

| Deferred Verification | Status | Target WP | Prerequisites | Acceptance Criteria | Release-Gate Status |
| :--- | :---: | :---: | :--- | :--- | :---: |
| Kibana monitoring-profile runtime verification | `NOT EXECUTED — APPROVED DEFERRAL TO PHASE 12` | `P12.04` (Observability & diagnostics) | Dedicated `kibana_system` Elasticsearch security password provisioned via secret injection (never hardcoded/shared `elastic` superuser); isolated monitoring profile stack | `kibana` container starts healthy against ES security, connects strictly as `kibana_system`, and serves status green without weakening TLS/auth defaults | **Mandatory before production release** (`Gate 8 — Observability`) |
| Playwright / browser-level visual dashboard verification | `NOT EXECUTED — APPROVED DEFERRAL TO PHASE 12` | `P12.05` (Full CI/CD release pipeline) | Approved Playwright browser test toolchain (ADR/dep approval if added) and isolated Compose stack with test-seeded users | Automated browser tests verify login UI renders, anonymous access shows no secret/auto-login, role-gated controls behave per viewer/analyst/admin, session expiry/`401` redirects to login, and logout clears client state with screenshots archived | **Mandatory before production release** (`Gate 10 — CI/CD` & `Gate 2 — Authentication`) |

---

## 6. Future-Phase Hardening Mapping (Phases 10–12)

| Hardening Item | Target WP | Rationale (Not Expanded in Phase 9) |
| :--- | :---: | :--- |
| Immutable container image digests & GitHub Actions commit-SHA pinning | `P12.03` / `P12.05` | Upstream SHAs/digests must be fetched authoritatively and maintained with automated updates; Phase 9 uses verified tags (`@v4`/`@v5`/`@v3`/`@v6`, `postgres:16.8-alpine`, `elasticsearch:8.17.2`). |
| Build-system dependency reproducibility (hash-pinned build backends / wheel attestations) | `P11.01` / `P12.05` | `pyproject.toml` pins `hatchling==1.32.4` and runtime deps are hash-locked via `uv export --frozen`; full reproducible build-system isolation belongs in packaging/release-pipeline hardening. |
| SBOM generation and dependency/container vulnerability scanning | `P12.05` (`P12.03` images) | Maps directly to `ZYL-SUP-023-B` 6-stage release pipeline. |
| Critical-path coverage thresholds (replace `fail_under = 0`) | `P11.06` / `P12.05` | Requires consolidated test suite baseline (`P11.06`) before enforcing ratcheted coverage gates (`P12.05`). |
| Process-local (`threading.BoundedSemaphore`) vs deployment-wide concurrency limits | `P10.03` / `P12.01` | Phase 9 provides per-process bounded backpressure (`429`); multi-worker/deployment-wide capacity envelopes are calibrated under workload baselines. |
| Kibana monitoring profile & Playwright visual testing deferrals | `P12.04` / `P12.05` | Conditionally approved `NOT EXECUTED — APPROVED DEFERRAL TO PHASE 12` (§5). |

---

## 7. CodeRabbit Finding #19 — Proposed Phase 10 `P10.04` Deferral Assessment (NOT Approved as Merge Exception)

> [!WARNING]
> **Status: `OPEN` — NOT approved as a merge exception.** Merge of PR #1 remains suspended until Finding #19 is either resolved in code or explicitly accepted via separate documented owner risk approval.

| Dimension | Assessment |
| :--- | :--- |
| **Location** | `src/zylar/ingestion/engine.py:418` (`seen_dead_letter_ids`), `src/zylar/persistence/models.py:326` (`dead_letter_events` `UniqueConstraint("stream_id", "event_id")`), `src/zylar/persistence/repositories.py:830` (`ON CONFLICT (stream_id, event_id) DO NOTHING`). |
| **Failure conditions** | Two or more malformed Elasticsearch hits (missing/invalid `timestamp` or non-dict `_source`) in the **same poll page** share an identical raw `_source.event_id`. |
| **Operational impact** | Batch fails closed and keeps the prior watermark. Subsequent poll cycles reread the same page and fail repeatedly until retries exhaust and the checkpoint transitions to `FAILED`, clearing the lease and setting `next_retry_at=None` so subsequent polls can re-acquire the lease, reset status to `PROCESSING`, and retry again rather than leaving a terminal `FAILED` state. |
| **Current `R9-10` fail-safe** | **Intentional and verified** in Phase 9 (`docs/remediation/findings-register.md`, `R9-10`): prevents silently dropping a duplicate malformed hit or advancing the checkpoint past an unquarantined poison record. |
| **Residual risk** | **Availability:** stream stalls in repeating retry/`FAILED` cycles. **Data integrity:** no silent data loss occurs on same-batch duplicates (fail-closed watermark preserves position), *however* cross-batch `ON CONFLICT (stream_id, event_id) DO NOTHING` can still suppress distinct malformed payloads sharing `event_id` across separate batches. **Replay/checkpoint:** manual intervention required to clear/quarantine the colliding upstream document before replay advances the watermark. |
| **Mitigations & monitoring** | Checkpoint status and sanitized `last_error` are exposed via `/api/ingestion/status` (worker metrics on `:9102/metrics` track counters separately and do not expose `last_error` or checkpoint status); upstream Elasticsearch producers must supply unique document/event IDs; operator remediation follows `docs/runbooks/worker-failover-and-recovery.md`. |
| **Proposed Phase 10 `P10.04` remediation & acceptance criteria** | 1. Add Alembic migration replacing `dead_letter_events` `UniqueConstraint("stream_id", "event_id")` with a document-scoped unique identity (e.g., `(stream_id, source_doc_id)` backed by ES `_id`, retaining raw `event_id` as an indexed attribute).<br>2. Update `quarantine_events` `ON CONFLICT` target and SQLite dialect fallback together.<br>3. Remove batch-level `seen_dead_letter_ids` stall for distinct ES `_id` documents sharing raw `_source.event_id`.<br>4. Add PostgreSQL integration tests verifying: (a) two malformed hits sharing `_source.event_id` with distinct ES `_id` both persist in `dead_letter_events`, (b) valid records on the same page persist and watermark advances, and (c) replaying the exact same ES `_id` remains idempotent. |
