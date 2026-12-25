# Zylar — Remediation Progress Tracker

**Baseline:** `phase-7.9-p0-operational-hardening` @ `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5` (preserved) | **Frozen Phase 9 Technical Baseline:** `80853d6642023c47d529ccedcd4a2ea695a83c37` (`phase-9-ci-qualification`)  
**Last Updated:** 2026-12-23 (**Phase 8 `CLOSED (12/12)`; `Phase 9 — Conditionally Closed` (`2026-12-23`, non-production milestone only, frozen at `80853d6642023c47d529ccedcd4a2ea695a83c37`; documentation closure commit is separate from frozen technical baseline); Phases 10–13 `OPEN` / not authorized**)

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
| **Phase 9 work packages** | **9 / 9 (`CONDITIONALLY CLOSED`)** | **`Phase 9 — Conditionally Closed`** (`2026-12-23`, non-production milestone only) at frozen technical baseline `80853d6642023c47d529ccedcd4a2ea695a83c37`. Hosted CI run `51334300416` (`quality` `SUCCESS` 3m40s, `container-smoke` `SUCCESS` 3m48s), `CodeQL` (`158589466655` `SUCCESS`), `Analyze (actions)` (`158589130509` `SUCCESS`), `Analyze (python)` (`158589130885` `SUCCESS`). CodeRabbit completed on `80853d6` (`PRR_kwDOVWuxEs8AAAABgkhLIA`). Residual non-prod risks accepted conditionally; carried-forward backlog recorded in §7. **`P12.04` Kibana & `P12.05` Playwright remain deferred.** |
| **Phase 10–13 work packages** | **8 `INTEGRATED / LOCALLY QUALIFIED` / 23 `OPEN`** | Phase 10 (`P10.01`–`P10.08`) consolidated final remediation (`P10-EXIT-01`–`P10-EXIT-14`) completed on `phase-10-reliability-integrity` (Security review `PASS`, DB review `PASS WITH CONDITIONS`; awaiting push/PR/hosted CI/ES regression/CodeRabbit); Phases 11–13 (`23`) remain `OPEN` |
| **Overall closed work packages (`CLOSED`)** | **12 / 52 (23.1%)** | Phase 8 closed (`12/12`); Phase 9 (`9/9 VERIFIED`, `0/9 CLOSED`); Phases 10–13 (`0/31`) |
| **Original finding allocations (`ZYL-001`–`038`)** | **38 *(unverified metadata)*** | Source audit unavailable — not verified defects |
| **Confirmed supplementary findings (`ZYL-SUP-*`)** | **14 OPEN / 1 DEFERRED / 11 VERIFIED / 0 CLOSED** | **11** Phase-9-owned findings (`001`, `002`, `004`–`010`, `012`, `025`) `VERIFIED` awaiting approval; `024` `DEFERRED` (`P12.04`); **14** `OPEN` (`003`, `013`–`016`, `023`, `026` with Phase 9 child criteria verified + `011`, `017`–`022` Phases 10–13). Plus `ZYL-P9-001`–`005` (`VERIFIED`). |
| **Production qualification** | **Not qualified** | See [production-readiness.md](production-readiness.md) (Phase 9 functional baseline verified; Phases 10–13 release gates remain open) |
| **CodeRabbit review** | **`COMPLETED — 29 RESOLVED / 16 UNRESOLVED (CONDITIONALLY DEFERRED)`** | Final review on frozen commit `80853d6642023c47d529ccedcd4a2ea695a83c37` (`PRR_kwDOVWuxEs8AAAABgkhLIA`, `2026-12-23T14:07:24Z`) resolved `29/45` threads. Of `16` unresolved: **3 Major already fixed** (admin reconciliation only), **3 open Major** deferred to **`P10.04`** (mandatory before prod/populated-DB upgrade), **10 Minor** assigned across Phases 10–12 (§7). |
| **Gate 1 governance record** | **Owner-approved retrospective governance exception** | Pre-implementation Gate 1 `security-review` / `database-review` / scoped plan approval **did NOT occur** prior to historical Phase 9 implementation. Owner granted a **retrospective governance exception** with compensating independent security/DB/scope reviews completed on `6162d42`, `12a5f71`, `800df9c`, and `80853d6`. |
| **Branch protection (`main`)** | **`GAP — NOT CONFIGURED (SINGLE MAINTAINER)`** | `GET /repos/pawangwal/Zylar/branches/main/protection` returned `404` and `/rulesets` returned `[]`. Repository has only **1 collaborator** (`pawangwal`, `admin`); activating `required_approving_review_count: 1` with `enforce_admins: true` would deadlock PR #1 due to GitHub self-approval prohibition. Add an eligible reviewer or issue a separate merge-governance decision before merging PR #1. |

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

### Phase 10 — Reliability & Data Integrity (`8/8 INTEGRATED & LOCALLY QUALIFIED — awaiting push/PR/hosted CI/CodeRabbit`; branch `phase-10-reliability-integrity`)

> States distinguish **Implemented**, **Integrated**, **Verified**, **Independently reviewed** (Security `PASS`, Database `PASS WITH CONDITIONS`), and **Qualified** (local PG 16.8 + POSIX drill complete; hosted CI ES 8.17.2 regression & image builds remain mandatory gates). **No production deployment authorization.**

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `P10.01` | Transactional UoW integrity | `P10-R06` | `QUALIFIED (LOCAL)` | Commit `8ca0dc7` + final remediation: explicit `uow.commit()`, repo refs cleared immediately on `commit()`, double-commit/re-entry guarded, rollback safety & sanitized post-commit callbacks. Live PG 16.8 verified; DB review `PASS`. |
| `P10.02` | Durable identity & idempotency | **Owns:** `015-B`, `017` | `QUALIFIED (LOCAL, COND.)` | Commit `6f6b887` + `P10-EXIT-06`: canonical SHA-256, NFC dict-key collision check, strict hex validation, Phase 9 `batch:` replay compatibility (always computing legacy pipe hash), zero offender double-count, explicit caller-key `attack_classification` conflict enforced. Condition: `inc:v1:` retains strict `risk_score`/`risk_category` match preserving `test_persistence_lifecycle.py:480`. |
| `P10.03` | Leases, fencing & concurrency | `P10-R02` | `QUALIFIED (LOCAL)` | Commit `086388a` + lease contract: `FOR UPDATE` first, post-lock `clock_timestamp()`, shrinking PG 16 per-statement `statement_timeout` (not cumulative tx timeout), `release_lease()=False` raises `FencedLeaseError` & rolls back. Real PG 16.8 lock-wait expiry test passes. |
| `P10.04` | Ingestion, late events & DLQ | `P10-R01`, P9 §7.2 (3 Major) | `QUALIFIED (LOCAL)` | Commit `7d60d2a` + `P10-EXIT-07`: amended `0006`, revised `0007` using exact equality (zero `LIKE` wildcard, zero prefix guessing), explicit `id_provenance` & `legacy_source_doc_id`, `quarantine_events()` ignores external prefixes, oversize preview redacted. Real PG 16.8 populated `0005`→`0009` & legacy `0006`→`0009` verified. |
| `P10.05` | Timeouts, breaker & post-commit LLM | **Owns:** `018`, `P10-R05` | `INTEGRATED & QUALIFIED (LOCAL)` | Commit `a214bbe` + `P10-EXIT-01/02/05`: wired into `IngestionRunner.run_poll_cycle()` (runs on `IDLE`, bounded per cycle/budget, respects drain), monotonic `enrichment_generation` ABA fence, post-lock `clock_timestamp()` checks, bounded reaper commits even on `NONE_ELIGIBLE`, single breaker admission with strict probe-token fencing, deadline propagation + documented abandoned-thread caveat, fail-closed `_llm_status`. Security `PASS`, DB `PASS WITH CONDITIONS`. |
| `P10.06` | Report durability & recovery | **Owns:** `013-B/C/D`; supports `017-B`, `025` | `INTEGRATED & QUALIFIED (LOCAL)` | Commit `5607879` + `P10-EXIT-03/04/09/10/11/12`: `save_report_artifacts()` requires `session_factory` (explicit opt-in for FS-only), wired in `engine.py` (`active_sf`) & `report_agent.py`, `sort_keys=True` JSONB-stable full 64-hex immutable artifacts, POSIX `os.link` no-clobber, bounded DB-verified orphan cleanup, unresolved root symlink/reparse checks, DB-paginated `/api/reports` with full SHA-256 verification & 1 MiB/8 MiB caps, mandatory font SHA-256 + `fontTools` cmap glyph check, post-commit error isolation + uncertain commit reconciliation. Security `PASS`, DB `PASS WITH CONDITIONS`. |
| `P10.07` | Migrations & min safe backup | **Owns:** `019`; min `011-A/B/C` prereq | `QUALIFIED (LOCAL)` | Commit `45664c2` + `P10-EXIT-13`: mandatory cleanup failure semantics, primary error preserved, direct psycopg `statement_timeout`/`lock_timeout`, `report_artifacts` in `CRITICAL_TABLES` (12 tables total), host ownership check + live POSIX `postgres:16.8-alpine` drill (`tables=12 seqs=5 alembic=['0009_report_artifacts']`, clean teardown). Live `psql \set` verified for `''`, `\'`, and `\\`. |
| `P10.08` | Reliability test suite & drills | `ZYL-SUP-011` (min), `P10-EXIT-14` | `QUALIFIED (LOCAL)` | Consolidated `src/zylar/core/redaction.py` with balanced-bracket SQL/params parser, `Failing row contains` scrubbing, `Authorization: Bearer` preservation, zero `logger.exception` in `api/main.py`, engine/runner/repo sanitization. `ruff` (0), `mypy` (0/29 files), PG 16.8 full suite (`774 passed, 2 skipped, 0 failed`), isolated PG (`7/7`), targeted post-review (`18/18`), `docker compose config --quiet` (0). Real ES 8.17.2 regression & image builds remain mandatory hosted CI gates. |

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

## 7. Phase 9 — Conditionally Closed Exit Record & Phase 10–12 Carry-Forward Backlog (`2026-12-23`)

> [!IMPORTANT]
> **Status: `Phase 9 — Conditionally Closed`** (non-production milestone only; **NOT** "Production Ready" and **NOT** an unconditional completion).
> - **Frozen technical baseline:** `80853d6642023c47d529ccedcd4a2ea695a83c37` (`phase-9-ci-qualification`).
> - **Documentation closure commit:** separate docs-only commit following `80853d6` (no code, migration, test, infrastructure, or CI changes introduced).
> - **Explicit prohibitions:** **NO production deployment**, **NO populated persistent-database upgrade**, **NO merge of PR #1** (requires separate merge-governance disposition), and **NO Phase 10 implementation** (requires separate authorization).

### 7.1 Frozen Baseline Verification Evidence (`80853d6642023c47d529ccedcd4a2ea695a83c37`)
- `quality` (`51334300416` / job `158589158950`): **SUCCESS** (3m40s — lint incl. `0006_dead_letter_doc_key.py`, mypy, non-superuser `zylar_migration` bootstrap, isolated ephemeral PG 16 migration/privilege suite incl. live `0006` downgrade guard, real ES+PG checkpoint regressions, full suite with zero-skip PG reconciliation, clean wheel smoke test).
- `container-smoke` (`51334300416` / job `158591791350`): **SUCCESS** (3m48s — Compose validation, 3 locked Py 3.13 images, lockfile parity, health probes).
- `CodeQL` (`158589466655`), `Analyze (actions)` (`158589130509`), `Analyze (python)` (`158589130885`): **SUCCESS**.
- `CodeRabbit` (`PRR_kwDOVWuxEs8AAAABgkhLIA`, `2026-12-23T14:07:24Z`): **COMPLETED / SUCCESS** (`29/45` resolved, `16` unresolved).

### 7.2 Mandatory `P10.04` Carry-Forward Items (3 Open Major — Required Before Prod / Populated-DB Upgrade)

| Finding | Location | Defect Summary | Non-Prod Risk | Mandatory Acceptance Criteria (`P10.04`) |
| :--- | :--- | :--- | :---: | :--- |
| **Legacy doc identity collision** | `alembic/versions/0006_dead_letter_doc_key.py:54` | Backfill copies historical `event_id` into `source_doc_id`, risking collision with a later distinct doc whose ES `_id` equals that value. | `LOW` *(prod: `MEDIUM`)* | Backfill legacy rows into a non-colliding `legacy:<id>` namespace while preserving `event_id` unchanged for telemetry provenance. |
| **Populated-DB upgrade collision** | `alembic/versions/0006_dead_letter_doc_key.py:83` | Upgrade fails closed (`RuntimeError`) on legacy duplicate `(stream_id, raw_event_hash)` NULL-ID rows or whitespace variants (`'ev-1'` / `' ev-1 '`). | `LOW` *(zero silent loss; prod: `MEDIUM`)* | Disambiguate historical rows deterministically using unique `legacy:<id>` keys without deleting any row before creating `uq_dead_letter_stream_doc`. |
| **Oversized ES `_id` overflow key** | `src/zylar/persistence/repositories.py:810` | `_id` values > 256 chars fall back to `hash:<raw_payload_hash>` instead of hashing the full `doc_id`, collapsing distinct over-length docs with identical malformed `_source`. | `LOW` | Derive overflow key from `doc_hash:<sha256(doc_id)>` so distinct over-length IDs never collide while identical IDs stay idempotent. |

### 7.3 Already-Fixed Major Threads (Administrative Reconciliation Only — 3)

| Thread | Evidence on `80853d6` | Follow-Up |
| :--- | :--- | :--- |
| `scripts/sql/init-postgres.sh:55` | Backslash-before-quote escaping fixed in `800df9c` (`test_pg_isolation_guard.py`). | Add **real `psql` backslash password round-trip test** in isolated PG CI (**`P10.07` / `P12.05`**). |
| `src/zylar/ingestion/engine.py:418` *(Finding #19)* | Fixed via `0006_dead_letter_doc_key.py` (`91d43bb`/`dd77c21`/`80853d6`) and verified on live PG 16 (`51334300416`). | Superseded by §7.2 `P10.04` hardening items. |
| `src/zylar/analysis/detection_rules.py:209` | Fixed via `RuleMatch.matched_event_keys` → `agents/anomaly_agent.py` (`91d43bb`). | Minor tuple-key follow-up assigned to `P11.05` (§7.4). |

### 7.4 Unresolved Minor Threads Transferred to Phases 10–12 (10)

| Thread | Target WP | Scope / Residual Risk (`LOW`) |
| :--- | :---: | :--- |
| `agents/anomaly_agent.py:108` | `P11.05` | Use tuple `("id", source, eid)` key instead of colon-delimited string during anomaly deduplication. |
| `scripts/drills/worker_crash_drill.py:164` | `P10.07` | Parse DB URL with SQLAlchemy `make_url()` instead of `urlsplit` + `parse_qs`. |
| `scripts/drills/worker_crash_drill.py:221` | `P10.07` | Strengthen disposable-DB verification beyond name/env guard. |
| `scripts/demo_scenario.py:115` | `P10.07` | Isolate demo `ip_history` writes/cleanup by ownership or disposable DB. |
| `docs/runbooks/disaster-recovery-and-backup.md:109` | `P12.06` / `P12.08` | Preserve injected role passwords through `psql` escaping and verify DR runbook end-to-end. |
| `docs/architecture/system-architecture.md:4` | `P11.08` | Reconcile historical snapshot details with Phase 9–11 implemented architecture. |
| `docs/remediation/progress-tracker.md:62` & `:175` | `P10.01` | Administrative tracker reconciliation (already superseded by this §7 exit record). |
| `tests/unit/test_api_workflow_conflict.py:71` | `P11.06` | Confirm `workflow_client` teardown assertion in consolidated test suite. |
| `tests/integration/test_postgres_migrations.py:70` | `P11.06` | Surface unexpected `docker rm` errors cleanly without masking primary setup exceptions. |

---

## 8. Phase 10 Final Targeted Corrections (`2026-12-24`)

- **Branch:** `phase-10-reliability-integrity` (all 14 prior Phase 10 commits preserved + 4 targeted code/test commits + this docs commit).
- **Resolved items:** `P10-FINAL-01` through `P10-FINAL-10` (see [findings-register.md](findings-register.md)).
- **Local qualification:** `ruff check` (`0`), `mypy src/zylar` (`0`), `uv pip check` (`compatible`), `docker compose config --quiet` (`0`), full pytest suite against live PostgreSQL 16.8 (`791 passed, 12 skipped, 1 mock-stub failure fixed -> 41/41 worker tests passed`).
- **Remaining mandatory hosted CI gates:** Elasticsearch 8.17.2 checkpoint regression, locked Python 3.13 runtime install, API/worker/dashboard image builds, POSIX backup/restore CLI drill, CodeQL, and CodeRabbit.
- **Restrictions:** Remote push, PR creation, merge, production deployment, and populated persistent-DB upgrades remain prohibited pending explicit authorization.

---

## 9. Phase 10 PR #3 Targeted CI & Local CodeRabbit Remediation (`2026-12-25`)

- **Pull Request:** `https://github.com/pawangwal/Zylar/pull/3` (`phase-10-reliability-integrity` vs `main` @ `d8c9c49d3292c1b63f59099f2a6b43fbc57880b5`).
- **Initial hosted CI failure (`51648344849` on `7e00518`):** `P10-CI-01` (legacy microsecond checkpoint comparison), `P10-CI-02` & `P10-CI-03` (unverifiable cursor `is_transient=False`).
- **CI remediation commits:** `89aa6ca` (`P10-CI-01..03`), `81c1ae6` (candidate-exhaustion fixture + POSIX DR CI step), `0896097` & `1697bb7` (PGDG `postgresql-client-16` for PG 16.8 restore parity).
- **Hosted CI qualification on `1697bb7`:** CI run `51782727656` `SUCCESS` (`quality` 4m42s, `container-smoke` 6m3s — `812` collected, `pg=83`, `811` passed, `0` failed, `0` errors, `1` non-PG TTF skip, `0` PG skipped; real ES `10/10`, isolated PG `7/7`, POSIX DR CLI `16.16` + pytest `57/57`, `test_phase10_exit_postgres.py` `12/12`, clean wheel smoke `PASS`, 3 images `94/94` parity); CodeQL run `51782722943` `SUCCESS` (`Analyze (actions)` 39s, `Analyze (python)` 55s).
- **CodeRabbit review:** Hosted PR #3 check hit Fair Usage Limits Policy (`QUEUED`); user-requested local CodeRabbit CLI review (`--base main` on `1697bb7`, 66 files) completed with **14 major findings** (`CR-LOCAL-01..14`, see [findings-register.md](findings-register.md)), all remediated and verified locally (`ruff check` 0, `mypy src/zylar` 0/29 files, targeted unit/regression suites + PG 16.8 `0007` swap, `0.43s` lock timeout, and `28/28` exit/repo tests).
- **Next step:** Push `CR-LOCAL-01..14` + docs commit, confirm hosted CI + CodeQL on final HEAD, and await explicit human merge approval (production deployment & populated persistent-DB upgrades remain prohibited).
