# Zylar — Remediation Progress Tracker

**Baseline:** `phase-7.9-p0-operational-hardening` @ `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5` (dirty tree preserved; `docs.zip` preserved)  
**Last Updated:** 2026-12-21 (**Phase 8 CLOSED; Phase 9 qualification remediation applied `[WT]` — CI workflow hardened, destructive migration isolation upgraded to dedicated ephemeral container, bootstrap identity check enforced, two Phase 12 deferrals recorded conditionally; awaiting Git authorization & hosted CI**)

> [!IMPORTANT]
> Separate states are tracked explicitly: **Authored/Implemented** ≠ **Technically Verified** ≠ **Human Approved** ≠ **Closed** (`definition-of-done.md` §1). Closing documentation (`P8.*`) never remediates any `ZYL-SUP-*` application finding — all **26** supplementary findings remain `OPEN`.

---

## 1. Master Summary

| Metric | Count | Status Note |
| :--- | :---: | :--- |
| **Historical Phase 7 status** | **Unverified** | Implemented in part/substantially; `phase-7-secure-deployment-and-portfolio-readiness.md` has 45 unchecked tasks (0 checked). Not retroactively certified; open defects tracked in Phases 9–13. |
| **Phase 8 docs authored (`IMPLEMENTED`)** | **12 / 12** | Formerly Phase 0; includes Findings A–D corrections + Phase 8–13 continuous numbering migration |
| **Phase 8 structural & pattern checks** | **12 / 12** | Automated structural checks + selected hazard-pattern scans passed (*does **not** establish operational safety or runtime correctness*) |
| **Phase 8 independent semantic review** | **ACCEPTED** | Final Phase 8 acceptance review accepted Findings A–D corrections and Phase 8–13 renumbering (with `statement_timeout` vs whole-tx deadline noted for `P10.03`) |
| **Phase 8 runtime verification** | **NOT EXECUTED** | Out of scope for documentation-only Phase 8 |
| **Phase 8 human approved & closed** | **12 / 12 (`CLOSED`)** | Explicit human exit approval recorded 2026-12-20 |
| **Phase 9–13 work packages (`OPEN`)** | **40 / 40** | Phase 9 (`P9.01`–`P9.09`) authorized to begin; Phases 10–13 not authorized |
| **Overall closed work packages (`CLOSED`)** | **12 / 52 (23.1%)** | Phase 8 closed (`12/12`); Phases 9–13 (`0/40`) |
| **Original finding allocations (`ZYL-001`–`038`)** | **38 *(unverified metadata)*** | Source audit unavailable — not verified defects |
| **Confirmed supplementary findings (`ZYL-SUP-*`)** | **26 OPEN / 0 CLOSED** | **2 Critical, 18 High, 6 Medium** (`Source-confirmed`, 0 `Runtime-confirmed`) |
| **Production qualification** | **Not qualified** | See [production-readiness.md](production-readiness.md) |
| **CodeRabbit review (Phase 8)** | **`NOT PERFORMED`** | Pending / non-blocking for Phase 8 |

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

### Phase 9 — Security & Functional Correctness (0/9 CLOSED — qualification remediation complete `[WT]`, awaiting Git authorization & hosted CI)

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `P9.01` | Config & secret management + Py 3.13 runtime | **Owns:** `001`; supports `007`, `009-A` | `VERIFIED` | `[WT]` `staging`/`production` drop `bootstrap_admin_password` from `Settings` (kept in `bootstrap_admin.py`), `ZYLAR_DISABLE_ENV_FILE=1` omits implicit `.env` (custom `_env_file` still works), `ZYLAR_REPORTS_DIR`, `uv.lock` (`LOCK_EXIT=0`, `PIP_CHECK_EXIT=0`); `test_settings*.py` 45/45 pass |
| `P9.02` | Docker & Compose startup + Py 3.13 images | **Owns:** `002`, `003`, `004`, `024`, `025` | `PARTIAL` | `[WT]` `.dockerignore` excludes `*.zip`; `zylar_p9_rev` booted healthy (`REV_UP_EXIT=0`), `0004→0005` upgrade verified, Dockerfiles/CI/uv.lock aligned; **remaining:** hosted CI locked build + parity + health smoke (`NOT VERIFIED`); Kibana monitoring profile recorded as `NOT EXECUTED — APPROVED DEFERRAL TO PHASE 12` (§5) |
| `P9.03` | Auth, RBAC & identity | **Owns:** `010` | `VERIFIED` | `[WT]` Required JWT claims, immediate DB-backed disablement/role lookup (`503` on store error), canonical login throttler; `test_auth_rbac.py` 32/32 + live `viewer=403`/`analyst=200`/disabled `401` |
| `P9.04` | PG privileges & bootstrap | **Owns:** `005`, `009` | `VERIFIED` | `[WT]` Dedicated ephemeral PG 16 container isolation for BOTH role-privilege tests AND destructive migration tests; `bootstrap_admin.py` enforces `--expected-user`/`--require-non-superuser` identity check; `init-postgres.sh` rejects CR/LF/TAB/ASCII control chars + escapes quotes/backslashes over stdin `\set`; guard tests passing; prior live PG role & 5 concurrent `bootstrap-admin` (`count=1`) retained |
| `P9.05` | Dashboard security & UX | **Owns:** `006`, `007`, `008`, `026` | `VERIFIED` | `[WT]` Auto-login & bootstrap creds removed, live auth journey verified against isolated stack (anonymous no secret, bad creds rejected, admin/viewer/analyst login, live RBAC, disabled `401` clears flag, expiry & logout); Playwright/browser visual test recorded as `NOT EXECUTED — APPROVED DEFERRAL TO PHASE 12` (§5) |
| `P9.06` | API, domain & concurrency cap | Supports `015-A`, `016-A` | `VERIFIED` | `[WT]` `threading.BoundedSemaphore` (`429` + `Retry-After: 1`), `GET /api/logs/recent` & `/api/threat-graph` return `200` on missing ES index (`test_logs_recent.py` 6/6 incl. ES auth failure → `502`, live missing-index `200 {"logs":[]}` & hit `count=1`) |
| `P9.07` | Deterministic detection | **Owns:** `014` (`014-A`) | `VERIFIED` | `[WT]` Event-ID dedup, reject-only port scans, auth-only brute force, `RULE_PASSWORD_SPRAY`, contextual ransomware, missing-entity guards; `RULES_VERSION=2026.12.1`; merged hardening tests 10/10 pass |
| `P9.08` | LLM & report containment | **Owns:** `012`; supports `013-A` | `VERIFIED` | `[WT]` Prompt bounds, `<untrusted_telemetry>`, strict Pydantic output validation, configurable `ZYLAR_REPORTS_DIR` (`WHEEL_REPORTS_OK`, zero `site-packages/reports`), report ID allowlist + containment + Linux symlink read/write rejection verified |
| `P9.09` | Minimum CI, markers & Py 3.13 lock/gate | Supports `005`, `023-A` | `IMPLEMENTED` | `[WT]` Complete `-m postgres` marker coverage (all 6 files), `ZYLAR_ADMIN_DATABASE_URL: ""` + identity check on bootstrap, `needs: quality` on `container-smoke`, GHA scoped layer cache, lock-parity + `pip check` + health-endpoint smoke, wheel-outside-CWD smoke, `persist-credentials: false`, `timeout-minutes`; **hosted GitHub Actions CI `NOT VERIFIED`** |

### Phase 10 — Reliability & Data Integrity (0/8)

| ID | Work Package | Primary Findings Owned / Supported | State | Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `P10.01` | Transactional UoW integrity | — | `OPEN` | Not started |
| `P10.02` | Durable identity & idempotency | **Owns:** `015`, `017` | `OPEN` | Not started |
| `P10.03` | Leases, fencing & concurrency | — | `OPEN` | Not started |
| `P10.04` | Ingestion, late events & DLQ | — | `OPEN` | Not started |
| `P10.05` | Timeouts, breaker & post-commit LLM | **Owns:** `018` | `OPEN` | Not started |
| `P10.06` | Report durability & recovery | **Owns:** `013`; supports `017-B`, `025` | `OPEN` | Not started |
| `P10.07` | Migrations & min safe backup | **Owns:** `019`; min `011-A/B/C` prereq | `OPEN` | Not started |
| `P10.08` | Reliability test suite & drills | — | `OPEN` | Not started |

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

| Severity | Open | In Progress | Implemented | Verified | Approved | Closed | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Critical | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| High | 18 | 0 | 0 | 0 | 0 | 0 | 18 |
| Medium | 6 | 0 | 0 | 0 | 0 | 0 | 6 |
| Low | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Total** | **26** | **0** | **0** | **0** | **0** | **0** | **26** |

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
