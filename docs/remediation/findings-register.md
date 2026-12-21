# Zylar — Canonical Findings Register

**Baseline:** Branch `phase-7.9-p0-operational-hardening` | HEAD `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5` | Dirty working tree preserved (13 staged / 7 unstaged / 3 untracked pre-existing; plus `docs.zip` created externally for review)  
**Last Updated:** 2026-12-21 *(historical Phase 8 baseline evidence from 2026-12-20 preserved unchanged; Phase 9 `[WT]` implementation progress is tracked separately in [progress-tracker.md](progress-tracker.md) — **all 26 `ZYL-SUP-*` findings remain `OPEN`** pending hosted CI & exit approval)*

> [!WARNING]
> **Original 38-finding namespace (`ZYL-001`–`ZYL-038`) is strictly separate from supplementary findings (`ZYL-SUP-*`).**  
> The original audit document is unavailable. Do not merge `ZYL-SUP-*` IDs into `ZYL-001`–`ZYL-038` or fabricate original finding descriptions, severities, or evidence mappings.

---

## 1. Original 38-Finding Allocation

**Original allocation metadata — unverified; source audit unavailable.**

| Phase | Allocated Original IDs | Count | Verification Status |
| :--- | :--- | :---: | :--- |
| Phase 9 | `ZYL-001`–`010`, `015`, `023`, `035` | 13 | Unverified metadata — source audit unavailable |
| Phase 10 | `ZYL-011`–`013`, `016`, `020`, `024`, `037` | 7 | Unverified metadata — source audit unavailable |
| Phase 11 | `ZYL-017`, `021`, `022`, `025`, `028`–`030`, `033`, `036` | 9 | Unverified metadata — source audit unavailable |
| Phase 12 | `ZYL-026`, `027`, `032`, `034`, `038` | 5 | Unverified metadata — source audit unavailable |
| Phase 13 | `ZYL-014`, `018`, `019`, `031` | 4 | Unverified metadata — source audit unavailable |
| **Total** | **`ZYL-001`–`038`** | **38** | **Not independently verified defects** |

---

## 2. Classification Model (Severity ≠ Priority ≠ Release Blocking ≠ Confidence)

- **Severity** (intrinsic security/integrity/operational impact): `Critical`, `High`, `Medium`, `Low`.
- **Remediation Priority:** `P0` (immediate / pre-deploy or pre-migration), `P1` (phase blocker), `P2` (important maturity/conditional), `P3` (non-blocking polish). *(Distinct from Phase/Work-Package IDs `P8`–`P13`.)*
- **Release Blocking:** `Yes`, `Conditional` (context-dependent, e.g., when optional feature/profile enabled), `No`.
- **Evidence Confidence:** `Source-confirmed` (static source inspected), `Runtime-confirmed` (reproduced via execution), `Probable`, `Unverified`.
- **Lifecycle Status:** `OPEN`, `IN_PROGRESS`, `IMPLEMENTED`, `VERIFIED`, `APPROVED`, `CLOSED`, `BLOCKED`, `DEFERRED`, `DUPLICATE`, `REOPENED`.
- **Working-tree provenance:** `[WT]` = file had pre-existing staged/unstaged edits at baseline capture (exact SHA-256 recorded in the sanitized Phase 8 evidence bundle — revalidate before Phase 9 editing); `[HEAD]` = matched HEAD `7dc5102`.
- **Closure rule:** Exactly **one Primary Closure Owner** per parent finding. A parent finding remains `OPEN` until **all mandatory subordinate child criteria (Section 4)** pass verification.

### Summary After Phase 8 Severity Recalibration

| Severity | Count | Change Rationale vs Initial Draft |
| :--- | :---: | :--- |
| **Critical** | **2** | `ZYL-SUP-001`, `006` (direct exploitable auth/credential exposure) |
| **High** | **18** | `002`–`005`, `011` recalibrated from `Critical` to `High` (release blockers / DR script defects, not direct remote exploits); `017`, `019` elevated from `Medium` to `High` (durable data-integrity risk); plus `007`–`010`, `012`–`016`, `021`, `023` |
| **Medium** | **6** | `018`, `020`, `022`, `024`, `025`, `026` *(note: `022` rises to `High` if score drives automated alert routing)* |
| **Low** | **0** | Scope focused on release-blocking, security, integrity, and correctness defects |
| **Total** | **26** | All `Source-confirmed` (except `022` artifact-confirmed), all `OPEN`, **0 `Runtime-confirmed`** |

---

## 3. Parent Supplementary Findings (`ZYL-SUP-001`–`ZYL-SUP-026`)

| ID | Title | Source & WT | Severity (Rationale) | Priority | Release Blocking | Affected Config | Confidence | Evidence (repo-relative) | Impact & Root Cause | Primary Owner (Deps) | Acceptance Criteria | Regression Tests | Status | Runtime Verif |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| `ZYL-SUP-001` | Compose passes wrong JWT signing env var | Static; `Pasted (4)` unavailable; `[WT]` | **Critical** — non-prod silently uses known placeholder key; prod fails startup | P0 | Yes | All Compose deployments | Source-confirmed | `compose.yaml:122` vs `src/zylar/core/settings.py:125` | Forged JWTs possible if fallback reachable; prod boot fails. Mismatch: `ZYLAR_JWT_SECRET` vs `ZYLAR_AUTH_SIGNING_KEY`. | **`P9.01`** (P8) | API receives `ZYLAR_AUTH_SIGNING_KEY`; placeholder/short key rejected in prod/staging | Env contract + prod fail-fast test | OPEN | Pending |
| `ZYL-SUP-002` | Docker images omit required runtime packages | Static; `Pasted (4)` unavailable; `[HEAD]/[WT]` | **High** *(recal. from Critical: startup blocker)* | P0 | Yes | Container builds | Source-confirmed | `pyproject.toml:48`, `docker/Dockerfile.api:30-35`, `docker/Dockerfile.worker:30-31`, `api/main.py:23`, `src/zylar/ingestion/engine.py:18-25`, `compose.yaml:240-245` | `ModuleNotFoundError` for `agents`, `orchestrator`, `log_generator`. Wheel packages `src/zylar` only. | **`P9.02`** (`P11.01` wheel consolidation) | Clean built API, worker, and simulator images import all modules and start | Built image import + fresh Compose smoke test | OPEN | Pending |
| `ZYL-SUP-003` | Wrong API healthcheck & Prometheus scrape paths | Static; `Pasted (4)` unavailable; `[WT]/[HEAD]` | **High** *(recal. from Critical: startup/observability blocker)* | P0 | Yes | Compose + monitoring | Source-confirmed | `compose.yaml:136`, `docker/prometheus.yml:7` vs `api/main.py:262,282,371` | API permanently unhealthy (blocks `dashboard`); Prometheus scrapes 404. Path drift `/api/health`, `/api/metrics`. | **`P9.02`** (`P12.04`) | Canonical `/health/ready` (or `/health/live`) and `/metrics` return HTTP 200 | Container healthcheck + Prometheus scrape test | OPEN | Pending |
| `ZYL-SUP-004` | Unauthenticated Elasticsearch container healthcheck | Static; `Pasted (4)` unavailable; `[WT]` | **High** *(recal. from Critical: startup blocker)* | P0 | Yes | Compose ES | Source-confirmed | `compose.yaml:55-65` | ES stays unhealthy under `xpack.security.enabled=true`, blocking downstream services. | **`P9.02`** (P8) | Bounded authenticated healthcheck succeeds without exposing passwords in logs | Fresh Compose ES health verification | OPEN | Pending |
| `ZYL-SUP-005` | Fresh-DB PostgreSQL role grant ordering gap | Static; `Pasted (4)` unavailable; `[HEAD]` | **High** *(recal. from Critical: fresh-DB deployment & least-privilege blocker)* | P0 | Yes | Fresh PostgreSQL init | Source-confirmed | `scripts/sql/init-postgres.sh:6-10`, `scripts/sql/00_init_roles.sql:94-99,109,129,138,146,183,192`, `compose.yaml:73-84`, `tests/integration/test_postgres_role_privileges.py:31-34,61-67` | `00_init_roles.sql` runs before Alembic with `IF EXISTS` guards & default revoke, leaving zero grants; test masks by reversing order & skipping if PG down. | **`P9.04`** (`P9.09`) | Fresh PG boot yields exact least-privilege grants; negative DDL/role checks pass | Fresh-order real PG privilege test (fail-closed) | OPEN | Pending |
| `ZYL-SUP-006` | Dashboard auto-login, bootstrap password in UI state, indefinite token cache | Static; `Pasted (5)` unavailable; `[HEAD]` | **Critical** — unauthorized admin session & server secret exposed to UI visitors | P0 | Yes | Dashboard UI | Source-confirmed | `dashboard/app.py:225-239,254-271` | Any visitor auto-logs in with pre-filled bootstrap secret; tokens never expire/invalidate on 401 or credential change. | **`P9.05`** (P8) | Empty login form; no bootstrap secret in UI; 401/expiry/logout/change clears session | Dashboard auth & session invalidation tests | OPEN | Pending |
| `ZYL-SUP-007` | Dashboard ignores `ZYLAR_API_URL` | Static; `[HEAD]/[WT]` | **High** — breaks containerized UI connectivity | P0 | Yes | Dashboard Compose | Source-confirmed | `dashboard/app.py:248`, `compose.yaml:182`, `src/zylar/core/settings.py:53-54` | Builds `http://{api_host}:{api_port}` instead of client URL `ZYLAR_API_URL`. | **`P9.05`** (`P9.01`) | Bind address separated from client URL; dashboard reaches API in Compose | Unit + Compose connectivity test | OPEN | Pending |
| `ZYL-SUP-008` | Missing `get_category_for_score` & raw exception UI output | Static; `Pasted (5)` unavailable; `[HEAD]` | **High** — runtime crash + info disclosure | P1 | Conditional | Dashboard timeline/tab1 | Source-confirmed | `dashboard/app.py:404,495` vs `src/zylar/analysis/risk_scoring.py:61-180` | `AttributeError` on missing `risk_category`; raw backend error strings rendered in `st.error`. | **`P9.05`** (P8) | Missing `risk_category` handled canonically; errors sanitized | Unit tests for missing category & error sanitization | OPEN | Pending |
| `ZYL-SUP-009` | Bootstrap & role-setup defaults, SQL substitution, missing lowercase/lock | Static; `Pasted (4)` unavailable; `[WT]/[HEAD]` | **High** *(Critical if prod runs with omitted env vars)* | P0 | Yes | Fresh/prod bootstrap | Source-confirmed | `scripts/bootstrap_admin.py:36,125,135,147`, `scripts/setup_postgres_roles.py:171-174,218-243`, `src/zylar/persistence/models.py:356` | Fallback creds outside Pydantic validator; SQL string substitution; uppercase username fails DB check; missing advisory lock; raw errors logged. | **`P9.04`** (`P9.01`) | Prod/staging reject defaults; `psycopg.sql` used; lowercase advisory-locked bootstrap; sanitized logs | Real PG bootstrap + special-char + negative prod tests | OPEN | Pending |
| `ZYL-SUP-010` | JWT missing required-claims/revocation check; un-normalized login throttle | Static; `[WT]` | **High** — disabled-user persistence & throttle bypass | P1 | Yes | API authentication | Source-confirmed | `src/zylar/core/security.py:106-148`, `api/main.py:236,242,251` | Disabled users remain valid until expiry; casing/whitespace bypasses `LoginThrottler`. | **`P9.03`** (P8) | Explicit `require` claims; documented disablement policy enforced; canonicalized throttle keys | Negative JWT & throttle casing tests | OPEN | Pending |
| `ZYL-SUP-011` | DR drill invalid SQL, CLI passwords, no timeouts, raw stderr | Static; `Pasted (4)` unavailable; `[HEAD]` | **High** *(recal. from blanket Critical; split into `011-A/B/C`)* | P0 *(before P10 mig.)* | Yes | Backup/DR drill | Source-confirmed | `scripts/drills/backup_and_restore_drill.py:175,236-244,273-281` vs `src/zylar/persistence/models.py:218-235` | Smoke test uses nonexistent `created_at` & omits `correlation_id`; CLI plaintext URLs leak passwords; no `timeout=`; raw stderr logged. | **`P12.06`** *(min safe pre-P10 via `P10.07`)* | All `011-A/B/C` satisfied on isolated target with data/schema/role parity | Isolated DR drill + timeout/redaction tests | OPEN | Pending |
| `ZYL-SUP-012` | Prompt-injection exposure & unvalidated LLM mitigation output | Static; `[HEAD]` | **High** — untrusted telemetry alters LLM outputs | P1 | Yes *(if LLM on)* | LLM agents | Source-confirmed | `agents/classifier_agent.py:98-112`, `agents/mitigation_agent.py:21-52` | Raw JSON interpolated without bounds/untrusted-data isolation; `mitigation_agent` accepts arbitrary list elements. | **`P9.08`** (`P13.04`) | Bounded sanitized inputs; strict typed output schema; deterministic fallback; advisory-only | Prompt-injection, oversized & malformed-JSON tests | OPEN | Pending |
| `ZYL-SUP-013` | Report path containment, non-atomic write, Unicode PDF, unbounded listing | Static; `Pasted (5)` unavailable; `[HEAD]/[WT]` | **High** *(split `013-A/B/C/D`)* | P1 | Yes (`013-A`) | Report subsystem | Source-confirmed | `agents/report_agent.py:171-215`, `api/main.py:619-633` | Unvalidated path join/no symlink check; direct overwrite; Latin-1 PDF failure; unbounded `os.listdir` swallowing errors. | **`P10.06`** (`P9.08` for `013-A`; `P12.02` for `013-D`) | All `013-A/B/C/D` pass | Path traversal, symlink, atomic publish, Unicode, pagination tests | OPEN | Pending |
| `ZYL-SUP-014` | Detection rule FP/FN defects & divergent fallback classifier | Static; `Pasted (5)` unavailable; `[HEAD]` | **High** — core SOC detection correctness | P1 | Yes | Detection engine | Source-confirmed | `src/zylar/analysis/detection_rules.py:171,203-211,242-249,271-280`, `agents/classifier_agent.py:47-66` | Port scan lacks reject check; firewall/ports blurred into brute force; broad substring checks; `"unknown"` bucket; no dedup or spray; divergent fallback. | **`P9.07`** (`P11.05`, `P13.05`) | Rule-specific positive/negative fixtures pass; unified fallback | Deterministic rule regression + P13 eval corpus | OPEN | Pending |
| `ZYL-SUP-015` | `source` length mismatch & incompatible event hashing | Static; `Pasted (5)` unavailable; `[HEAD]/[WT]` | **High** — DB write failure & broken dedup/correlation | P1 | Yes | Domain / persistence | Source-confirmed | `src/zylar/domain/events.py:18-24,55` vs `src/zylar/persistence/models.py:117`, `agents/report_agent.py:72-74` | `source` allows 128 chars vs DB `String(64)`; sorted JSON hash vs pipe-delimited hash. | **`P10.02`** (`P9.06`, `P11.03`) | Single length contract & single canonical SHA-256 helper | Boundary 64/128 + cross-layer hash equivalence tests | OPEN | Pending |
| `ZYL-SUP-016` | Duplicate workflow execution, per-call compile, unused concurrency limit | Static; `Pasted (5)` unavailable; `[WT]` | **High** — availability/DoS (`max_workflow_concurrency` ignored) + wasted CPU | P1 | Conditional | API / worker | Source-confirmed | `src/zylar/ingestion/engine.py:147,378-381,414-416`, `api/main.py:553`, `src/zylar/core/settings.py:118` | Pre-screen duplicates `analyze_logs`/`detect_anomalies`; graph compiled per call; API concurrency uncapped. | **`P11.02`** (`P9.06` cap; `P10.05`) | Protective concurrency cap in P9; single-pass cached workflow in P3 | Concurrency cap test + single-execution count test | OPEN | Pending |
| `ZYL-SUP-017` | Candidate ID on deferred persist; LLM-dependent idempotency key; UUID fallback | Static; `Pasted (5)` unavailable; `[HEAD]` | **High** *(elev. from Medium: durable replay integrity)* | P1 | Yes | Ingestion / reports | Source-confirmed | `agents/report_agent.py:99,231,288-291,329-350`, `agents/classifier_agent.py:115-140` | Replayed batches can produce duplicate rows or mismatched report IDs when LLM/UUID alters key. | **`P10.02`** (`P10.06`) | LLM-independent deterministic key; authoritative persisted ID returned | Concurrent PG idempotent replay test | OPEN | Pending |
| `ZYL-SUP-018` | Missing LLM circuit breaker & timeout config drift | Static; `[HEAD]` | **Medium** — outage latency & doc mismatch | P2 | Conditional | LLM enrichment | Source-confirmed | `agents/classifier_agent.py:115-140`, `agents/mitigation_agent.py:29-52`, `src/zylar/core/settings.py:55` | No circuit breaker; reuses `10s` `request_timeout_seconds` instead of dedicated bounded LLM deadline. | **`P10.05`** (`P13.04`) | Explicit connect/read/total deadline + circuit breaker + post-commit execution | Outage fast-fail & deadline test | OPEN | Pending |
| `ZYL-SUP-019` | SQLite migration verifies correspondence after commit | Static; `Pasted (4)` unavailable; `[HEAD]` | **High** *(elev. from Medium: unverified committed data)* | P1 | Conditional *(if retained)* | Legacy migration | Source-confirmed | `scripts/migrate_sqlite_to_postgres.py:873-876` | `session.commit()` runs before `verify_record_level_correspondence(...)`. | **`P10.07`** (P9) | Verify before commit/publish, OR formally retire script via ADR + human approval | Migration failure-injection + repeatability test | OPEN | Pending |
| `ZYL-SUP-020` | Simulator import-time ES client & swallowed index error | Static; `[HEAD]` | **Medium** — import side effects & hidden failures | P3 | No | Log generator | Source-confirmed | `log_generator/simulate_attacks.py:17,24-27` | Module-level `Elasticsearch(...)` and bare `except Exception: pass`. | **`P13.06`** (P11) | Lazy client creation; explicit ES error propagation | Clean-import + error-surfacing unit test | OPEN | Pending |
| `ZYL-SUP-021` | Isolation Forest fits/predicts on same batch (2 features) | Static; `Pasted (5)` unavailable; `[HEAD]` | **High** *(if enabled as alert source)* | P2 | Conditional *(if enabled)* | ML anomaly detection | Source-confirmed | `agents/anomaly_agent.py:53-64` | Batch-local `fit_predict` on `ip_frequency`, `status_num`; no train/eval split or lifecycle. | **`P13.03`** (`P13.01`) | Disabled/shadow-only until proven lift on independent corpus with versioned artifacts | ML vs rules lift evaluation harness | OPEN | Pending |
| `ZYL-SUP-022` | Historical synthetic ransomware scores all Low (`38/100`) | Historical artifact; `[HEAD]` | **Medium** *(`High` if driving auto-escalation)* | P2 | Conditional | Risk policy | Source-confirmed *(artifact)* | `docs/reports/phase-6-detection-evaluation.md:58-70` | 10/10 modeled ransomware scenarios scored `38` (Low); 0 High / 0 Critical across 150 synthetic cases. | **`P13.02`** (P9, P12) | Calibrated versioned policy reviewed against hard negatives & explainable contributions | Risk calibration evaluation tests | OPEN | Pending |
| `ZYL-SUP-023` | Narrow CI scope, `fail_under = 0`, silent PG skip, missing scans | Static; `Pasted (4)` unavailable; `[HEAD]` | **High** — defects evade CI gates | P1 | Yes | CI/CD pipeline | Source-confirmed | `.github/workflows/ci.yml:44-53`, `pyproject.toml:58-59`, `tests/integration/test_postgres_role_privileges.py:31-34` | Only `src/zylar` linted/typed; coverage non-failing; PG tests skip if unreachable; no container/secret/dep scan. | **`P12.05`** (`P9.09` minimum gate) | Fail-closed PG, expanded lint/type, secret/dep/image scan, built-artifact smoke, coverage ratchet | CI workflow run evidence | OPEN | Pending |
| `ZYL-SUP-024` | Kibana reuses `elastic` password variable | Static; `Pasted (4)` unavailable; `[WT]` | **Medium** — monitoring profile auth failure | P2 | Conditional *(monitoring profile)* | Compose monitoring | Source-confirmed | `compose.yaml:225-226` | `kibana_system` configured with `ZYLAR_ELASTICSEARCH_PASSWORD` default. | **`P9.02`** (P8) | Dedicated `kibana_system` secret provisioned & injected | Monitoring profile Compose smoke test | OPEN | Pending |
| `ZYL-SUP-025` | No shared writable report storage across containers | Static; `Pasted (4)` unavailable; `[WT]` | **Medium** — worker reports invisible to API | P1 | Conditional *(multi-container)* | Compose storage | Source-confirmed | `compose.yaml:106-175` | Separate container filesystems with no shared `/app/reports` volume. | **`P9.02`** (`P10.06`) | Shared writable volume (UID 10001 perms) or DB-backed artifact recovery | Cross-container report visibility test | OPEN | Pending |
| `ZYL-SUP-026` | Dashboard zero-value fallbacks & API resource bounds | Static; `Pasted (5)` unavailable; `[HEAD]/[WT]` | **Medium** — misleading outage UI & client/query churn | P1 | Conditional | Dashboard / API | Source-confirmed | `dashboard/app.py:424-456`, `api/main.py:345,597` | Outages render `0` counts; hardcoded `size: 1000` in `/api/logs/recent`; new `ollama.Client` per readiness probe. | **`P9.05`** (`P11.04`, `P12.02`) | Unavailable states render explicitly; logs query bounded; clients reused | Outage-state UI test + API bound test | OPEN | Pending |

---

## 4. Subordinate Child Criteria (Multi-Defect Parent Findings)

No parent ID is renumbered. A parent closes only when **all** mandatory child records are `VERIFIED` / `CLOSED`.

| Parent | Child ID | Distinct Concern | Owner WP | Gate Type |
| :--- | :--- | :--- | :---: | :--- |
| `ZYL-SUP-003` | `003-A` | API healthcheck path (`/health/ready` or `/health/live`) | `P9.02` | Deployment |
| `ZYL-SUP-003` | `003-B` | Prometheus scrape path (`/metrics`) | `P9.02` / `P12.04` | Observability |
| `ZYL-SUP-006` | `006-A` | Remove auto-login & bootstrap password from UI state | `P9.05` | Security |
| `ZYL-SUP-006` | `006-B` | Token expiry, 401, logout & credential-change invalidation | `P9.05` | Auth / Session |
| `ZYL-SUP-008` | `008-A` | Missing `RiskPolicy` category lookup method (`AttributeError`) | `P9.05` | Functional |
| `ZYL-SUP-008` | `008-B` | Sanitized UI error rendering (no raw exception strings) | `P9.05` | Security / Disclosure |
| `ZYL-SUP-009` | `009-A` | Reject missing/placeholder credentials in staging/prod scripts | `P9.01` / `P9.04` | Security |
| `ZYL-SUP-009` | `009-B` | Replace SQL string substitution with safe `psycopg.sql` | `P9.04` | Security |
| `ZYL-SUP-009` | `009-C` | Canonical `.lower()` username normalization & advisory-locked idempotency | `P9.04` | Correctness / Concurrency |
| `ZYL-SUP-009` | `009-D` | Redacted error logging in admin scripts | `P9.04` | Security / Disclosure |
| `ZYL-SUP-010` | `010-A` | Explicit JWT `require` claims (`exp`, `iat`, `sub`, `iss`, `aud`) | `P9.03` | Security |
| `ZYL-SUP-010` | `010-B` | Documented disabled-user token revocation policy | `P9.03` | Auth / Security |
| `ZYL-SUP-010` | `010-C` | Canonicalized `LoginThrottler` keys & multi-process note | `P9.03` | Security / Availability |
| `ZYL-SUP-011` | `011-A` | Fix `audit_logs` smoke-test SQL + schema/role parity | `P10.07` *(min)* / `P12.06` | Reliability / Recovery |
| `ZYL-SUP-011` | `011-B` | Remove plaintext DB passwords from CLI args (`PGPASSFILE`) | `P10.07` *(min)* / `P12.06` | Security |
| `ZYL-SUP-011` | `011-C` | Bounded subprocess timeouts & redacted stderr | `P10.07` *(min)* / `P12.06` | Reliability / Disclosure |
| `ZYL-SUP-013` | `013-A` | Incident ID allowlist, resolved path containment & symlink rejection | `P9.08` | Security |
| `ZYL-SUP-013` | `013-B` | Atomic temp-file write + `PENDING/AVAILABLE/FAILED` recovery state | `P10.06` | Reliability |
| `ZYL-SUP-013` | `013-C` | Unicode-capable PDF font & long-text wrapping | `P10.06` | Functional |
| `ZYL-SUP-013` | `013-D` | Bounded/paginated `/api/reports` listing & surfaced errors | `P12.02` | Resource / Performance |
| `ZYL-SUP-014` | `014-A` | Rule-specific FP/FN fixes (port scan, brute force, spray, ransomware, dedup, unknown) | `P9.07` | Functional |
| `ZYL-SUP-014` | `014-B` | Unify deterministic fallback classifier contract | `P11.05` | Architecture |
| `ZYL-SUP-014` | `014-C` | Independent hard-negative evaluation metrics | `P13.05` | Evaluation |
| `ZYL-SUP-015` | `015-A` | Align `source` (128) vs `event_source` (64) schema contract | `P9.06` | Validation |
| `ZYL-SUP-015` | `015-B` | Single canonical SHA-256 event hashing helper | `P10.02` / `P11.03` | Identity |
| `ZYL-SUP-016` | `016-A` | Enforce `max_workflow_concurrency` protective limit in API | `P9.06` | Availability / Security |
| `ZYL-SUP-016` | `016-B` | Eliminate duplicate node runs & per-call graph compile | `P11.02` | Efficiency / Architecture |
| `ZYL-SUP-017` | `017-A` | LLM-independent deterministic `idempotency_key` (no UUID fallback) | `P10.02` | Integrity |
| `ZYL-SUP-017` | `017-B` | Authoritative persisted `incident_id` returned on deferred persist & reports | `P10.02` / `P10.06` | Integrity |
| `ZYL-SUP-023` | `023-A` | Fail-closed PG integration & mandatory collection check | `P9.09` | CI Gate |
| `ZYL-SUP-023` | `023-B` | Expanded lint/type scope, security/image scans & coverage ratchet | `P12.05` | CI Gate |
| `ZYL-SUP-026` | `026-A` | Truthful Unavailable/Degraded UI (no zero fallback counters) | `P9.05` | Operational UX |
| `ZYL-SUP-026` | `026-B` | Bounded `/api/logs/recent` query & managed Ollama/ES client reuse | `P11.04` / `P12.02` | Resource / Performance |

---

## 5. Reconciliation Policy

When the original 38-finding audit and `Pasted markdown (3/4/5).md` become available: import verbatim with checksums, compare evidence line-by-line, mark exact matches `DUPLICATE` referencing canonical ID, and retain distinct defects as `ZYL-SUP-*`. **Revalidate `[WT]` file hashes before Phase 9 editing** (fingerprints stored in the sanitized Phase 8 evidence bundle).
