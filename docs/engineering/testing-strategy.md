# Zylar — Testing & QA Strategy

**Baseline:** Phase 8 (`phase-7.9-p0-operational-hardening` @ `7dc5102`)  
**Status:** Strategy updated per independent Phase 8 review. **Application tests were NOT executed in Phase 8.**

---

## 1. Core Testing Principles

1. **Test real production code:** Call actual detection, scoring, workflow, API, and persistence implementations — never re-implement formulas inside tests.
2. **Real PostgreSQL semantics:** SQLite cannot verify `FOR UPDATE` locking, role/column grants, `JSONB`, UUID defaults, or production Alembic migrations.
3. **Strict isolation:** Disposable databases/directories per test; zero mutation of shared operational databases or checked-in `reports/`.
4. **Negative & boundary coverage:** Explicitly test auth failures, disabled users, oversized/empty/malformed inputs, duplicate IDs, expired leases, rollbacks, traversal/symlinks, and prompt injections.
5. **True concurrency:** Concurrent worker/lease tests must use concurrent DB connections/subprocesses — never sequential simulations.
6. **Determinism & seeds:** Fixed seeds for synthetic datasets and reproducible fixtures.
7. **Fail-closed CI & mandatory collection (`P0-R22`):** Required integration suites must **fail** when PostgreSQL or target infrastructure is missing (no silent `skipif`) **and** CI must assert non-zero expected test collection (`--collect-only` count check or expected-node assertion) so misconfigured filters cannot silently pass with 0 tests collected.
8. **Built-artifact testing (`P0-R27`):** Verify the **built wheel** (installed outside the repo CWD) and **built container images**, not only the source checkout.
9. **Honest evidence disclosure:** Record exact command, exit code, passed/failed/skipped counts, skip reasons, and commit SHA. Never report skipped or unexecuted checks as `PASS`.

---

## 2. Verification Matrix (Phase Entry Requirements)

*Checkmarks (`✓`) indicate **required verification from that phase onward**, not currently passing tests.*

| Test Category | P8 | P9 | P10 | P11 | P12 | P13 |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: |
| Documentation links, safety & fact checks | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Unit tests | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| API contract & permission-matrix tests | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| Authentication / RBAC negative tests | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| PG privileges (fresh-boot order, fail-closed) | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| Built wheel & container startup smoke | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| Prompt-injection & report security tests | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| Transaction rollback injection | — | — | ✓ | ✓ | ✓ | ✓ |
| Concurrent PG worker / lease fencing | — | — | ✓ | ✓ | ✓ | ✓ |
| Idempotency & replay tests | — | — | ✓ | ✓ | ✓ | ✓ |
| Migration preservation & min backup/restore | — | — | ✓ | ✓ | ✓ | ✓ |
| Worker crash recovery & fault injection | — | — | ✓ | ✓ | ✓ | ✓ |
| Load & resource-limit benchmarking | — | — | — | — | ✓ | ✓ |
| Full cross-store backup & restore DR drill | — | — | — | — | ✓ | ✓ |
| Independent ML/detection evaluation | — | — | — | — | — | ✓ |

---

## 3. Disposable PostgreSQL Isolation Specification (`P0-R23`)

- **Naming:** `zylar_test_<scope>_<8-hex-uuid>` (validated regex `^[a-z0-9_]+$`).
- **Safety guard:** Reject names matching active/production DB names (`zylar_db`, `*prod*`, `*live*`) before any `DROP`/`CREATE`.
- **Provisioning & credentials:** Admin maintenance URL supplied via CI secret or local test env (never committed literals; never log credentials).
- **Schema setup:** For fresh-DB privilege tests (`ZYL-SUP-005`), run initialization in **production boot order** (`00_init_roles.sql` + `alembic upgrade head` + any post-migration grant step) rather than reversing the order.
- **Teardown:** Terminate remaining test connections and `DROP DATABASE IF EXISTS <test_db>` in fixture `finally` block (with optional `--keep-failed-db` for local debugging only).
- **Zero shared state:** Never mutate `zylar_db` or rely on rows left by another test.

---

## 4. API Endpoint-to-Role Permission Matrix (`P0-R26`)

Every Phase 9+ API test suite must verify **both allowed and denied** cases (unauthenticated `401`, invalid/expired/wrong-`aud`/disabled token `401`, unauthorized role `403`, authorized role `200`/`422` validation):

| Endpoint | Unauth | `viewer` | `analyst` | `admin` | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `POST /api/auth/token` | Public *(throttled)* | — | — | — | Canonicalized throttle key; anti-enumeration error |
| `GET /health/live` | Public | Public | Public | Public | No secrets |
| `GET /health/ready` | Public | Public | Public | Public | No secrets/URLs; 503 if critical dep down |
| `GET /metrics` | Policy TBD *(internal)* | — | — | — | Restrict exposure at network/proxy layer in prod |
| `GET /api/ingestion/status` | `401` | Allowed *(verify policy)* | Allowed | Allowed | Sanitized `last_error` |
| `GET /api/threat-graph` | `401` | Allowed *(verify policy)* | Allowed | Allowed | Bounded query params |
| `POST /api/workflow/run` | `401` | `403` | Allowed | Allowed | Bounded batch + `max_workflow_concurrency` |
| `GET /api/logs/recent` | `401` | Allowed *(verify policy)* | Allowed | Allowed | Bounded query size & time window |
| `GET /api/reports` | `401` | Allowed *(verify policy)* | Allowed | Allowed | Bounded/paginated; access control confirmed |
| `GET /api/offenders` | `401` | Allowed *(verify policy)* | Allowed | Allowed | Bounded `limit` |

---

## 5. Dependency Fault-Injection & Phase 10 Minimum Reliability Scenarios (`P0-R25`)

| Failure / Scenario | Expected Result (Verify in P10 `P10.08` / P12) |
| :--- | :--- |
| Worker killed before transaction commit | Zero partial durable incident state; previous watermark intact |
| Worker killed immediately after commit | Replay returns existing authoritative `incident_id`; zero duplicates |
| Worker killed before report publication | Durable incident intact; artifact status `PENDING`/`FAILED` & regenerable |
| Lease expires during analysis | Stale worker fails fencing check (`StaleLeaseError`); cannot commit |
| Transaction blocks waiting on checkpoint `FOR UPDATE` lock until lease expires / insufficient commit headroom / statement overrun (`P0-F02`, Finding C) | Post-lock `clock_timestamp()` + headroom check + `(lease_owner, lease_generation)` fencing aborts transaction cleanly, or `lock_timeout`/`statement_timeout` cancels before `COMMIT` |
| Two concurrent workers compete for stream | Only valid lease owner advances checkpoint monotonically |
| Active lease + elapsed `next_retry_at` / missing expiry / `PROCESSING` with `lease_owner IS NULL` & unexpired or `NULL` expiry (`P0-F01`, Finding B) | Acquisition rejected per combined status/ownership/expiry/cooldown predicate & truth table in `target-state.md` §4.1 |
| Two processes regenerate same report / stale enrichment / same-version conflicting bytes (`P0-F06`, Finding D) | Concurrent temp files do not collide; stale versions rejected; same-version identical SHA-256 is idempotent no-op; same-version differing bytes rejected/conflict logged |
| Crash after atomic rename before DB status update (`P0-F06`) | Reconciliation validates artifact integrity and promotes `AVAILABLE` or regenerates safely |
| JSON succeeds while PDF fails (`P0-F06`) | Independent per-format `json_status`/`pdf_status` accurately reflect partial availability |
| Elasticsearch unavailable / times out | Bounded retry with backoff; checkpoint uncorrupted |
| Ollama unavailable / slow / malformed JSON | Bounded deadline + circuit breaker; deterministic processing unaffected |
| PostgreSQL drops mid-transaction / commit uncertain | Complete rollback or safe replay recovery with zero duplicates |
| Identical event batch replayed | Same authoritative `incident_id`; unchanged recurrence/risk history |
| Events share identical timestamps | Stable compound-cursor pagination; zero silently dropped events |
| Report storage full / read-only / symlink | Durable incident retained; traversal rejected; artifact failure observable |
| Migration verification fails | Unverified migration not committed/published as successful |

---

## 6. Test Layout, Markers & Coverage Ratchet (`P0-R24`)

- **Markers (introduced incrementally in `P9.09`, consolidated in `P11.06`):** `unit`, `api`, `integration`, `postgres`, `slow`, `evaluation` (enforced with `--strict-markers`).
- **Layout consolidation (`P11.06`):** `tests/{conftest.py,fixtures,unit,api,integration,evaluation}/` (absorb legacy root `tests/test_anomaly.py`, `tests/test_settings.py`).
- **Coverage ratchet policy:**
  1. Currently `pyproject.toml:58-59` sets `fail_under = 0` (`ZYL-SUP-023`).
  2. Measure an honest baseline across runtime packages (not `src/zylar` alone) in `P9.09`.
  3. Set CI `fail_under` to baseline (no regression allowed) and ratchet upward per phase toward an eventual **80%** line-coverage floor.
  4. Coverage percentage never substitutes for explicit verification of critical invariants in Sections 4 and 5.

---

## 7. Known Current Test Gaps (Phase 8 Baseline)

- `tests/integration/test_postgres_role_privileges.py:61-67` reverses fresh-DB boot order (`alembic` before `00_init_roles.sql`), masking `ZYL-SUP-005`.
- `tests/integration/test_postgres_role_privileges.py:31-34` silently skips when PostgreSQL is unreachable (`ZYL-SUP-023`).
- `.github/workflows/ci.yml:44-47` checks `src/zylar` only; no built-image/wheel test or security scan exists.
- Full audit of tautological mocks, shared FastAPI test state, and sequential-vs-concurrent worker tests remains `Unverified` (pending `P9.09`, `P10.08`, `P11.06`).
