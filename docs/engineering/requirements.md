# Zylar — Engineering Requirements Baseline

**Status:** Phase 8 corrective baseline. Functional requirements map to modular-monolith scope. **Numerical performance and recovery targets remain provisional (`Proposed — pending workload definition, stakeholder approval, and Phase 12 validation`).** Do not treat any target below as achieved or as an approved production SLA.

---

## 1. Functional Requirements Traceability Matrix (`P0-R20`)

| ID | Area | Externally Observable Contract | Primary WP | Verification Method | Acceptance Criterion | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `FR-01` | Configuration | `ZYLAR_`-prefixed typed config; separate bind host from client URL; reject missing/placeholder secrets in staging & production | `P9.01` | Unit + startup negative tests | Unsafe/missing prod/staging secrets abort startup; dashboard uses `ZYLAR_API_URL` | Pending |
| `FR-02` | Deployment | Reproducible fresh and existing-volume Compose boot for core services (`postgres`, `elasticsearch`, `migration`, `bootstrap-admin`, `api`, `worker`, `dashboard`) | `P9.02`, `P12.07` | Fresh & existing-volume Compose smoke tests | Zero manual DB intervention; all required healthchecks healthy | Pending |
| `FR-03` | Authentication & Disablement | Verified HS256 JWT (`ZYLAR_AUTH_SIGNING_KEY`, `iss`, `aud`, `exp`, `iat`, `sub`); explicit token lifetime; documented disabled-user revocation policy (immediate lookup vs bounded expiry); canonicalized login throttle | `P9.03` | Negative auth/RBAC API tests | Expired, forged, wrong `aud`/`iss`, missing claims, disabled user (per policy), and casing-variant throttle attempts rejected | Pending |
| `FR-04` | Authorization & Roles | Explicit endpoint-to-role matrix (`admin`, `analyst`, `viewer`) enforced on every protected route (incl. reports); least-privilege PG roles (`zylar_migration`, `zylar_app`, `zylar_read`) on fresh DB boot | `P9.03`, `P9.04` | API permission matrix + fresh-order PG privilege tests | Every protected route allows only authorized roles; `zylar_app` cannot DDL/DELETE/`users.role`; `zylar_read` excludes `hashed_password` | Pending |
| `FR-05` | Dashboard | Explicit operator login; no bootstrap secret in UI state; session cleared on 401/expiry/logout/credential change; truthful unavailable/degraded states (no misleading `0`); safe rendering | `P9.05` | Dashboard unit + UI behavior tests | Empty login inputs; outages show Unavailable; missing `risk_category` renders safely; no raw exceptions | Pending |
| `FR-06` | Ingestion, Ordering & Limits | At-least-once delivery; bounded batch/payload sizes; canonical event schema aligned with PG column lengths; deterministic equal-timestamp ordering; explicit late-event, duplicate, and poison-batch handling | `P9.06`, `P10.04` | Boundary + late-event + pagination integration tests | Empty/max/oversized batches handled explicitly; equal timestamps never drop rows silently; invalid events quarantined to DLQ | Pending |
| `FR-07` | Incident Lifecycle & Replay | Explicit states (`NEW`, `TRIAGED`, `INVESTIGATING`, `RESOLVED`, `CLOSED`, `FALSE_POSITIVE`), valid transitions, recurrence rules, and replay returning existing authoritative `incident_id` | `P10.01`, `P10.02` | Concurrent PG replay + rollback injection tests | Zero partial commits; replayed identical batch yields same authoritative ID and unchanged counts | Pending |
| `FR-08` | Detection | Deterministic rules for brute force, password spraying, port scan (requiring rejection evidence), and contextual ransomware indicators; duplicate-event dedup; missing entities never bucketed blindly | `P9.07`, `P13.05` | Rule regression suite + independent eval corpus | Hard-negative fixtures avoid FP; spray/attack fixtures trigger accurately; duplicate copies do not amplify counts | Pending |
| `FR-09` | Risk Scoring | Versioned, deterministic, explainable weighted policy; confidence separated from impact; explicit handling of missing evidence (no fabricated defaults) | `P9.05`, `P13.02` | Unit + calibration eval tests | Policy version & factor breakdown persisted; severity escalation policy reviewed against hard negatives | Pending |
| `FR-10` | Reporting | Authoritative data in PG; derived JSON/PDF artifacts with schema version, `PENDING`/`AVAILABLE`/`FAILED` state, path containment/symlink rejection, atomic write, Unicode rendering, retention/ownership/access policy, bounded listing | `P9.08`, `P10.06`, `P12.02` | Security + atomic write + Unicode + crash-recovery + pagination tests | Traversal/symlinks rejected; concurrent readers never see torn files; post-commit crash artifacts regenerable | Pending |
| `FR-11` | Enrichment & Degraded Mode | Optional local Ollama enrichment executes **post-commit**, strictly advisory, prompt-injection contained, minimized input, strict typed schema, bounded deadline/circuit breaker, deterministic fallback on outage | `P9.08`, `P10.05`, `P13.04` | Injection, schema-rejection & outage fault-injection tests | Unavailable/malformed/slow Ollama never blocks deterministic commit or executes actions | Pending |
| `FR-12` | Observability | Verified `/health/live`, `/health/ready`, `/metrics`, worker `:9102/{metrics,healthz,livez}`, bounded-cardinality labels, structured sanitized logs | `P9.02`, `P12.04` | Container probe + Prometheus scrape + label audit | Scrape returns HTTP 200; no raw IDs/usernames/logs in labels; secrets redacted | Pending |
| `FR-13` | Recovery & Retention | Consistent backup/restore across PG, ES (`zylar-logs`), artifacts, config, and vault secrets; defined retention policies for raw events, incidents, audit logs, and DLQ | `P10.07` *(min)*, `P12.06` | Isolated DR drill + retention verification | Backup/restore verified with data/schema/role parity & zero CLI credential leaks; retention policy approved before prod | Pending |
| `FR-14` | ML Lifecycle & Influence | Separate train/calibration/eval splits; versioned artifacts; drift monitoring; **no independent incident creation or severity escalation while unvalidated** (disabled/shadow-only unless proven lift) | `P13.01`, `P13.03` | Independent eval harness comparing ML vs rules | Disabling ML leaves deterministic outputs unchanged; enabled only with documented lift | Pending |
| `FR-15` | Audit Completeness | Mandatory `audit_logs` records (`timestamp`, `actor`, `action`, `correlation_id`, `details`) for auth-admin, incident state, workflow, and authorized manual ops | `P9.03`, `P10.01`, `P12.08` | Audit persistence & sanitization tests | Append-only enforced; sensitive keys/URL creds redacted; external CLI ops logged in change management | Pending |
| `FR-16` | Telemetry Data Privacy | Minimize sensitive payloads retained or forwarded to LLM; redact secrets/PII before prompts, logs, audit details, and reports | `P9.08`, `P13.04` | Redaction & prompt-minimization regression tests | Known secret patterns stripped before leaving trust boundary | Pending |

---

## 2. Mandatory Correctness Invariants

| Invariant | Required Value | Verification Phase |
| :--- | :--- | :--- |
| Partial committed incident lifecycles | **Zero** | `P10.01`, `P10.08` |
| Unintended duplicate incidents on replay | **Zero** | `P10.02`, `P10.08` |
| LLM authority over identity, auth, state, or execution | **None** | `P9.08`, `P10.02`, `P13.04` |
| Unvalidated ML authority over classification/severity | **None** | `P13.03` |
| Unresolved release-blocking security defects | **Zero** | `P9`, `P12` |

---

## 3. Non-Functional Requirements (`P0-R21`)

> [!NOTE]
> **Proposed — pending workload definition, stakeholder approval, and Phase 12 validation.** Do not invent missing numerical targets or treat `24 h` RPO as an approved production SLA (it may be acceptable for a demo/non-critical deployment but insufficient for stricter SOC environments).

| Metric | Target | Approval / Validation Phase | Current Status |
| :--- | :--- | :--- | :---: |
| Normal API read p95 latency | ≤ 500 ms *(proposed)* | Phase 12 (`P12.01`) | `NOT EXECUTED` |
| Deterministic workflow p95 latency (max batch) | ≤ 2 s *(proposed)* | Phase 12 (`P12.01`) | `NOT EXECUTED` |
| Recovery Point Objective (PostgreSQL) | ≤ 24 h *(proposed)* | Stakeholder approval + `P12.06` | `NOT EXECUTED` |
| Recovery Time Objective (PostgreSQL) | ≤ 60 min *(proposed)* | Stakeholder approval + `P12.06` | `NOT EXECUTED` |
| Sustained / burst event throughput | `TBD` after workload definition | Phase 12 (`P12.01`) | `NOT EXECUTED` |
| Maximum ingestion lag & backlog recovery time | `TBD` after workload definition | Phase 12 (`P12.01`) | `NOT EXECUTED` |
| API error rate & availability objective | `TBD` after deployment profile | Stakeholder approval + `P12.01` | `NOT EXECUTED` |
| Max worker memory & DB connection budget | `TBD` *(prod check currently ≤ 50 total conns)* | Phase 12 (`P12.01`, `P12.03`) | `NOT EXECUTED` |
| Maximum report artifact size | `TBD` | Phase 10 (`P10.06`) / Phase 12 (`P12.02`) | `NOT EXECUTED` |
| Retention: raw events, incidents, audit logs, DLQ | `TBD` | Stakeholder approval + Phase 12 | `NOT EXECUTED` |
| Detection FPR / FNR (by attack class) | `TBD` from operational cost | Phase 13 (`P13.05`) | `NOT EXECUTED` |
| LLM total enrichment deadline | `TBD` *(currently reuses 10s)* | Phase 10 (`P10.05`) | `NOT EXECUTED` |
| Overall line-coverage ratchet target | 80% eventual *(invariants tested regardless)* | Phase 12 (`P12.05`) | `FAIL` (`fail_under = 0`) |

---

## 4. Benchmark & Measurement Methodology (`P12.01`)

Every future benchmark must record: (1) deployment profile (single-host Compose vs dedicated host; Ollama on/off; TLS on/off), (2) hardware & exact software/container versions, (3) non-secret `ZYLAR_` configuration, (4) dataset size, benign/attack mix, payload sizes, burst profile, seed & commit SHA, (5) concurrency, worker count, warmup & run duration, and (6) raw p50/p95/p99 latencies, error rates, DB active/waiting connections, CPU/RAM peak & steady state, and measured backup/restore elapsed times.
