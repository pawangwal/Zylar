# Zylar Security Architecture & STRIDE Threat Model

**Baseline:** `phase-7.9-p0-operational-hardening` @ `7dc5102e8f6981b6a8afa09cd49e3419e8a002b5` (dirty tree preserved)  
**Last Reconciled:** 2026-12-20 (Phase 8 corrective review pass)

> [!WARNING]
> **Evidence-stage discipline:** A `USER` directive in a Dockerfile or SQL `GRANT` text in a repository does **not** prove runtime enforcement. Every control below separates **Evidence Stage** (`Designed`, `Implemented`, `Source-confirmed`, `Runtime-verified`, `Failed`, `Not applicable`) from its security gap summary. **Zero controls are `Runtime-verified` in Phase 8** (no runtime execution performed).

---

## 1. Trust Boundaries

- **Trust Zone 0 (External Untrusted Input):** Client traffic, raw event telemetry (untrusted data — potential prompt/log injection), reverse proxies.
- **Trust Zone 1 (Frontend Ingress):** Streamlit Dashboard (`:8501`) and API consumers.
- **Trust Zone 2 (Application Runtime):** FastAPI (`:8000`) and Ingestion Worker (`:9102` internal).
- **Trust Zone 3 (Authoritative Store):** PostgreSQL 16 (`zylar_migration`, `zylar_app`, `zylar_read`).
- **Trust Zone 4 (Search Store):** Elasticsearch 8 (`zylar-logs`).
- **Trust Zone 5 (Optional Local Inference):** Ollama (`ZYLAR_OLLAMA_URL`).
- **Trust Zone 6 (Artifact Storage):** Local report filesystem (`reports/`).
- **Trust Zone 7 (Supply Chain & Operations):** Build contexts, Python packages, container images, CI secrets, privileged admin/DR scripts.

---

## 2. STRIDE Analysis & Granular Control Matrix

### 2.1 Spoofing

| ID | Threat | Attack Vector | Target Control | Evidence Stage | Gap / Linked Findings |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **S-01** | Operator Identity Spoofing | Forged/expired/malformed JWT | HS256 allowlist, `ZYLAR_AUTH_SIGNING_KEY` (≥ 32 chars), validated `iss`/`aud`/`exp`/`iat`/`sub`, explicit token lifetime & account-disablement policy | `Failed` | `compose.yaml:122` sends `ZYLAR_JWT_SECRET` (`ZYL-SUP-001`); missing explicit `require` claims & disabled-user revocation policy (`ZYL-SUP-010`) |
| **S-02** | Worker Impersonation | Rogue/stale worker commits watermark | `(lease_owner, lease_generation)` fencing enforced under `FOR UPDATE` at commit boundary using PG `NOW()` | `Source-confirmed` *(partial)* | Real concurrent PG failover/lease-expiry tests not yet executed (Phase 10 `P10.03`, `P10.08`) |
| **S-03** | Client IP Spoofing | Forged `X-Forwarded-For` header | Trust forwarding headers only when peer IP ∈ `ZYLAR_TRUSTED_PROXIES` (`api/main.py:213-225`) | `Source-confirmed` | Negative proxy tests & multi-process behavior unverified (Phase 9 `P9.03`) |
| **S-04** | Dashboard Auto-Admin Spoofing | Any visitor inherits cached admin session | Interactive login with empty inputs; session isolation; clear token on 401/expiry/logout/credential change | `Failed` | `dashboard/app.py:225-271` auto-authenticates with bootstrap secret (`ZYL-SUP-006`) |

### 2.2 Tampering

| ID | Threat | Attack Vector | Target Control | Evidence Stage | Gap / Linked Findings |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **T-01** | SQL Injection | Malicious input alters SQL | Parameterized SQLAlchemy ORM; safe `psycopg.sql` identifiers/literals in admin scripts | `Failed` *(admin script)* | ORM parameterized; `scripts/setup_postgres_roles.py:171-174` uses SQL string substitution (`ZYL-SUP-009`) |
| **T-02** | Stream Watermark Rewind | Delayed worker overwrites newer watermark | Monotonic compound cursor + conditional update guarded by `(lease_owner, lease_generation)` | `Source-confirmed` *(partial)* | Concurrent PG tests required in Phase 10 (`P10.03`) |
| **T-03** | Poison Event Injection | Malformed JSON/timestamps halt ingestion | Strict Pydantic validation + DLQ quarantine | `Source-confirmed` *(partial)* | Late-event & poison-batch policy refined in Phase 10 (`P10.04`) |
| **T-04** | Direct & Second-Order Prompt Injection | Malicious log `details` or upstream model output hijacks LLM | Treat logs & upstream outputs as untrusted data; size caps; strict typed schemas; deterministic decisions authoritative; **post-commit advisory-only** | `Failed` | Raw JSON interpolated in `classifier_agent.py:98-112` & `mitigation_agent.py:21-52`; unvalidated list elements (`ZYL-SUP-012`) |
| **T-05** | Report Path Traversal & Symlinks | Crafted incident ID or symlink writes outside `reports/` | Allowlist incident ID format, resolved directory containment, symlink rejection (`O_NOFOLLOW`/prefix check), atomic write | `Failed` | Direct path join in `agents/report_agent.py:171,213`; no symlink guard (`ZYL-SUP-013`) |
| **T-06** | Log Injection & Telemetry Tampering *(added)* | Control chars/newlines forge structured log entries or break downstream parsers | Structured JSON logging, bounded payload sizes, newline/control-char escaping | `Designed` *(unverified)* | Verify across API/worker/dashboard in Phase 11 (`P11.07`) & Phase 12 (`P12.04`) |

### 2.3 Repudiation

| ID | Threat | Attack Vector | Target Control | Evidence Stage | Gap / Linked Findings |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **R-01** | Denied Sensitive Action | Operator denies action or alters audit rows | Append-only `audit_logs` (`SELECT, INSERT` only for `zylar_app`), mandatory `actor`, `action`, `correlation_id`, `timestamp` | `Failed` *(fresh DB & DR)* | Fresh-DB grant ordering gap (`ZYL-SUP-005`); DR drill invalid SQL (`ZYL-SUP-011`); external CLI ops not auto-audited |
| **R-02** | Unauthorized Protected Action | Lower-privilege user invokes restricted route | Explicit endpoint-to-role matrix (`admin`, `analyst`, `viewer`) on every protected route (incl. report reads) | `Source-confirmed` *(partial)* | Complete negative RBAC matrix + disabled-user policy unverified (`ZYL-SUP-010`; `P9.03`, `P9.08`) |
| **R-03** | Unapproved Privileged Ops *(added)* | Unrecorded manual DB rewind, lease eviction, or destructive restore | Change ticket / authorization gate, compare-and-set SQL, row-count check, captured evidence | `Designed` | Runbooks reconciled in Phase 8; execution verification in Phase 12 (`P12.08`) |

### 2.4 Information Disclosure

| ID | Threat | Attack Vector | Target Control | Evidence Stage | Gap / Linked Findings |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **I-01** | Secret Leakage via CLI/Logs/Errors | Passwords in CLI args, logs, HTTP errors, diffs, or reports | `PGPASSFILE`/secret-manager injection, recursive redaction, sanitized errors | `Failed` | `backup_and_restore_drill.py:236-281` CLI passwords & raw stderr (`ZYL-SUP-011`); raw exceptions in `bootstrap_admin.py:147`, `setup_postgres_roles.py:243`, `dashboard/app.py:404` (`ZYL-SUP-008`, `009`) |
| **I-02** | Password Hash Exfiltration | Read-only role reads `users.hashed_password` | `zylar_read` granted `users_public_view` only; `REVOKE ALL ON users` | `Failed` *(fresh DB)* | `00_init_roles.sql` runs before Alembic on fresh boot (`ZYL-SUP-005`); test order masked gap |
| **I-03** | Elasticsearch Auth vs TLS & Superuser Reuse | Cleartext HTTP, `-k` TLS bypass, or `elastic` superuser used at runtime | Separate auth from verified HTTPS TLS (`ca_certs`, `verify_certs=True`); dedicated least-privilege runtime ES identity | `Failed` *(Compose)* | Compose runs HTTP + unauth healthcheck (`ZYL-SUP-004`), uses `elastic` superuser, reuses password for `kibana_system` (`ZYL-SUP-024`) |
| **I-04** | Dashboard Secret Exposure & XSS/Markdown | Bootstrap secret in UI state; untrusted Markdown/DOT rendered unsafely | Empty login inputs; escape/sanitize untrusted Markdown and Graphviz strings | `Failed` | `dashboard/app.py:254-264` (`ZYL-SUP-006`); full untrusted rendering audit pending (`P9.05`) |
| **I-05** | Sensitive Telemetry Sent to LLM *(added)* | Secrets/PII inside raw event `details` forwarded to LLM | Data minimization, secret/PII redaction before prompt construction, bounded payload size | `Designed` | Enforce in Phase 9 (`P9.08`) & Phase 13 (`P13.04`) |

### 2.5 Denial of Service (DoS)

| ID | Threat | Attack Vector | Target Control | Evidence Stage | Gap / Linked Findings |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **D-01** | DB Connection Exhaustion | Load exceeds pool budget | Process-specific pools (`api` + `worker` + 5 ≤ 50 prod check) | `Source-confirmed` | Unmeasured under concurrent load (Phase 12 `P12.01`) |
| **D-02** | Threat Graph Memory Blowup | Massive event window | Bounded limits (500 events, 250 nodes, 600 edges) | `Source-confirmed` *(partial)* | Runtime & truncation metadata verification pending (`P11.03`, `P12.02`) |
| **D-03** | Slow / Unavailable LLM DoS | Ollama stalls threads or lease window | Dedicated connect/read timeout, total deadline, circuit breaker, **post-commit execution** | `Failed` | No circuit breaker; reuses `10s` timeout (`ZYL-SUP-018`); currently inline before commit |
| **D-04** | Unbounded Workflow / Reports / Throttle | Concurrent `/api/workflow/run`, full-dir `reports/`, username-casing throttle bypass | Enforce `max_workflow_concurrency` in P9; bounded/paginated `/api/reports`; canonicalized bounded throttle (note: single-process memory only) | `Failed` | `ZYL-SUP-010`, `013`, `016`, `026` |

### 2.6 Elevation of Privilege

| ID | Threat | Attack Vector | Target Control | Evidence Stage | Gap / Linked Findings |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **E-01** | User Self-Promotion to Admin | `zylar_app` inserts `role='admin'` | Column-restricted `INSERT` excluding `role`; future-migration grant refresh | `Failed` *(fresh DB)* | Blocked by `ZYL-SUP-005` grant ordering & reversed test order |
| **E-02** | Database DDL / Audit Tampering | `zylar_app` drops/truncates/updates `audit_logs` | Zero DDL/`DELETE`/`TRUNCATE` for `zylar_app`; owner `zylar_migration` | `Failed` *(fresh DB)* | Same `ZYL-SUP-005` gap |
| **E-03** | Container Privilege Escalation | Compromised container runs as root or mutates image | Non-root UID 10001 verified at runtime, dropped caps, `no-new-privileges`, read-only rootfs where compatible | `Implemented` *(source only)* | Only `USER zylaruser` declared in Dockerfiles; runtime UID, caps, fs perms, network isolation unverified (`P12.03`) |
| **E-04** | Default Production Bootstrap Creds | Script falls back to hardcoded dev password | One-time privilege elevation, reject missing/placeholder creds in staging/prod, advisory lock, lowercase normalization | `Failed` | `scripts/bootstrap_admin.py:135` & `scripts/setup_postgres_roles.py:218-221` (`ZYL-SUP-009`) |
| **E-05** | Supply-Chain / Vulnerable Dependencies *(added)* | Compromised/vulnerable Python package or unpinned base image | Digest-pinned base images, dependency/secret/image scanning, clean build context, wheel/image smoke checks | `Failed` *(CI gap)* | No secret/dep/image scanning in `.github/workflows/ci.yml`; `Dockerfile.*` tags not digest-pinned (`ZYL-SUP-023`; `P12.03`, `P12.05`) |
