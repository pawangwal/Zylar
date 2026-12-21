# Zylar Secrets Management and Security Policy

**Version:** 1.2 (Phase 8 corrective pass — 2026-12-20)  
**Effective Date:** 27 October 2026 *(reconciled against live source on 2026-12-20; runtime controls remain subject to Phases 9–12 verification)*  
**Scope:** Development, Testing, CI/CD, and Production Deployments

> [!WARNING]
> This policy describes both **intended controls** and **known unresolved gaps** tracked in [remediation/findings-register.md](remediation/findings-register.md). Do **not** treat checklist items below as proof of runtime enforcement until verified in Phases 9–12.

---

## 1. Secrets Management Principles

Zylar enforces a strict separation between configuration, credentials, and source code. No secret or credential may enter source code, version control history, log messages, test fixtures, Docker build contexts, or distribution packages.

### Credential Classification and Placement

| Value | Local Development (`.env`) | GitHub Actions CI | Production Deployment | Source Code |
| --- | --- | --- | --- | --- |
| **PostgreSQL Password / Connection URL** | Local `.env` | Disposable CI credentials only (service container or `secrets.token_hex()` / `openssl rand -hex`, masked; **no GitHub Secret required**) | Production Secrets Vault / Runtime Injection | **Never** *(except explicitly disposable CI service-container init creds)* |
| **JWT Signing Key (`ZYLAR_AUTH_SIGNING_KEY`)** | Local `.env` (randomly generated) | Disposable per-run generated key (masked; **no GitHub Secret required**) | Key Management Service / Injected Secret | **Never** |
| **Bootstrap Admin Password (`ZYLAR_BOOTSTRAP_ADMIN_PASSWORD`)** | Local `.env` | Ephemeral disposable test fixture account only (masked) | Securely bootstrapped / Injected Secret | **Never** |
| **Elasticsearch Credentials** | Local `.env` (if auth enabled) | Disposable per-run generated password (masked; **no GitHub Secret required**) | Vault / Managed secret injection | **Never** |
| **External API / Registry / Deployment Credentials** | Local `.env` (if applicable) | **GitHub Actions Secrets / Environment Secrets / OIDC** *(none required for Phase 9 PR CI)* | Production Secrets Vault / OIDC | **Never** |
| **Ollama URL & Model Name** | Configuration default / `.env` | Workflow Variable / `.env` | Environment Variable | Defaults permitted |
| **Public Service Hosts & Ports** | Configuration default / `.env` | Workflow Variable | Environment Variable | Defaults permitted |
| **Test Fixture Credentials** | In-memory dummy fixtures (`test_security.py`) | Ephemeral disposable accounts | Never used in production | Acceptable if unmistakably non-production |

> [!WARNING]
> A URL is not harmless configuration if it contains credentials. For example, `postgresql://user:password@host/db` contains a plaintext password and must be handled strictly as a secret.

---

## 2. Application-Level Security Controls

1. **Typed Settings (`src/zylar/core/settings.py`):**
   - All runtime settings are loaded exclusively through Pydantic BaseSettings with the `ZYLAR_` prefix. No ad-hoc `os.getenv()` calls are permitted across routes or agents.
2. **Fail-Fast Production Validation:**
   - In `production` environment (`ZYLAR_ENVIRONMENT=production`), `Settings.validate_production_secrets` validates that:
     - `ZYLAR_AUTH_SIGNING_KEY` is not a known placeholder and is >= 32 characters long. *(Known blocker `ZYL-SUP-001`: `compose.yaml:122` currently passes `ZYLAR_JWT_SECRET` instead.)*
     - `ZYLAR_BOOTSTRAP_ADMIN_PASSWORD` is not a known placeholder and is >= 12 characters long. *(Known gap `ZYL-SUP-009`: `scripts/bootstrap_admin.py` and `scripts/setup_postgres_roles.py` bypass this validator.)*
     - `ZYLAR_DATABASE_URL` uses a PostgreSQL scheme, has non-placeholder credentials, and password length >= 8.
     - `ZYLAR_ELASTICSEARCH_URL` uses `https://` without embedded credentials, `ZYLAR_ELASTICSEARCH_VERIFY_CERTS=true`, and supplies either `ZYLAR_ELASTICSEARCH_API_KEY` or `ZYLAR_ELASTICSEARCH_USERNAME` + `ZYLAR_ELASTICSEARCH_PASSWORD` (mutually exclusive).
   - *Gap:* `staging` is not currently a valid literal in `Settings.environment` (`"development" | "test" | "production"`), and admin CLI scripts (`bootstrap_admin.py`, `setup_postgres_roles.py`) accept fallback defaults outside Pydantic settings (`ZYL-SUP-009`).
3. **Diagnostic Redaction:**
   - Error handlers and logging pipelines must never output raw authentication headers, bearer tokens, full connection strings with passwords, or unsanitized payloads.
4. **Least-Privilege Docker Builds:**
   - `.dockerignore` excludes `.env`, `.venv`, `.git`, test databases, caches, and report files from entering container image layers.
5. **Elasticsearch Security Boundary (Authentication vs TLS):**
   - **Authentication** (`xpack.security.enabled=true`, `basic_auth` or `api_key`) and **Transport Security (TLS)** (`xpack.security.http.ssl.enabled=true`, `ZYLAR_ELASTICSEARCH_VERIFY_CERTS=true`, `ZYLAR_ELASTICSEARCH_CA_CERTS`) are **distinct controls**; enabling authentication alone does **not** encrypt traffic.
   - `elk_setup/docker-compose.yml` is for local development only. Root `compose.yaml:55-65` enables `xpack.security.enabled=true` with HTTP (`ssl.enabled=false`) and currently uses an unauthenticated healthcheck (`ZYL-SUP-004`). Production/shared deployments require **both** authentication **and** TLS certificate verification plus isolated networks.
   - Default index name is `zylar-logs` (`ZYLAR_ELASTICSEARCH_INDEX`).
6. **Reverse Proxy and IP Forwarding Trust Boundary:**
   - The API verifies `X-Forwarded-For` headers exclusively when the immediate connecting peer matches an IP in `ZYLAR_TRUSTED_PROXIES` (defaults to loopback `127.0.0.1`, `::1`). Untrusted connections use the socket peer IP, preventing client header spoofing.
7. **Thread-Safe Throttling & Sanitized Audit Logging:**
   - Authentication brute-force attempts are bounded by a thread-safe `LoginThrottler` using `threading.RLock()` and bounded memory pruning. *(Known gap `ZYL-SUP-010`: `api/main.py` currently passes un-normalized `req.username` as throttle key.)*
   - Audit log details use recursive sanitization (`sanitize_audit_details`) to redact sensitive keys (`[REDACTED]`) and URL passwords (`***`) when invoked.
8. **PostgreSQL Role Segregation Status:**
   - Least-privilege role SQL exists in `scripts/sql/00_init_roles.sql` (`zylar_migration`, `zylar_app`, `zylar_read`), defining DML-only grants (no `DELETE` for `zylar_app`), column-restricted `users` inserts/updates (excluding `role`), and `users_public_view` (excluding `hashed_password`) for `zylar_read`.
   - **Unresolved blocker (`ZYL-SUP-005`):** On fresh database boot, `scripts/sql/init-postgres.sh` executes `00_init_roles.sql` *before* Alembic creates tables, leaving `zylar_app`/`zylar_read` with zero table grants. Fix and live fresh-boot verification are assigned to Phase 9 (`P9.04`, `P9.09`).
9. **Known Unresolved Security Gaps (Phase 9 Scope):**
   - Dashboard exposes bootstrap password defaults and auto-authenticates (`ZYL-SUP-006`).
   - JWT disabled-user check & explicit `require` claims incomplete; un-normalized login throttle keys (`ZYL-SUP-010`).
   - LLM prompt-injection exposure & unvalidated mitigation elements (`ZYL-SUP-012`).
   - Report path containment, non-atomic writes, unbounded listing (`ZYL-SUP-013`).
   - Backup drill passes plaintext DB passwords in CLI arguments and logs raw stderr (`ZYL-SUP-011`).

---

## 3. Secret Rotation Procedures

### JWT Signing Key Rotation
1. Generate a new high-entropy 256-bit secret:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
2. Update the secret in the runtime environment / vault (`ZYLAR_AUTH_SIGNING_KEY`).
   - Note: Zero-downtime rotation is **unsupported/unverified** (single active key/password); use controlled maintenance-window rotation per [runbooks/secret-rotation-and-credential-hygiene.md](runbooks/secret-rotation-and-credential-hygiene.md).
3. Note: Rotating the key immediately invalidates all active JWT tokens, requiring users and services to re-authenticate. (Key-ring rollover with dual-key validation may be introduced if zero-downtime rolling expiration is required in high-availability deployments).

### Database Credential Rotation
1. Quiesce runtime consumers (`api`, `worker`) inside an approved maintenance window.
2. Rotate credentials interactively via protected admin session (`\password <role>` in `psql` — never CLI arguments or SQL history).
3. Update the secret store / vault and recreate dependent containers so connection pools refresh.
4. Verify connectivity and rejection of old credentials before revoking prior vault versions.

---

## 4. Leaked Credential Incident Response

If a credential is accidentally committed to Git or exposed:

1. **Immediate Revocation:** Revoke or change the compromised secret immediately at the identity provider, database, or signing authority. Do not wait for code removal.
2. **Remove and Replace:** Remove the credential from active configuration and update `.env` or CI secret settings with a freshly generated secret.
3. **History Purge:** If pushed to remote Git repositories, rewrite Git history using `git-filter-repo` or BFG Repo-Cleaner to scrub the commit, coordinate with collaborators, and force-push sanitized branches.
4. **Exposure Audit:** Inspect CI run logs, artifact registries, and access logs for the affected service during the window of exposure.

---

## 5. Security Acceptance Checklist (Reconciled Phase 8 Status)

- [ ] **No real credentials in tracked source files or test fixtures.** *(`UNVERIFIED` in Phase 8 — secret scanning gate pending in P9.09/P12.05; fallback dev passwords exist in `scripts/bootstrap_admin.py` and `compose.yaml`.)*
- [ ] **`.env` is ignored and `.env.example` contains placeholders only.** *(`.env` intentionally not inspected in Phase 8; `.env.example` contains placeholders only.)*
- [ ] **No credentials embedded in Docker images or build artifacts.** *(`.dockerignore` configured; runtime image inspection pending in P9.02/P12.03.)*
- [x] **GitHub Actions uses least-privilege `contents: read` permissions and CI secret references.** *(Static check of `.github/workflows/ci.yml`.)*
- [ ] **Application & bootstrap scripts reject placeholder secrets outside development.** *(`PARTIAL` — `Settings` validates `production` only; `compose.yaml` env mismatch `ZYL-SUP-001` and admin scripts `ZYL-SUP-009` remain open.)*
- [ ] **Logs, CLI arguments, UI, and error responses redact credentials and tokens.** *(`FAIL` — gaps in `backup_and_restore_drill.py` `ZYL-SUP-011`, admin scripts `ZYL-SUP-009`, and `dashboard/app.py` `ZYL-SUP-006`/`008`.)*
- [ ] **PostgreSQL runtime and migration roles enforced on fresh DB boot.** *(`FAIL` — SQL exists in `scripts/sql/00_init_roles.sql`, but fresh-DB ordering leaves grants missing: `ZYL-SUP-005`.)*
- [x] **Secret rotation and leaked-credential response procedures documented.** *(See [runbooks/secret-rotation-and-credential-hygiene.md](runbooks/secret-rotation-and-credential-hygiene.md); commands `UNVERIFIED` until P12.08.)*
