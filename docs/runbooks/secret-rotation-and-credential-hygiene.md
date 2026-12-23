# Secret Rotation & Credential Hygiene Runbook

> [!WARNING]
> **Verification Status: `UNVERIFIED` (commands and SQL not executed in Phase 8).** Operational verification is scheduled for Phase 12 (`P12.08`).
>
> **Zero-Downtime Notice:** **Zero-downtime credential rotation is currently `UNSUPPORTED` / `UNVERIFIED`** for PostgreSQL roles, Elasticsearch credentials, and `ZYLAR_AUTH_SIGNING_KEY` because no dual-credential overlap mechanism (dual-key JWT verification, overlapping DB roles, or automated hot reload) is implemented or tested. Use a **controlled maintenance window** unless dual-credential support is built and verified.

## 1. Secret Inventory & Boundaries

Source-confirmed validation thresholds (`src/zylar/core/settings.py`, `scripts/setup_postgres_roles.py`):
- `ZYLAR_AUTH_SIGNING_KEY`: >= 32 chars in `production` (`settings.py:232`).
- `ZYLAR_BOOTSTRAP_ADMIN_PASSWORD`: >= 12 chars in `production` (`settings.py:238`). *(Gap `ZYL-SUP-009`: `scripts/bootstrap_admin.py` bypasses this validator.)*
- `ZYLAR_DATABASE_URL` password: >= 8 chars in `production` (`settings.py:276`).
- `ZYLAR_ELASTICSEARCH_PASSWORD` / `API_KEY`: >= 8 chars in `production` (`settings.py:296,356`).
- `scripts/setup_postgres_roles.py`: >= 16 chars in `production`/`staging` (`MIN_PASSWORD_LENGTH_PRODUCTION = 16`).

### Secret Inventory

| Secret Variable | Dependent Services | Rotation Frequency *(proposed)* | Zero-Downtime Support |
| :--- | :--- | :--- | :--- |
| `ZYLAR_AUTH_SIGNING_KEY` | `api` *(note: `compose.yaml:122` currently passes wrong name `ZYLAR_JWT_SECRET`, `ZYL-SUP-001`)* | 90 days | **No** (rotating invalidates active JWTs) |
| `ZYLAR_APP_DB_PASSWORD` | `api`, `worker` (`zylar_app`) | 90 days | **No / Unverified** (maintenance window required) |
| `ZYLAR_MIGRATION_DB_PASSWORD` | `migration`, `bootstrap-admin` (one-shot jobs) | 90 days | **Batch-scoped** (no long-running daemon) |
| `ZYLAR_READ_DB_PASSWORD` | Audit / read-only clients (`zylar_read`) | 90 days | **No / Unverified** |
| `ZYLAR_ELASTICSEARCH_PASSWORD` | `elasticsearch`, `api`, `worker`, `simulator` *(also Kibana defect `ZYL-SUP-024`)* | 90 days | **No / Unverified** (maintenance window required) |
| `ZYLAR_BOOTSTRAP_ADMIN_PASSWORD` | One-shot `bootstrap-admin` only | One-time / post-bootstrap | N/A (rotate/disable after provisioning) |

---

## 2. Controlled PostgreSQL Role Password Rotation (Maintenance Window)

Changing a role password while `api` and `worker` are still configured with the old password causes **new connections to fail** (existing pooled connections may temporarily mask the failure until recycled). Execute inside a maintenance window:

### Prerequisites & Rollback Plan
- Approved maintenance window and operator ticket.
- New high-entropy secret stored in secrets manager (do **not** paste secrets into shell history or CLI flags).
- Rollback plan: retain reference to previous vault version until post-rotation verification passes; if verification fails, revert role password and secret store to the previous version and restart dependent services.

### Procedure
1. **Stop runtime consumers** (prevents partial auth failures and stale pool noise):
   ```bash
   docker compose stop api worker
   ```
2. **Rotate role password in PostgreSQL** using a protected admin session (`.pgpass` / vault-injected prompt — use `\password <role>` interactively in `psql` so the plaintext password does not enter SQL history or server logs):
   ```sql
   -- Inside interactive psql as privileged DB administrator:
   \password zylar_app
   \password zylar_migration
   \password zylar_read
   ```
3. **Update the secrets manager / runtime environment configuration** with the rotated credentials (`ZYLAR_APP_DB_PASSWORD`, `ZYLAR_MIGRATION_DB_PASSWORD`, `ZYLAR_READ_DB_PASSWORD`).
4. **Recreate dependent containers** so new connection pools load the updated secrets:
   ```bash
   docker compose up -d --force-recreate --no-deps api worker
   ```
5. **Verify health & pool refresh:**
   ```bash
   curl --fail --silent --show-error http://127.0.0.1:8000/health/ready
   docker compose exec api curl --fail --silent http://worker:9102/healthz
   ```
6. **Confirm old credentials are rejected** via an isolated connection test using a protected credential file (do not pass password on CLI) and revoke previous secret versions in the vault once verified.

---

## 3. JWT Signing Key Rotation

1. Confirm `ZYL-SUP-001` is fixed (`api` consumes `ZYLAR_AUTH_SIGNING_KEY`, not `ZYLAR_JWT_SECRET`).
2. Generate a new high-entropy secret (>= 32 chars) in the secrets manager / vault (do not log output).
3. Update the `ZYLAR_AUTH_SIGNING_KEY` input supplied to Compose (secret manager injection or protected env source — never commit or print it) before recreating the service.
4. Recreate `api` (`docker compose up -d --force-recreate --no-deps api`). All previously issued JWTs become invalid; operators must re-authenticate.
5. **Verify:** Confirm an old token receives HTTP `401 Unauthorized` and a newly issued token (using an operator account via protected JSON input file — not CLI password literals) succeeds against `/api/ingestion/status`.
6. **Rollback:** Restore prior vault key version, update the Compose input, and recreate `api`.

---

## 4. Elasticsearch Password Rotation (Maintenance Window)

1. Stop dependent services (`docker compose stop api worker simulator`).
2. **Production (verified HTTPS — never `-k`, no password on CLI):**
   Put the current auth config in `${ES_CURL_CONFIG_FILE}` (mode `0600`) and the JSON body `{"password": "..."}` in a mode-`0600` temp file `${ES_NEW_PW_FILE}` (shred/remove immediately after):
   ```bash
   curl --fail --silent --show-error \
     --cacert "${ZYLAR_ELASTICSEARCH_CA_CERTS}" \
     --config "${ES_CURL_CONFIG_FILE}" \
     -X POST "${ZYLAR_ELASTICSEARCH_URL}/_security/user/elastic/_password" \
     -H "Content-Type: application/json" \
     --data-binary "@${ES_NEW_PW_FILE}"
   ```
   *(For local HTTP dev only, replace URL with `http://127.0.0.1:9200` and omit `--cacert`. Never use `-k` in production.)*
3. Update `ZYLAR_ELASTICSEARCH_PASSWORD` and `ELASTIC_PASSWORD` (plus any API key / `kibana_system` secret — note `ZYL-SUP-024`) in the secrets manager / environment.
4. Refresh the `elasticsearch` container so its healthcheck picks up the rotated `ELASTIC_PASSWORD` while preserving its data volume (`docker compose up -d --force-recreate --no-deps elasticsearch`), wait for `elasticsearch` to report healthy, then recreate `api` and `worker` (`docker compose up -d --force-recreate --no-deps api worker`). If the `sim` profile was running, also recreate `simulator` with the new credential (`docker compose --profile sim up -d --force-recreate --no-deps simulator`).
5. Verify `/health/ready` reports `elasticsearch: "healthy"` and remove `${ES_NEW_PW_FILE}`.
6. **Rollback:** Prepare a protected curl config file containing the **new** password (or a separate authorized credential — the old `${ES_CURL_CONFIG_FILE}` is invalid after step 2), revert the Elasticsearch user password via API, revert `ZYLAR_ELASTICSEARCH_PASSWORD` and `ELASTIC_PASSWORD`, refresh `elasticsearch` (preserving its data volume), and recreate `api`/`worker` (plus `simulator` if active).

---

## 5. Security Audit Log Verification

```sql
SELECT timestamp, action, actor, correlation_id, details
FROM public.audit_logs
ORDER BY timestamp DESC
LIMIT 5;
```

Confirm sensitive fields are masked (`[REDACTED]` / `***` via `sanitize_audit_details`). *Important:* rotations executed directly in PostgreSQL, Elasticsearch, or the secrets manager are **not** automatically recorded in `public.audit_logs`; record them in your change-management log (and optionally append an authorized audit record with valid `timestamp`, `actor`, `action`, `correlation_id`, `details`).
