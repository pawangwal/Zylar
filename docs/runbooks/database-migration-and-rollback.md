# Database Migration & Rollback Runbook

> [!WARNING]
> **Verification Status: `UNVERIFIED` (commands not executed in Phase 8).** Operational verification against disposable PostgreSQL is scheduled for Phase 10 (`P10.07`) and Phase 12 (`P12.08`). Note fresh-DB grant ordering blocker **`ZYL-SUP-005`**.
>
> **Prerequisite before consequential migrations:** Verified logical backup and isolated restore capability must pass before running destructive or irreversible schema/data migrations (see [disaster-recovery-and-backup.md](disaster-recovery-and-backup.md) and `ZYL-SUP-011`).

## 1. Principles & Privilege Boundaries

Zylar uses Alembic for schema migrations against PostgreSQL. Actual revisions at baseline: `0001_initial_schema` → `0002_checkpointed_ingestion` → `0003_ingestion_hardening` → `0004_identity_and_heartbeats`.

### Least-Privilege Role Separation
1. **`zylar_migration`:** Schema owner (`public`) and DDL owner. Used by one-shot `migration` and authorized admin CLI runs.
2. **`zylar_app`:** Intended DML-only role (`SELECT`, `INSERT`, `UPDATE` on operational tables; `SELECT`, `INSERT` only on `audit_logs` and `incident_event_refs`; **no `DELETE`**; column-restricted `users` grants excluding `role` on `INSERT`). *Blocker `ZYL-SUP-005`:* `scripts/sql/00_init_roles.sql` currently runs before Alembic on fresh boot, leaving grants unapplied.
3. **`zylar_read`:** Read-only audit role (`SELECT` only; `public.users_public_view` excludes `hashed_password`).

---

## 2. Executing Schema Migrations

### 2.1 Automated Deployment (One-Shot Service)

```bash
docker compose up migration
```

*(Note: Fresh Compose startup currently has blocking defects `ZYL-SUP-001`–`005`.)*

### 2.2 Manual Migration Execution via CLI

Inject `ZYLAR_DATABASE_URL` via your secrets manager / environment loader without embedding plaintext passwords in command history or shell commands:

```bash
# Assumes ZYLAR_DATABASE_URL is injected securely for the zylar_migration role
alembic current
alembic history
alembic upgrade head
```

### 2.3 Post-Migration Privilege Refresh

Whenever a migration creates new tables, views, or sequences, re-apply least-privilege grants after verifying `ZYL-SUP-009` fixes in `scripts/setup_postgres_roles.py` (with credentials injected via environment/vault, never hardcoded defaults):

```bash
python scripts/setup_postgres_roles.py
```

---

## 3. Migration Rollback Procedure

> [!CAUTION]
> Verify every downgrade on a **disposable restored copy** first. For irreversible schema/data changes (`DROP COLUMN`, `DROP TABLE`, lossy transforms), prefer **tested forward-recovery or backup-based restore** over `alembic downgrade`.

1. **Inspect target revision and downgrade script:** `alembic history --verbose`.
2. **Capture and verify pre-rollback backup** (generate filename once, checksum, catalog check — use `.pgpass` via `PGPASSFILE`, mode `0600`):
   ```bash
   set -euo pipefail
   BACKUP_DIR="/var/backups/zylar"
   STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
   BACKUP_FILE="${BACKUP_DIR}/pre_rollback_${STAMP}.dump"
   install -d -m 0700 "${BACKUP_DIR}"
   export PGPASSFILE="/run/secrets/zylar_pgpass"
   pg_dump -h "${PGHOST}" -p "${PGPORT:-5432}" -U zylar_migration -d "${PGDATABASE:-zylar_db}" \
     -Fc -Z 6 --file="${BACKUP_FILE}"
   pg_restore --list "${BACKUP_FILE}" > /dev/null
   sha256sum "${BACKUP_FILE}" > "${BACKUP_FILE}.sha256"
   ```
3. **Stop runtime services:** `docker compose stop api worker`.
4. **Execute authorized downgrade** (actual revision IDs only):
   ```bash
   alembic downgrade -1
   # Or specific revision (e.g., 0003_ingestion_hardening — NOT 0003_alembic_dead_letter_queue)
   ```
5. **Verify schema, grants, and health:**
   ```bash
   alembic current
   docker compose up -d api worker
   curl --fail --silent --show-error http://127.0.0.1:8000/health/ready
   ```

---

## 4. Troubleshooting Common Failures

### Deadlock / Lock Timeout During Migration
```sql
SELECT pid, query, age(clock_timestamp(), query_start), state
FROM pg_stat_activity
WHERE state != 'idle' AND pid <> pg_backend_pid();
```
Quiesce workers before retrying. Verify rollback behavior on a disposable database before rerunning against any shared environment.
