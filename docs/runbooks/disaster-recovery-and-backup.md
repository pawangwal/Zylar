# Disaster Recovery & Database Backup Runbook

> [!WARNING]
> **Verification Status: `UNVERIFIED` / `FAIL` (`ZYL-SUP-011`).** Do **not** rely on this runbook or `scripts/drills/backup_and_restore_drill.py` for production recovery until remediated and executed against isolated infrastructure.
>
> **Cross-Phase Requirement:** A minimum verified backup and isolated restore capability is required **before consequential schema/data migrations in Phase 10** (`P10.07`). Full cross-store disaster recovery and measured RPO/RTO qualification remain Phase 12 gates (`P12.06`, `P12.08`). Commands below have **not** been executed in Phase 8.

## 1. Recovery Scope & Provisional Objectives

PostgreSQL alone does **not** constitute complete Zylar recovery. The full recovery inventory comprises:

| Asset / Store | Authoritative Contents | Backup / Recovery Mechanism | Provisional RPO | Provisional RTO | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **PostgreSQL 16** | Incidents, event refs, checkpoints/leases, worker heartbeats, DLQ, users, audit logs | Logical `pg_dump -Fc` (PITR requires base backup + retained WAL + verified chain) | ≤ 24 h *(proposed)* | ≤ 60 min *(proposed)* | `NOT EXECUTED` |
| **Elasticsearch 8 (`zylar-logs`)** | Raw searchable security event logs & replay source | Snapshot repository to durable storage and/or cold-store replay | TBD *(with deployment profile)* | TBD *(with deployment profile)* | `NOT EXECUTED` |
| **Report Artifacts (`reports/`)** | Derived JSON/PDF incident reports | Volume backup and/or deterministic regeneration from PostgreSQL (Phase 10 `P10.06`) | TBD | TBD | `NOT EXECUTED` |
| **Configuration & Code** | Compose/env schema, Alembic revision, risk/rule policy versions | Version-controlled release artifacts (pinned tags/digests) | Release-matched | TBD | `NOT EXECUTED` |
| **Secrets & Keys** | `ZYLAR_AUTH_SIGNING_KEY`, DB/ES credentials, TLS CA/keys | Restored from external secrets manager/vault (never stored in plaintext dumps) | Per vault policy | TBD | `NOT EXECUTED` |

> [!NOTE]
> **Proposed — pending workload definition, stakeholder approval, and Phase 12 validation.** Prior figures (RPO ≤ 1 h / WAL ≤ 5 min / RTO ≤ 30 min) were unapproved and unmeasured. **Logical backups (`pg_dump`) do not provide point-in-time recovery (PITR).** WAL archiving alone does **not** establish a 5-minute RPO; PITR requires a consistent base backup, continuously retained and verified WAL segments, archive-chain validation, and an executed restore drill.

### Cross-Store Consistency Note
Restoring PostgreSQL to time `T1` and Elasticsearch to time `T2` can produce dangling `incident_event_refs` (`T1 > T2`) or unindexed events ahead of the restored checkpoint watermark (`T2 > T1`). Recovery validation must reconcile:
- `alembic_version` matches the deployed application release.
- Restored `ingestion_checkpoints` watermarks align with available raw-event timestamps in Elasticsearch (or cold store) before restarting workers.
- Report artifacts missing after restore are flagged for regeneration once Phase 10 `P10.06` is implemented.

---

## 2. PostgreSQL Logical Backup Procedure

Use a protected libpq `.pgpass` file (`chmod 0600`, referenced via `PGPASSFILE`) — never pass passwords in CLI arguments or literal URLs. Always generate the backup filename **once** and reuse it for checksum and verification.

```bash
set -euo pipefail

BACKUP_DIR="/var/backups/zylar"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="${BACKUP_DIR}/zylar_db_${STAMP}.dump"
CHECKSUM_FILE="${BACKUP_FILE}.sha256"

install -d -m 0700 "${BACKUP_DIR}"
export PGPASSFILE="/run/secrets/zylar_pgpass"  # mode 0600, host:port:db:user:password

# Execute custom-format logical backup (fail immediately on error)
pg_dump -h "${PGHOST}" -p "${PGPORT:-5432}" -U zylar_migration -d "${PGDATABASE:-zylar_db}" \
  -Fc -Z 6 --file="${BACKUP_FILE}"
chmod 0600 "${BACKUP_FILE}"

# Verify archive readability (table of contents) and record checksum using SAME file path
pg_restore --list "${BACKUP_FILE}" > /dev/null
sha256sum "${BACKUP_FILE}" > "${CHECKSUM_FILE}"
chmod 0600 "${CHECKSUM_FILE}"

echo "Backup created and catalog-checked: ${BACKUP_FILE}"
```

*(Note on PITR: For RPO targets tighter than periodic logical dumps, configure a verified base-backup + WAL-archive pipeline and measure actual restore-to-timestamp elapsed time in Phase 12. Do not treat a `postgresql.conf` snippet alone as verified PITR.)*

---

## 3. Isolated Restoration Procedure (Default Safe Path)

> [!CAUTION]
> **Never default to dropping or overwriting `zylar_db`.** Always restore first into a **disposable, isolated database** (e.g., `zylar_restore_test`) or isolated PostgreSQL instance. Active-database cutover requires a separate, explicitly authorized maintenance-window procedure (Section 3.3).

### 3.1 Non-Destructive Restore into Unique Database on Isolated Instance (`P0-F03`)

> [!CAUTION]
> **Do not rely on database-name substring checks (`*prod*`, `*live*`, `!= zylar_db`) as proof of isolation.** Verify you are connected to a dedicated, **disposable target PostgreSQL instance** (`TARGET_PGHOST`/`TARGET_PGPORT`, separate from any active/shared server). The default workflow **never executes `DROP DATABASE ... (FORCE)`** and **fails if the target database already exists**.

```bash
set -euo pipefail

BACKUP_FILE="/var/backups/zylar/<EXACT_BACKUP_FILE>.dump"
CHECKSUM_FILE="${BACKUP_FILE}.sha256"
DRILL_ID="$(date -u +%Y%m%d%H%M%S)_$(openssl rand -hex 4)"
RESTORE_DB="zylar_restore_${DRILL_ID}"

# Confirm explicitly configured isolated disposable target instance (must be set by operator/CI)
: "${TARGET_PGHOST:?Set TARGET_PGHOST to an isolated disposable PostgreSQL host}"
: "${TARGET_PGPORT:?Set TARGET_PGPORT to the isolated PostgreSQL port}"
: "${ISOLATED_DRILL_CONFIRMED:?Set ISOLATED_DRILL_CONFIRMED=yes only after verifying target instance is disposable}"
[[ "${ISOLATED_DRILL_CONFIRMED}" == "yes" ]] || { echo "ABORT: Isolated target not confirmed." >&2; exit 1; }

# Validate generated PostgreSQL identifier (lowercase ASCII, digits, underscores, max 63 chars)
[[ "${RESTORE_DB}" =~ ^[a-z][a-z0-9_]{0,62}$ ]] || { echo "ABORT: Invalid DB identifier '${RESTORE_DB}'." >&2; exit 1; }

export PGPASSFILE="/run/secrets/zylar_drill_pgpass"  # mode 0600

# 1. Verify archive integrity checksum and catalog BEFORE touching target instance
sha256sum --check "${CHECKSUM_FILE}"
pg_restore --list "${BACKUP_FILE}" > /dev/null

# 2. Provision required least-privilege roles on a fresh isolated PostgreSQL instance
#    (before creating the restore database owned by zylar_migration).
#    Feed escaped psql \set password variables via stdin so passwords never appear in CLI argv.
: "${ZYLAR_MIGRATION_DB_PASSWORD:?Set ZYLAR_MIGRATION_DB_PASSWORD via secret injection}"
: "${ZYLAR_APP_DB_PASSWORD:?Set ZYLAR_APP_DB_PASSWORD via secret injection}"
: "${ZYLAR_READ_DB_PASSWORD:?Set ZYLAR_READ_DB_PASSWORD via secret injection}"
sql_escape() {
  local raw="$1"
  raw="${raw//\\/\\\\}"
  printf '%s' "${raw//\'/\'\'}"
}
{
  printf "\\set migration_password '%s'\n" "$(sql_escape "${ZYLAR_MIGRATION_DB_PASSWORD}")"
  printf "\\set app_password '%s'\n" "$(sql_escape "${ZYLAR_APP_DB_PASSWORD}")"
  printf "\\set read_password '%s'\n" "$(sql_escape "${ZYLAR_READ_DB_PASSWORD}")"
  cat scripts/sql/00_init_roles.sql
} | psql -v ON_ERROR_STOP=1 -h "${TARGET_PGHOST}" -p "${TARGET_PGPORT}" -U postgres -d postgres

# 3. Fail if target database ALREADY exists (no DROP DATABASE in default restore path!)
psql -v ON_ERROR_STOP=1 -h "${TARGET_PGHOST}" -p "${TARGET_PGPORT}" -U postgres -d postgres \
  -v restore_db="${RESTORE_DB}" -v drill_id="${DRILL_ID}" <<'SQL'
SELECT format('CREATE DATABASE %I OWNER zylar_migration', :'restore_db') \gexec
SELECT format('COMMENT ON DATABASE %I IS %L', :'restore_db', 'zylar_drill_owner=' || :'drill_id') \gexec
SQL

# 4. Restore with strict error exit (--exit-on-error --single-transaction)
pg_restore --exit-on-error --single-transaction \
  -h "${TARGET_PGHOST}" -p "${TARGET_PGPORT}" -U zylar_migration -d "${RESTORE_DB}" \
  --no-owner --role=zylar_migration \
  "${BACKUP_FILE}"

echo "Restore complete on isolated instance ${TARGET_PGHOST}:${TARGET_PGPORT}/${RESTORE_DB} (drill_id=${DRILL_ID})"
```

*(Record `DRILL_ID`, `TARGET_PGHOST`, `TARGET_PGPORT`, `RESTORE_DB`, archive SHA-256, and elapsed times in the drill evidence manifest.)*

### 3.2 Post-Restore Parity & Role Verification

Connect to `${RESTORE_DB}` (not `zylar_db`) and record evidence (row counts, Alembic revision, actual BigInteger sequences, role grants, constraints):

```sql
-- Verify schema migration version
SELECT version_num FROM public.alembic_version;

-- Verify row counts across critical tables
SELECT 'incidents' AS tbl, count(*) FROM public.incidents
UNION ALL SELECT 'incident_event_refs', count(*) FROM public.incident_event_refs
UNION ALL SELECT 'users', count(*) FROM public.users
UNION ALL SELECT 'audit_logs', count(*) FROM public.audit_logs
UNION ALL SELECT 'ingestion_checkpoints', count(*) FROM public.ingestion_checkpoints
UNION ALL SELECT 'dead_letter_events', count(*) FROM public.dead_letter_events
UNION ALL SELECT 'worker_instances', count(*) FROM public.worker_instances;

-- Inspect actual BigInteger sequences (incidents.id and users.id are UUID PKs — NO incidents_id_seq or users_id_seq exist)
SELECT sequencename, last_value, start_value
FROM pg_sequences
WHERE schemaname = 'public'
ORDER BY sequencename;
```

Also verify:
- Least-privilege grants for `zylar_app` and `zylar_read` exist post-restore (note `ZYL-SUP-005`).
- Read/write smoke test uses valid `audit_logs` columns (`timestamp`, `actor`, `action`, `correlation_id`, `details`).
- Record elapsed backup time, restore time, archive SHA-256, and parity output as recovery evidence.
- Teardown is a **separate, explicitly authorized cleanup procedure** (Section 3.4) — never part of the default restore command.

### 3.3 Cutover to Active Database (Separate Authorized Maintenance Procedure Only)
Replacing an active `zylar_db` database is **not** a default drill step. It requires:
1. Explicit written change approval and recorded rollback plan.
2. Verified isolated restore and parity evidence from Sections 3.1–3.2.
3. Quiesced `api` and `worker` services (zero active client sessions).
4. Fresh pre-cutover backup of the current active database.
5. Controlled rename/swap or authorized restore, followed by role-grant verification, `/health/ready` check, and post-cutover smoke verification.

### 3.4 Authorized Drill Cleanup (Ownership-Verified Only)
After parity evidence is captured and cleanup is explicitly authorized, verify the target database carries the exact `zylar_drill_owner=<DRILL_ID>` comment recorded when Section 3.1 created it before issuing any drop (never force-drop an unverified database):

```sql
-- Run on TARGET_PGHOST:TARGET_PGPORT only with psql -v ON_ERROR_STOP=1
SELECT pg_catalog.shobj_description(d.oid, 'pg_database') AS drill_owner
FROM pg_database d
WHERE d.datname = '<RESTORE_DB>';
-- Confirm result EXACTLY equals 'zylar_drill_owner=<DRILL_ID>' AND zero active app sessions exist
-- before running an authorized DROP DATABASE "<RESTORE_DB>"; (without FORCE unless explicitly approved).
```

---

## 4. Automated Recovery Drill Runner

> [!CAUTION]
> **Known Blocking Defects (`ZYL-SUP-011`):** `scripts/drills/backup_and_restore_drill.py` currently:
> - Inserts into nonexistent `audit_logs.created_at` and omits `NOT NULL` `correlation_id`.
> - Passes plaintext DB URLs/passwords in `pg_dump`/`pg_restore` CLI arguments (`--dbname`, `-d`).
> - Omits `subprocess.run` timeouts and logs raw `stderr`.
> - Lacks schema/constraint/role parity verification.
>
> Do **not** run with plaintext credentials on the command line. Fix before Phase 10 consequential migrations (`P10.07`) and complete full DR qualification in Phase 12 (`P12.06`).

```bash
# Invocation shape ONLY (UNVERIFIED — fix ZYL-SUP-011 and supply credentials via PGPASSFILE/env before running)
python scripts/drills/backup_and_restore_drill.py --target-db "zylar_restore_test"
```

---

## 5. Elasticsearch & Cross-Store Recovery

Follow the controlled decision tree and authorized checkpoint-rewind SQL in [elasticsearch-outage-and-recovery.md](elasticsearch-outage-and-recovery.md) §3. Do **not** apply hardcoded rewind timestamps or assume replay deduplication is guaranteed until `ZYL-SUP-017` is resolved and verified in Phase 10 (`P10.02`).
