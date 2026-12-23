# Elasticsearch Outage & Index Recovery Runbook

> [!WARNING]
> **Verification Status: `UNVERIFIED` (commands not executed in Phase 8).** Operational verification is scheduled for Phase 12 (`P12.08`). Note: default index is **`zylar-logs`** (`ZYLAR_ELASTICSEARCH_INDEX`), not `security-events`.
>
> **Safety Notice:** Never disable TLS certificate verification (`curl -k`) in production or embed credentials directly in CLI arguments. Index deletion is a **last resort** requiring explicit authorization, verified backup/snapshot availability, and quiesced or fenced workers.

## 1. System Resilience & Decoupled State Architecture

- **PostgreSQL (Authoritative Store):** Incident lifecycles, classifications, risk scores, event references, checkpoints, leases, worker heartbeats, users, and audit logs.
- **Elasticsearch (Search Store):** Raw security event logs (default index: `zylar-logs`).

### Expected Impact of Elasticsearch Outage *(unverified at runtime)*
- **FastAPI Core Services:** Endpoints backed solely by PostgreSQL remain reachable if healthy; endpoints querying Elasticsearch (`/api/logs/recent`, `/api/threat-graph`) return `502 Bad Gateway` or fail.
- **Health Probes:** `GET /health/ready` is coded to return HTTP `503` with `checks.elasticsearch: "unhealthy"` (`api/main.py:306,310`).
- **Background Ingestion Worker:** Intended to retry transient errors with bounded backoff without corrupting committed checkpoints (`src/zylar/ingestion/engine.py`). Actual outage recovery and replay behavior remain unverified until Phase 10 (`P10.04`, `P10.08`).

---

## 2. Diagnosing Cluster Health & Connectivity

Use separate procedures for **local development (HTTP)** and **production (verified HTTPS)**. Never pass passwords in CLI flags (`-u user:pass`); use a mode-`0600` curl config file (e.g., `/run/secrets/es-curl.cfg` containing `user` or `header = "Authorization: ApiKey ..."`) injected via secret management.

### 2.1 Cluster Health Probe

**Production (verified HTTPS — mandatory CA verification, never `-k`):**

```bash
curl --fail --silent --show-error \
  --cacert "${ZYLAR_ELASTICSEARCH_CA_CERTS}" \
  --config "${ES_CURL_CONFIG_FILE}" \
  "${ZYLAR_ELASTICSEARCH_URL}/_cluster/health?pretty"
```

**Local development only (HTTP on loopback; never use in production):**

```bash
curl --fail --silent --show-error \
  --config "${ES_CURL_DEV_CONFIG_FILE}" \
  "http://127.0.0.1:9200/_cluster/health?pretty"
```

Expected statuses: `green` (all primary and replica shards allocated), `yellow` (all primaries allocated; typical single-node dev), `red` (primary shard unavailable — data inaccessible).

### 2.2 Diagnosing Unassigned Shards & Disk Allocation (Read-Only)

Production commands (substitute loopback dev URL and dev config file for local HTTP only):

```bash
curl --fail --silent --show-error \
  --cacert "${ZYLAR_ELASTICSEARCH_CA_CERTS}" \
  --config "${ES_CURL_CONFIG_FILE}" \
  "${ZYLAR_ELASTICSEARCH_URL}/_cat/shards?v&h=index,shard,prirep,state,unassigned.reason"

curl --fail --silent --show-error \
  --cacert "${ZYLAR_ELASTICSEARCH_CA_CERTS}" \
  --config "${ES_CURL_CONFIG_FILE}" \
  "${ZYLAR_ELASTICSEARCH_URL}/_cat/allocation?v"
```

If a flood-stage disk watermark blocked writes on a **specific target index**:
1. Free disk space and confirm usage is below the low watermark (default 85%).
2. Unlock **only the explicitly targeted index** (do **not** apply cluster-wide `_all/_settings` blindly):

```bash
TARGET_INDEX="zylar-logs"  # Set explicitly; do NOT use _all
curl --fail --silent --show-error \
  --cacert "${ZYLAR_ELASTICSEARCH_CA_CERTS}" \
  --config "${ES_CURL_CONFIG_FILE}" \
  -X PUT "${ZYLAR_ELASTICSEARCH_URL}/${TARGET_INDEX}/_settings" \
  -H "Content-Type: application/json" \
  -d '{"index.blocks.read_only_allow_delete": null}'
```

---

## 3. Controlled Recovery Decision Tree

Do **not** delete an index as a first response. Follow this gated order:

1. **Transient outage / container restart:** Restart Elasticsearch (`docker compose restart elasticsearch`) and monitor health (`docker compose logs --tail=100 elasticsearch`). Re-check `_cluster/health` and shard allocation.
2. **Disk watermark block:** Free capacity, verify disk headroom, clear read-only block on the explicit target index only (Section 2.2).
3. **Unassigned shards / corrupted segments:** Inspect `_cluster/allocation/explain` for the explicit target index. Attempt snapshot restore into a **new index name** first and verify document counts and mappings before switching aliases/config.
4. **Last-resort index deletion and rebuild** (requires **all** prerequisites below):
   - Written operator authorization recorded (incident/ticket ID).
   - **Verified snapshot/backup** exists (or documented stakeholder acceptance that raw events are unrecoverable and cold-store replay source is available).
   - **Explicit target index** verified (never wildcard or `_all`).
   - **Ingestion workers stopped or fenced** (`docker compose stop worker` and verified no active `PROCESSING` lease in `ingestion_checkpoints`).
   - **Approved replay boundary timestamp** determined from cold storage / upstream event source (never use a hardcoded historical date).

### 3.1 Recreate Target Index Mapping (Only After Authorized Rebuild Decision)

Verify `event_id.keyword` exists because `src/zylar/ingestion/engine.py:194` sorts using `{"event_id.keyword": ...}`:

```bash
TARGET_INDEX="zylar-logs"  # Explicitly confirmed non-active or authorized target
curl --fail --silent --show-error \
  --cacert "${ZYLAR_ELASTICSEARCH_CA_CERTS}" \
  --config "${ES_CURL_CONFIG_FILE}" \
  -X PUT "${ZYLAR_ELASTICSEARCH_URL}/${TARGET_INDEX}" \
  -H "Content-Type: application/json" \
  -d '{
    "mappings": {
      "properties": {
        "event_id": {
          "type": "text",
          "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}
        },
        "timestamp": {"type": "date"},
        "event_type": {"type": "keyword"},
        "source_ip": {"type": "ip"},
        "destination_port": {"type": "integer"},
        "user": {"type": "keyword"},
        "status": {"type": "keyword"},
        "details": {"type": "text"}
      }
    }
  }'
```

*(Note: Index deletion command intentionally omitted from default copy-paste examples; if explicitly authorized after snapshot verification, run `DELETE` against the single confirmed index name only.)*

### 3.2 Post-Rebuild Checkpoint Rewind (Authorized, Fenced, Inclusive Boundary) (`P0-F05`)

**Replay boundary semantics:** Per [../architecture/target-state.md](../architecture/target-state.md) §4.1 item 6, setting `last_processed_id = NULL` makes `<APPROVED_UTC_TIMESTAMP>` an **inclusive** lower bound (`event_ts = last_processed_timestamp AND last_processed_id IS NULL` is eligible). Events sharing the exact boundary timestamp will be **re-evaluated (not silently skipped)**. Note: replay deduplication is **not** fully qualified until Phase 10 (`ZYL-SUP-017`, `P10.02`).

**Prerequisites:** (a) Confirmed worker process **termination or verified fencing** (network unreachability alone is insufficient), (b) upstream replay events confirmed available at `<APPROVED_UTC_TIMESTAMP>`, and (c) written operator authorization recorded.

```sql
-- Run inside an interactive psql session with: psql -v ON_ERROR_STOP=1
BEGIN;

SELECT stream_id, status, lease_owner, lease_generation, last_processed_timestamp, last_processed_id, clock_timestamp() AS db_now
FROM public.ingestion_checkpoints
WHERE stream_id = 'elasticsearch-soc-events'
FOR UPDATE;

-- Substitute exact inspected values (use NULL without quotes when lease_owner IS NULL).
-- Executable DO block raises an exception unless EXACTLY 1 row matches stream_id,
-- null-safe lease_owner, AND lease_generation.
DO $$
DECLARE
    v_rows integer;
BEGIN
    UPDATE public.ingestion_checkpoints
    SET
        last_processed_timestamp = '<APPROVED_UTC_TIMESTAMP>'::timestamptz,
        last_processed_id = NULL, -- Inclusive boundary: events at APPROVED_UTC_TIMESTAMP are NOT skipped
        lease_owner = NULL,
        lease_expires_at = NULL,
        lease_generation = lease_generation + 1,
        status = 'IDLE', -- Valid values: IDLE, PROCESSING, RETRYING, FAILED (no PENDING)
        retry_count = 0,
        last_error = 'Authorized ES recovery rewind (ticket: <TICKET_ID>)'
    WHERE stream_id = 'elasticsearch-soc-events'
      AND lease_owner IS NOT DISTINCT FROM NULL -- Replace NULL with '<EXPECTED_LEASE_OWNER>' if inspected non-null
      AND lease_generation = <EXPECTED_GEN>;

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'ABORT: Expected exactly 1 row updated, got %. Execute ROLLBACK.', v_rows;
    END IF;
END $$;

-- Inspect output carefully above, then MANUALLY execute EITHER:
--   COMMIT;    (only if the DO block succeeded cleanly)
--   ROLLBACK;  (on any doubt or error)
```

### 3.3 Post-Recovery Verification
1. Verify document counts, earliest/latest event timestamps, and mapping (`_mapping`) on the target index.
2. Confirm `/health/ready` reports `elasticsearch: "healthy"`.
3. Restart `worker` and verify monotonic checkpoint advancement and dead-letter queue count (`dead_letter_events`).
4. Note: replay deduplication is **not** yet fully qualified until Phase 10 (`ZYL-SUP-017`, `P10.02`).
