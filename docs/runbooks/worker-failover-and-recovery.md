# Autonomous Worker Failover & Lifecycle Recovery Runbook

> [!WARNING]
> **Verification Status: `UNVERIFIED` (commands and SQL not executed in Phase 8).** Real concurrent PostgreSQL failover, graceful drain, and crash-recovery verification are scheduled for Phase 10 (`P10.03`, `P10.08`) and Phase 12 (`P12.08`).

## 1. Architecture & Lifecycle Contracts (Current Source vs Pending Verification)

Zylar separates the background ingestion worker (`python -m zylar.ingestion.runner`) from FastAPI into a dedicated process.

1. **Liveness & Telemetry:** Recorded in `public.worker_instances` via periodic heartbeat (default `10s`).
2. **Stream Lease Ownership:** Managed in `public.ingestion_checkpoints` using `(lease_owner, lease_generation, lease_expires_at)`.
3. **Heartbeat vs Lease Separation:** A worker can be live (`status='ACTIVE'`) without holding a stream lease; an expired lease does not automatically mark process liveness dead.
4. **Fencing Intent (`StaleLeaseError`):** Conditional checkpoint updates check `lease_owner` and `lease_generation` (`lease_duration_seconds` default `60`s in `src/zylar/ingestion/engine.py:72`) with `FOR UPDATE` row locking in `src/zylar/persistence/repositories.py`. **Concurrent race safety, stale-owner rollback, and complete atomic transaction boundaries are NOT yet runtime-verified** (Phase 10 `P10.01`, `P10.03`, `P10.08`).

---

## 2. Health Monitoring & Failure Detection

### 2.1 Worker Telemetry & Lease Queries

```sql
SELECT
    worker_instance_id,
    worker_name,
    hostname,
    status,
    last_heartbeat_at,
    ROUND(EXTRACT(EPOCH FROM (NOW() - last_heartbeat_at))::numeric, 1) AS heartbeat_lag_seconds,
    ROUND(EXTRACT(EPOCH FROM (NOW() - last_successful_cycle_at))::numeric, 1) AS cycle_lag_seconds,
    last_error_code
FROM public.worker_instances
ORDER BY last_heartbeat_at DESC;

SELECT
    stream_id,
    status,
    lease_owner,
    lease_generation,
    lease_expires_at,
    ROUND(EXTRACT(EPOCH FROM (lease_expires_at - NOW()))::numeric, 1) AS lease_remaining_seconds,
    retry_count,
    last_error
FROM public.ingestion_checkpoints;
```

### 2.2 Provisional Alert Thresholds
- **Heartbeat Lag Warning:** `> 30s` (possible starvation, deadlock, or pause).
- **Heartbeat Lag Critical:** `> 60s` (likely worker failure).
- **Lease Expiry:** Evaluated **after acquiring the checkpoint row lock (`FOR UPDATE`)** using a fresh PostgreSQL clock reading (`clock_timestamp()` — **not** `NOW()`, which is frozen at transaction start and can miss expiry after lock wait). Ownership (`lease_owner`) and monotonic generation (`lease_generation`) fencing remain mandatory; see [../architecture/target-state.md](../architecture/target-state.md) §4.1.

---

## 3. Worker Troubleshooting & Recovery Procedures

### 3.1 Inspect Worker Logs & Internal Probes

```bash
docker compose logs --tail=100 worker
docker compose exec api curl --fail --silent http://worker:9102/metrics | grep zylar_
docker compose exec api curl --fail --silent http://worker:9102/healthz
```

### 3.2 Restart Unresponsive Worker Container

```bash
# Sends SIGTERM (Compose stop grace period applies before SIGKILL)
docker compose restart worker
```

*Intended behavior (unverified at runtime):* the worker sets `_is_draining = True`, stops starting new poll cycles, attempts to update `worker_instances.status` to `'STOPPED'`, and exits. If killed by `SIGKILL` or crash, durable state must remain consistent and the lease must expire naturally — verify this via subprocess crash drills in Phase 10 (`P10.03`, `P10.08`).

### 3.3 Emergency Manual Lease Revocation (Guarded Compare-and-Set Only) (`P0-F04`)

> [!CAUTION]
> **Prefer waiting for natural lease expiration** (60s default). **Network unreachability alone does NOT prove a worker has stopped** (it may still be executing under a partition). Manual revocation requires **explicit operator authorization** and **confirmed process termination or verified host/network fencing**.

1. **Inspect current worker & lease state (Section 2.1)** and confirm the exact container/PID holding `lease_owner` has **terminated** (not merely unreachable due to a network partition or slow health probe).
2. **Record exact expected `(stream_id, lease_owner, lease_generation)`** and ticket ID.
3. **Execute guarded compare-and-set update with executable row-count assertion (NO automatic `COMMIT` in block):**

```sql
-- Run inside an interactive psql session with: psql -v ON_ERROR_STOP=1
BEGIN;

SELECT stream_id, status, lease_owner, lease_generation, lease_expires_at, clock_timestamp() AS db_now
FROM public.ingestion_checkpoints
WHERE stream_id = 'elasticsearch-soc-events'
FOR UPDATE;

-- Substitute exact inspected values (use NULL without quotes if lease_owner is NULL).
-- Executable DO block aborts with an exception (transaction enters error state -> ROLLBACK)
-- unless EXACTLY 1 row matches stream_id, null-safe lease_owner, AND lease_generation.
DO $$
DECLARE
    v_rows integer;
BEGIN
    UPDATE public.ingestion_checkpoints
    SET
        lease_owner = NULL,
        lease_expires_at = clock_timestamp() - INTERVAL '1 second',
        lease_generation = lease_generation + 1,
        status = 'IDLE', -- Valid values: IDLE, PROCESSING, RETRYING, FAILED (no PENDING)
        last_error = 'Authorized manual lease revocation (ticket: <TICKET_ID>)'
    WHERE stream_id = 'elasticsearch-soc-events'
      AND lease_owner IS NOT DISTINCT FROM '<EXPECTED_LEASE_OWNER>'
      AND lease_generation = <EXPECTED_LEASE_GENERATION>;

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'ABORT: Expected exactly 1 row updated, got %. Execute ROLLBACK.', v_rows;
    END IF;
END $$;

-- Inspect result carefully above, then MANUALLY execute EITHER:
--   COMMIT;    (only if the DO block succeeded cleanly)
--   ROLLBACK;  (on any doubt or error)
```

4. **Post-operation verification:**
   - Re-run the `ingestion_checkpoints` query and confirm `lease_generation` incremented by exactly 1.
   - Confirm a surviving healthy worker acquires the lease on a subsequent poll cycle and advances checkpoints cleanly (timing depends on poll interval and retry cooldown; immediate acquisition is not guaranteed if `next_retry_at > NOW()`).
   - Record operator action and ticket ID in change log / `public.audit_logs` (using valid `timestamp`, `actor`, `action`, `correlation_id`, `details`).
