# Incident Investigation & Response Runbook

> [!WARNING]
> **Verification Status: `UNVERIFIED` (commands and SQL not executed in Phase 8).** Operational verification is scheduled for Phase 12 (`P12.08`). Remediation actions remain **advisory / human-executed** (no automated firewall mutation or account disablement).

## 1. Overview & Triage Matrix

This runbook guides SOC analysts and incident responders in triaging, investigating, and responding to incidents managed by Zylar.

### Incident Severity Matrix (Aligned to `RiskPolicy` Defaults)

| Severity | Risk Score (`RiskPolicy`) | Notes |
| :--- | :--- | :--- |
| **P1 - Critical** | 80 – 100 | `threshold_critical = 80` (`src/zylar/analysis/risk_scoring.py:85`) |
| **P2 - High** | 60 – 79 | `threshold_high = 60` (`src/zylar/analysis/risk_scoring.py:86`) |
| **P3 - Medium** | 40 – 59 | `threshold_medium = 40` (`src/zylar/analysis/risk_scoring.py:87`) |
| **P4 - Low** | 0 – 39 | *Known calibration gap (`ZYL-SUP-022`):* modeled ransomware scored `38` (Low) in historical Phase 6 synthetic report |

*Response SLAs are provisional operational guidelines pending stakeholder approval.*

---

## 2. Investigation Workflow

### Step 1: Identify Incident Context in PostgreSQL

Authenticate via a protected `.pgpass` file (`PGPASSFILE`, mode `0600`) — never embed database passwords inside connection URLs on the command line:

```bash
export PGPASSFILE="/run/secrets/zylar_read_pgpass"  # mode 0600
psql -h 127.0.0.1 -p 5432 -U zylar_read -d zylar_db
```

Query recent incidents:

```sql
SELECT
    incident_id,
    attack_classification,
    risk_score,
    risk_category,
    timestamp,
    idempotency_key
FROM public.incidents
ORDER BY timestamp DESC
LIMIT 10;
```

Fetch specific incident details and correlated event references (`incident_event_refs`; note `incident_source_ips` and `incident_user_identifiers` do not exist):

```sql
SELECT
    i.incident_id,
    i.attack_classification,
    i.risk_score,
    i.risk_category,
    i.mitigation_plan,
    array_agg(DISTINCT ref.source_ip) FILTER (WHERE ref.source_ip IS NOT NULL) AS source_ips,
    array_agg(DISTINCT ref.user_identifier) FILTER (WHERE ref.user_identifier IS NOT NULL) AS targeted_users
FROM public.incidents i
LEFT JOIN public.incident_event_refs ref ON i.id = ref.incident_id
WHERE i.incident_id = '<INCIDENT_ID>'
GROUP BY i.id;
```

### Step 2: Query Raw Security Logs in Elasticsearch

Use a mode-`0600` curl config file for auth — **never** pass `-u user:pass` on the CLI and **never** use `-k` in production:

**Production (verified HTTPS):**

```bash
curl --fail --silent --show-error \
  --cacert "${ZYLAR_ELASTICSEARCH_CA_CERTS}" \
  --config "${ES_CURL_CONFIG_FILE}" \
  "${ZYLAR_ELASTICSEARCH_URL}/zylar-logs/_search?pretty" \
  -H "Content-Type: application/json" -d '{
    "query": {
      "bool": {
        "must": [
          {"term": {"source_ip": "<SOURCE_IP>"}},
          {"range": {"timestamp": {"gte": "now-2h", "lte": "now"}}}
        ]
      }
    },
    "sort": [{"timestamp": {"order": "desc"}}],
    "size": 50
  }'
```

*(For local HTTP dev only, replace URL with `http://127.0.0.1:9200/zylar-logs/_search?pretty` and omit `--cacert`.)*

### Step 3: Extract Threat Correlation Graph

Obtain a bearer token using a named **operator account** (do **not** use the bootstrap admin credential for routine triage) via a protected JSON input file (mode `0600`, removed after use) or interactive client — avoid passwords in CLI arguments. Place the resulting `Authorization: Bearer ...` header in a mode-`0600` header file (`${API_AUTH_HEADER_FILE}`):

```bash
curl --fail --silent --show-error \
  --header "@${API_AUTH_HEADER_FILE}" \
  "http://127.0.0.1:8000/api/threat-graph?minutes=30&max_events=200" | jq .
```

*(Use HTTPS in production deployments behind TLS termination.)*

---

## 3. Advisory Containment & Manual Mitigation Procedures

> [!NOTE]
> Zylar does **not** execute firewall changes or account disablements automatically. All steps below require human review and authorization.

1. **Firewall / Perimeter Block:** Apply through your organization's approved firewall/change-control process after verifying the IP is not a trusted dependency/gateway.
2. **Account Disablement:** Disable compromised accounts via an authorized administrative database connection (not `zylar_read`). *Known gap (`ZYL-SUP-010`):* disabling a user in `public.users` does **not** yet immediately invalidate already-issued JWTs before expiry — rotate `ZYLAR_AUTH_SIGNING_KEY` if immediate global revocation is required.
   ```sql
   UPDATE public.users
   SET disabled = TRUE, updated_at = NOW()
   WHERE username = lower('<COMPROMISED_USER>');
   ```
3. **Record Action in Audit Log:** Every authorized analyst intervention must be recorded using actual `audit_logs` columns (`timestamp`, `actor`, `action`, `correlation_id`, `details`; `actor`, `action`, `correlation_id` are `NOT NULL`):
   ```sql
   INSERT INTO public.audit_logs (timestamp, actor, action, correlation_id, details)
   VALUES (
     NOW(),
     '<OPERATOR_USERNAME>',
     'INCIDENT_MITIGATION_APPLIED',
     '<CORRELATION_ID>',
     '{"incident_id": "<INCIDENT_ID>", "actions": ["<ACTION>"], "ticket": "<TICKET_ID>"}'::jsonb
   );
   ```

---

## 4. Post-Incident Review Checklist

- [ ] Affected hosts isolated per enterprise IR policy.
- [ ] `dead_letter_events` inspected for quarantined attack telemetry.
- [ ] Firewall blocks and account disablements independently verified.
- [ ] Incident JSON/PDF artifacts preserved *(note `ZYL-SUP-013`, `ZYL-SUP-025` for current storage/durability limits)*.
- [ ] Blameless retrospective scheduled for P1/P2 incidents.
