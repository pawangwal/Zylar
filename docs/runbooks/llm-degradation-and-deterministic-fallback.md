# LLM Degradation & Deterministic Fallback Runbook

> [!WARNING]
> **Verification Status: `UNVERIFIED` / `PARTIAL` (`ZYL-SUP-018`, `ZYL-SUP-012`).** Commands below have **not** been executed in Phase 8. Contrary to earlier versions, **no circuit breaker and no `ollama_request_timeout_seconds` (`5.0s`) setting currently exist in code**; Ollama calls reuse `ZYLAR_REQUEST_TIMEOUT_SECONDS` (default `10` seconds).

## 1. Architectural Role of LLM Inference (Target vs Current)

The **target** role of local Ollama inference is strictly an **optional, advisory-only enrichment layer** (see [../architecture/target-state.md](../architecture/target-state.md)):
1. **Detection (`src/zylar/analysis/detection_rules.py`):** Deterministic rules.
2. **Risk Scoring (`src/zylar/analysis/risk_scoring.py`):** Deterministic weighted policy.
3. **Correlation (`src/zylar/analysis/correlation_service.py`):** NetworkX graph analysis.
4. **Target LLM Scope:** Advisory summaries and mitigation suggestions only — never authoritative for identity, authorization, incident identity, durable state, or automatic execution. *(Current limitation: when no deterministic rule classifies an anomaly, `agents/classifier_agent.py` can still supply `attack_classification`, which feeds the report idempotency key and persisted incident until Phase 10/13 removes that dependency.)*

---

## 2. Timeout, Fallback & Health Probe Contracts (Current vs Target)

### 2.1 Current Implemented Behavior (`ZYL-SUP-018`, `ZYL-SUP-012`)
- `agents/classifier_agent.py` and `agents/mitigation_agent.py` pass `timeout=settings.request_timeout_seconds` (default `10`s from `src/zylar/core/settings.py:55`).
- No `ollama_request_timeout_seconds` setting and **no circuit-breaker state** exist yet.
- On exception or invalid JSON, both fall back to deterministic heuristics/templates (`mitigation_agent.py` accepts unvalidated list elements — `ZYL-SUP-012`).
- Target post-commit, bounded, recoverable enrichment architecture: see [../architecture/target-state.md](../architecture/target-state.md) §3 and Phase 10 (`P10.05`).

### 2.2 Health Probe Behavior
- When Ollama is unreachable, `GET /health/ready` is coded to return HTTP `200` with `{"status": "degraded", "checks": {"ollama": "degraded", ...}}` (`api/main.py:349-368`).
- Deterministic endpoints continue operating if PostgreSQL and Elasticsearch are healthy (subject to open Phase 9 defects `ZYL-SUP-001`–`008`).

---

## 3. Investigating & Restoring Ollama Service

```bash
# Check local Ollama endpoint (loopback dev only)
curl --fail --silent --show-error http://127.0.0.1:11434/api/tags

# Inspect loaded models and pull approved pinned model version if missing
ollama list
# ollama pull <APPROVED_MODEL_TAG>

# If managed as a system service
sudo systemctl restart ollama
```

*(Note: Root `compose.yaml` does **not** define an `llm` profile or `ollama` service; previous references to `docker compose --profile llm restart ollama` were invalid.)*

---

## 4. Validating Deterministic Fallback (Non-Production Only)

In an isolated test/dev environment (never against production traffic), set `ZYLAR_OLLAMA_URL` (not `ZYLAR_OLLAMA_HOST`) to an unreachable loopback port, restart the test API, and send an authorized request using a mode-`0600` auth header file (`${API_AUTH_HEADER_FILE}`):

```bash
export ZYLAR_OLLAMA_URL="http://127.0.0.1:19999"

# Illustrative request shape ONLY (UNVERIFIED — ensure valid event payload per WorkflowRequest schema)
curl --fail --silent --show-error \
  -X POST "http://127.0.0.1:8000/api/workflow/run" \
  --header "@${API_AUTH_HEADER_FILE}" \
  -H "Content-Type: application/json" \
  -d '{"events": [{"event_id": "test-1", "timestamp": "2026-10-31T00:00:00Z", "event_type": "authentication", "source_ip": "10.0.0.1", "user": "alice", "status": "failed"}]}'
```

Verify the response completes with deterministic fallback steps and record elapsed latency (target total deadline to be established in Phase 10 `P10.05`).
