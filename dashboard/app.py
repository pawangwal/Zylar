"""Zylar SOC Dashboard — Real-time telemetry, threat intelligence, and observability.

Operational Constraints & Boundaries:
- Operators authenticate interactively with explicit credentials (no automatic admin login
  and no server bootstrap secrets exposed to visitors).
- Threat graph visualization renders bounded canonical output from /api/threat-graph.
- Unavailable or unauthorized metrics are explicitly marked as 'Unavailable' rather than
  displaying misleading zero counters.
- Untrusted backend text is sanitized before Markdown rendering.
"""

from __future__ import annotations

import html
import re
import time
from typing import Any

import pandas as pd
import requests
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from zylar.analysis.risk_scoring import DEFAULT_RISK_POLICY
from zylar.core.settings import get_settings


def escape_dot_identifier(val: str) -> str:
    """Escapes backslashes, double quotes, and newlines for safe Graphviz DOT interpolation."""
    if not val:
        return ""
    sanitized = re.sub(
        r";\s*(?:drop|delete|insert|update|alter|exec)\b.*", "", str(val), flags=re.IGNORECASE
    )
    return (
        sanitized.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def sanitize_markdown_text(val: Any, max_len: int = 1000) -> str:
    """Escapes HTML and neutralizes control characters in untrusted backend strings for Markdown."""
    if val is None:
        return ""
    cleaned = str(val).replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    return html.escape(cleaned, quote=True)


def clear_auth_session(session_state: Any) -> None:
    """Removes all authentication session entries."""
    for key in ("auth_token", "auth_user", "auth_role", "auth_expires_at"):
        session_state.pop(key, None)


def is_session_token_valid(session_state: Any, now_ts: float | None = None) -> bool:
    """Returns True only when a non-empty bearer token is present and unexpired."""
    token = session_state.get("auth_token")
    expires_at = session_state.get("auth_expires_at")
    if not token or not isinstance(token, str) or not token.strip():
        return False
    if expires_at is None:
        return False
    current = time.time() if now_ts is None else now_ts
    try:
        return float(expires_at) > current
    except (TypeError, ValueError):
        return False


def authenticate_operator(
    api_url: str,
    username: str,
    password: str,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Submits explicit operator credentials to POST /api/auth/token with sanitized error handling."""
    clean_user = username.strip()
    if not clean_user or not password:
        return {"ok": False, "error": "Username and password are required."}

    url = f"{api_url.rstrip('/')}/api/auth/token"
    try:
        res = requests.post(
            url,
            json={"username": clean_user, "password": password},
            timeout=timeout,
        )
        if res.status_code == 200:
            payload = res.json()
            token = payload.get("access_token")
            expires_in = payload.get("expires_in", 0)
            if not token or not isinstance(token, str) or not expires_in or int(expires_in) <= 0:
                return {"ok": False, "error": "Authentication response was invalid."}
            return {
                "ok": True,
                "access_token": token,
                "role": str(payload.get("role", "")),
                "username": clean_user.lower(),
                "expires_in": int(expires_in),
            }
        if res.status_code == 401:
            return {"ok": False, "error": "Invalid username or password."}
        if res.status_code == 429:
            return {"ok": False, "error": "Too many failed login attempts. Please retry later."}
        return {"ok": False, "error": f"Authentication service error (HTTP {res.status_code})."}
    except requests.Timeout:
        return {"ok": False, "error": "Authentication request timed out."}
    except Exception:
        return {"ok": False, "error": "Unable to reach authentication service."}


def fetch_backend_health(api_url: str, timeout: float = 3.0) -> dict[str, Any]:
    """Fetches dependency health status from GET /health/ready with sanitized error reporting."""
    url = f"{api_url.rstrip('/')}/health/ready"
    try:
        res = requests.get(url, timeout=timeout)
        if res.status_code in (200, 503):
            data = res.json()
            return {
                "status": data.get("status", "unhealthy"),
                "checks": data.get("checks", {}),
                "timestamp": data.get("timestamp"),
                "reachable": True,
            }
        return {
            "status": "unhealthy",
            "checks": {},
            "timestamp": None,
            "reachable": True,
            "error": f"HTTP {res.status_code}",
        }
    except requests.Timeout:
        return {
            "status": "unreachable",
            "checks": {"elasticsearch": "offline", "database": "offline", "ollama": "offline"},
            "timestamp": None,
            "reachable": False,
            "error": "Backend connection timed out",
        }
    except Exception:
        return {
            "status": "unreachable",
            "checks": {"elasticsearch": "offline", "database": "offline", "ollama": "offline"},
            "timestamp": None,
            "reachable": False,
            "error": "Failed to connect to backend service",
        }


def fetch_ingestion_status(
    api_url: str, auth_headers: dict[str, str], timeout: float = 3.0
) -> dict[str, Any]:
    """Queries /api/ingestion/status for checkpoint watermark, scheduler health, and lag metrics."""
    url = f"{api_url.rstrip('/')}/api/ingestion/status"
    try:
        res = requests.get(url, headers=auth_headers, timeout=timeout)
        if res.status_code == 200:
            return res.json()
        if res.status_code == 401:
            return {"status": "unauthorized", "unauthorized": True, "error": "Authentication required."}
        return {"status": "error", "error": f"HTTP {res.status_code}"}
    except requests.Timeout:
        return {"status": "unreachable", "error": "Ingestion status request timeout"}
    except Exception:
        return {"status": "unreachable", "error": "Unable to query ingestion status from backend"}


def fetch_metrics(api_url: str, timeout: float = 3.0) -> str:
    """Queries GET /metrics for Prometheus operational metrics exposition."""
    url = f"{api_url.rstrip('/')}/metrics"
    try:
        res = requests.get(url, timeout=timeout)
        if res.status_code == 200:
            return res.text
        return ""
    except Exception:
        return ""


def parse_prometheus_metrics(metrics_text: str | None) -> dict[str, Any]:
    """Parses Prometheus lifecycle counters from exposition text for UI meters.

    Explicitly returns status='unavailable' when metrics cannot be fetched,
    preventing misleading zero readings on service failure.
    """
    if not metrics_text or not metrics_text.strip():
        return {
            "status": "unavailable",
            "events_received": None,
            "events_processed": None,
            "events_deduplicated": None,
            "events_quarantined": None,
            "workflow_events_completed": None,
            "incidents_persisted": None,
            "checkpoint_advances": None,
            "ingested_total": None,
            "deduplicated_total": None,
            "workflows": {},
            "rules_fired": {},
        }

    metrics: dict[str, Any] = {
        "status": "available",
        "events_received": 0,
        "events_processed": 0,
        "events_deduplicated": 0,
        "events_quarantined": 0,
        "workflow_events_completed": 0,
        "incidents_persisted": 0,
        "checkpoint_advances": 0,
        "ingested_total": 0,
        "deduplicated_total": 0,
        "workflows": {},
        "rules_fired": {},
    }

    for line in metrics_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        key, val_str = parts[0], parts[1]
        try:
            val = float(val_str)
            if val.is_integer():
                val = int(val)
        except ValueError:
            continue

        if key in ("zylar_events_received_total", "zylar_ingested_events_total"):
            metrics["events_received"] = val
            metrics["ingested_total"] = val
        elif key == "zylar_events_processed_total":
            metrics["events_processed"] = val
        elif key in ("zylar_events_deduplicated_total", "zylar_deduplicated_events_total"):
            metrics["events_deduplicated"] = val
            metrics["deduplicated_total"] = val
        elif key == "zylar_events_quarantined_total":
            metrics["events_quarantined"] = val
        elif key == "zylar_workflow_events_completed_total":
            metrics["workflow_events_completed"] = val
        elif key == "zylar_incidents_persisted_total":
            metrics["incidents_persisted"] = val
        elif key == "zylar_ingestion_checkpoint_advances_total":
            metrics["checkpoint_advances"] = val
        elif key.startswith('zylar_workflow_executions_total{status="'):
            st_name = key.split('status="')[1].split('"}')[0]
            metrics["workflows"][st_name] = val
        elif key.startswith('zylar_detection_rules_fired_total{rule="'):
            rule_name = key.split('rule="')[1].split('"}')[0]
            metrics["rules_fired"][rule_name] = val

    return metrics


def fetch_threat_graph(
    api_url: str, auth_headers: dict[str, str], minutes: int = 15, timeout: float = 5.0
) -> dict[str, Any]:
    """Retrieves the canonical bounded threat correlation graph from GET /api/threat-graph."""
    url = f"{api_url.rstrip('/')}/api/threat-graph?minutes={minutes}"
    try:
        res = requests.get(url, headers=auth_headers, timeout=timeout)
        if res.status_code == 200:
            data = res.json()
            data["status"] = "available"
            return data
        if res.status_code == 401:
            return {
                "status": "unavailable",
                "unauthorized": True,
                "error": "Authentication required.",
                "dot_graph": "",
                "top_entities": [],
                "centrality_score": 0.0,
                "total_nodes": 0,
                "total_edges": 0,
                "truncated": False,
            }
        return {
            "status": "unavailable",
            "error": f"Search backend failure (HTTP {res.status_code})",
            "dot_graph": "",
            "top_entities": [],
            "centrality_score": 0.0,
            "total_nodes": 0,
            "total_edges": 0,
            "truncated": False,
        }
    except requests.Timeout:
        return {
            "status": "unavailable",
            "error": "Threat graph request timed out",
            "dot_graph": "",
            "top_entities": [],
            "centrality_score": 0.0,
            "total_nodes": 0,
            "total_edges": 0,
            "truncated": False,
        }
    except Exception:
        return {
            "status": "unavailable",
            "error": "Failed to connect to threat graph endpoint",
            "dot_graph": "",
            "top_entities": [],
            "centrality_score": 0.0,
            "total_nodes": 0,
            "total_edges": 0,
            "truncated": False,
        }


def extract_reports_summary(reports_res: dict[str, Any]) -> dict[str, Any]:
    """Extracts authoritative total count and current page metadata from /api/reports response.

    Uses the backend's authoritative `total` field for KPI display (never `len(reports)`).
    """
    if reports_res.get("status") != "available" or not isinstance(reports_res.get("data"), dict):
        return {
            "available": False,
            "reports": None,
            "total": None,
            "limit": 50,
            "offset": 0,
            "has_prev": False,
            "has_next": False,
        }
    data = reports_res["data"]
    reports = data.get("reports", [])
    if not isinstance(reports, list):
        reports = []
    raw_total = data.get("total")
    total = int(raw_total) if isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total >= 0 else None
    limit = int(data.get("limit", 50) or 50)
    offset = int(data.get("offset", 0) or 0)
    has_prev = offset > 0
    has_next = total is not None and (offset + limit) < total
    return {
        "available": True,
        "reports": reports,
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_prev": has_prev,
        "has_next": has_next,
    }


def fetch_json_resource(
    url: str, auth_headers: dict[str, str], timeout: float = 3.0
) -> dict[str, Any]:
    """Fetches an authenticated JSON endpoint, distinguishing unavailable/unauthorized states from empty data."""
    try:
        res = requests.get(url, headers=auth_headers, timeout=timeout)
        if res.status_code == 200:
            return {"status": "available", "data": res.json()}
        if res.status_code == 401:
            return {"status": "unauthorized", "unauthorized": True, "error": "Authentication required."}
        return {"status": "unavailable", "error": f"Backend error (HTTP {res.status_code})."}
    except requests.Timeout:
        return {"status": "unavailable", "error": "Backend request timed out."}
    except Exception:
        return {"status": "unavailable", "error": "Unable to reach backend service."}


def main() -> None:
    st.set_page_config(page_title="ZYLAR SOC", layout="wide", page_icon="🛡️")

    settings = get_settings()
    api_url = settings.effective_api_url

    st.title("🛡️ ZYLAR — AI-Assisted SOC Dashboard")

    # Enforce session expiration before making any authenticated call
    if "auth_token" in st.session_state and not is_session_token_valid(st.session_state):
        clear_auth_session(st.session_state)
        st.sidebar.warning("Your session has expired. Please sign in again.")

    st.sidebar.markdown("### 🔐 SOC Operator Access")
    if not is_session_token_valid(st.session_state):
        with st.sidebar.form("login_form", clear_on_submit=True):
            username_input = st.text_input("Username", value="", key="login_user")
            password_input = st.text_input("Password", value="", type="password", key="login_pass")
            submitted = st.form_submit_button("Sign in")

        if submitted:
            auth_res = authenticate_operator(
                api_url=api_url,
                username=username_input,
                password=password_input,
                timeout=settings.request_timeout_seconds,
            )
            if auth_res["ok"]:
                clear_auth_session(st.session_state)
                st.session_state["auth_token"] = auth_res["access_token"]
                st.session_state["auth_user"] = auth_res["username"]
                st.session_state["auth_role"] = auth_res["role"]
                st.session_state["auth_expires_at"] = time.time() + int(auth_res["expires_in"])
                st.rerun()
            else:
                st.sidebar.error(auth_res["error"])

        health_data = fetch_backend_health(api_url, timeout=settings.request_timeout_seconds)
        if health_data["reachable"]:
            st.info("Sign in using your SOC operator credentials in the sidebar to view telemetry.")
        else:
            st.error("Backend API unavailable. Sign in once the backend is reachable.")
        return

    # Auto-refresh only for authenticated active sessions
    st_autorefresh(interval=15000, limit=None, key="zylar_autorefresh")

    st.sidebar.caption(
        f"Signed in as `{sanitize_markdown_text(st.session_state.get('auth_user', ''))}` "
        f"(`{sanitize_markdown_text(st.session_state.get('auth_role', ''))}`)"
    )
    if st.sidebar.button("Sign out"):
        clear_auth_session(st.session_state)
        st.rerun()

    auth_headers = {"Authorization": f"Bearer {st.session_state['auth_token']}"}

    # Query operational health from /health/ready
    health_data = fetch_backend_health(api_url, timeout=settings.request_timeout_seconds)
    backend_status = health_data.get("status", "unreachable")
    checks = health_data.get("checks", {})

    # Fetch Ingestion Watermark and Checkpoint Lag
    ingestion_data = fetch_ingestion_status(
        api_url, auth_headers, timeout=settings.request_timeout_seconds
    )
    if ingestion_data.get("unauthorized"):
        clear_auth_session(st.session_state)
        st.error("Session rejected by backend (HTTP 401). Please sign in again.")
        st.stop()

    ingestion_available = ingestion_data.get("status") not in ("error", "unreachable", "unauthorized")
    scheduler_info = ingestion_data.get("scheduler", {}) if ingestion_available else {}
    scheduler_running = scheduler_info.get("running", False)
    scheduler_status_str = scheduler_info.get("status", "unavailable")

    if not health_data["reachable"]:
        autonomous_mode_text = "**OFFLINE**"
    elif not ingestion_available:
        autonomous_mode_text = "**UNAVAILABLE**"
    elif scheduler_running:
        autonomous_mode_text = "**ACTIVE**"
    else:
        autonomous_mode_text = f"**{sanitize_markdown_text(str(scheduler_status_str).upper())}**"

    st.sidebar.markdown(f"### 🤖 Worker Mode: {autonomous_mode_text}")
    st.sidebar.markdown(f"*Last refresh: {time.strftime('%H:%M:%S')}*")
    st.sidebar.markdown("---")

    # System Status Banner
    if backend_status == "ready":
        st.success("🟢 **System Operational**: Core dependencies (PostgreSQL, Elasticsearch) healthy.")
    elif backend_status == "degraded":
        st.warning("🟡 **System Degraded**: Core services up; optional LLM offline with deterministic fallback.")
    else:
        st.error("🔴 **System Unhealthy / Unreachable**: Backend API or critical dependency unavailable.")

    # Sidebar System Monitor
    st.sidebar.markdown("**System Monitor**")
    es_status = str(checks.get("elasticsearch", "offline"))
    st.sidebar.markdown(f"{'✔️' if es_status == 'healthy' else '❌'} **Elasticsearch**: {sanitize_markdown_text(es_status.capitalize())}")
    st.sidebar.markdown(f"{'✔️' if health_data['reachable'] else '❌'} **FastAPI Backend**: {'Online' if health_data['reachable'] else 'Offline'}")
    db_status = str(checks.get("database", "offline"))
    st.sidebar.markdown(f"{'✔️' if db_status == 'healthy' else '❌'} **PostgreSQL DB**: {sanitize_markdown_text(db_status.capitalize())}")
    ollama_status = str(checks.get("ollama", "offline"))
    ollama_icon = "✔️" if ollama_status == "healthy" else ("⚠️" if ollama_status == "degraded" else "❌")
    st.sidebar.markdown(f"{ollama_icon} **Ollama Runtime**: {sanitize_markdown_text(ollama_status.capitalize())}")
    sched_icon = "✔️" if scheduler_running else ("⚠️" if scheduler_status_str == "stopped" else "❌")
    st.sidebar.markdown(f"{sched_icon} **Scheduler**: {sanitize_markdown_text(str(scheduler_status_str).capitalize())}")

    st.sidebar.markdown("---")
    st.sidebar.markdown("**Ingestion Worker Status**")
    if not ingestion_available:
        st.sidebar.caption("Worker status unavailable.")
    else:
        active_workers = ingestion_data.get("active_workers", [])
        if active_workers:
            for w in active_workers:
                w_name = sanitize_markdown_text(w.get("worker_name", "worker"))
                w_status = sanitize_markdown_text(str(w.get("status", "UNKNOWN")).upper())
                w_lag = w.get("heartbeat_lag_seconds")
                w_host = sanitize_markdown_text(w.get("hostname", "unknown"))
                is_healthy = w_status == "ACTIVE" and (w_lag is None or w_lag <= 30.0)
                st.sidebar.markdown(f"{'✔️' if is_healthy else '⚠️'} **{w_name}** (`{w_status}`)")
                st.sidebar.caption(
                    f"Host: `{w_host}` | Lag: `{f'{w_lag:.1f}s' if w_lag is not None else 'N/A'}`"
                )
        else:
            st.sidebar.caption("No dedicated workers registered in PostgreSQL.")

        lease_owner = ingestion_data.get("lease_owner")
        lease_gen = ingestion_data.get("lease_generation")
        if lease_owner:
            st.sidebar.caption(f"Lease Owner: `{sanitize_markdown_text(lease_owner)}` (Gen {lease_gen})")

    prom_raw = fetch_metrics(api_url, timeout=settings.request_timeout_seconds)
    prom_metrics = parse_prometheus_metrics(prom_raw)

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "🔴 Real-time Dashboard",
            "📊 SOC Observability & Metrics",
            "📄 Incident Timeline",
            "🧠 Threat Graph & Intelligence",
        ]
    )

    page_size = 50
    current_page = max(0, int(st.session_state.get("reports_page", 0) or 0))
    reports_offset = current_page * page_size

    logs_res = fetch_json_resource(
        f"{api_url}/api/logs/recent?minutes=10", auth_headers, timeout=settings.request_timeout_seconds
    )
    reports_res = fetch_json_resource(
        f"{api_url}/api/reports?limit={page_size}&offset={reports_offset}",
        auth_headers,
        timeout=settings.request_timeout_seconds,
    )
    offenders_res = fetch_json_resource(
        f"{api_url}/api/offenders", auth_headers, timeout=settings.request_timeout_seconds
    )

    if any(r.get("unauthorized") for r in (logs_res, reports_res, offenders_res)):
        clear_auth_session(st.session_state)
        st.error("Session expired or unauthorized (HTTP 401). Please sign in again.")
        st.stop()

    reports_summary = extract_reports_summary(reports_res)
    reports_list: list[dict[str, Any]] | None = reports_summary["reports"]
    reports_total: int | None = reports_summary["total"]
    recent_logs: list[dict[str, Any]] | None = (
        logs_res["data"].get("logs", []) if logs_res["status"] == "available" else None
    )
    offenders_data: dict[str, Any] | None = (
        offenders_res["data"].get("data", {}) if offenders_res["status"] == "available" else None
    )
    top_ips = offenders_data.get("top_ips", []) if offenders_data is not None else None
    top_users = offenders_data.get("top_users", []) if offenders_data is not None else None

    with tab1:
        col_kpi1, col_kpi2, col_kpi3 = st.columns(3)
        col_kpi1.metric("Recent Logs (10m)", len(recent_logs) if recent_logs is not None else "Unavailable")
        col_kpi2.metric("Detected Incidents", reports_total if reports_total is not None else "Unavailable")
        col_kpi3.metric("Known Malicious IPs", len(top_ips) if top_ips is not None else "Unavailable")

        if any(r["status"] != "available" for r in (logs_res, reports_res, offenders_res)):
            st.warning("One or more backend endpoints are currently unavailable.")

        st.subheader("🔥 Top Malicious Offenders")
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Top Source IPs by Failed/Rejected Activity**")
            if top_ips is None:
                st.warning("Offender IP data unavailable.")
            elif top_ips:
                st.dataframe(pd.DataFrame(top_ips), use_container_width=True)
            else:
                st.info("No offender IP records in database.")
        with c2:
            st.markdown("**Top Targeted Users by Failed Activity**")
            if top_users is None:
                st.warning("Offender user data unavailable.")
            elif top_users:
                st.dataframe(pd.DataFrame(top_users), use_container_width=True)
            else:
                st.info("No offender user records in database.")

    with tab2:
        st.header("SOC Ingestion & Prometheus Metrics")
        st.subheader("Checkpoint Ingestion Status")
        if not ingestion_available:
            st.warning("⚠️ Checkpoint ingestion status currently unavailable.")
        else:
            col_ing1, col_ing2, col_ing3, col_ing4 = st.columns(4)
            watermark_ts = ingestion_data.get("last_processed_timestamp")
            lag_sec = ingestion_data.get("lag_seconds")
            events_processed = ingestion_data.get("events_processed_count")
            dead_letters = ingestion_data.get("dead_letters_count")
            col_ing1.metric("Watermark Timestamp", str(watermark_ts)[:19] if watermark_ts else "None")
            col_ing2.metric("Ingestion Lag", f"{lag_sec:.1f}s" if lag_sec is not None else "N/A")
            col_ing3.metric("Events Processed (DB)", events_processed if events_processed is not None else "Unavailable")
            col_ing4.metric("Quarantined Dead Letters", dead_letters if dead_letters is not None else "Unavailable")

        st.subheader("Prometheus Operational Counters")
        if prom_metrics.get("status") == "unavailable":
            st.warning("⚠️ Operational metrics telemetry currently unavailable (cannot connect to /metrics).")
        else:
            col_pm1, col_pm2, col_pm3, col_pm4 = st.columns(4)
            col_pm1.metric("Events Received (Boundary)", prom_metrics["events_received"])
            col_pm2.metric("Events Processed (Durable)", prom_metrics["events_processed"])
            col_pm3.metric("Events Deduplicated", prom_metrics["events_deduplicated"])
            col_pm4.metric("Events Quarantined", prom_metrics["events_quarantined"])
            col_pm5, col_pm6, col_pm7 = st.columns(3)
            col_pm5.metric("Workflow Events Completed", prom_metrics.get("workflow_events_completed", 0))
            col_pm6.metric("Incidents Persisted (PostgreSQL)", prom_metrics.get("incidents_persisted", 0))
            col_pm7.metric("Checkpoint Advances (PostgreSQL)", prom_metrics.get("checkpoint_advances", 0))

        st.subheader("Deterministic SOC Rules Triggered")
        rules_map = prom_metrics.get("rules_fired", {})
        if rules_map:
            rules_df = pd.DataFrame(
                [{"Rule Identifier": r, "Triggers Count": cnt} for r, cnt in rules_map.items()]
            )
            st.dataframe(rules_df, use_container_width=True)
        elif prom_metrics.get("status") == "available":
            st.info("No detection rules triggered in current metric epoch.")

        st.subheader("Autonomous Workflow Executions")
        wf_counts = prom_metrics.get("workflows", {})
        if wf_counts:
            col_w1, col_w2 = st.columns(2)
            col_w1.metric("Workflows Completed (Success)", str(wf_counts.get("success", 0)))
            col_w2.metric("Workflows Failed", str(wf_counts.get("failed", 0)))
        elif prom_metrics.get("status") == "available":
            st.info("No workflow executions recorded yet.")

    with tab3:
        st.header("Incident Timeline")
        if reports_list is None:
            st.warning("Incident reports unavailable.")
        else:
            has_any_reports = bool(
                reports_list
                or reports_summary["has_prev"]
                or reports_summary["has_next"]
                or (reports_total is not None and reports_total > 0)
            )
            if has_any_reports:
                pg_c1, pg_c2, pg_c3 = st.columns([1, 2, 1])
                with pg_c1:
                    if st.button("Previous Page", disabled=not reports_summary["has_prev"], key="rep_prev"):
                        st.session_state["reports_page"] = max(0, current_page - 1)
                        st.rerun()
                with pg_c2:
                    total_label = reports_total if reports_total is not None else "?"
                    st.caption(f"Page {current_page + 1} (showing offset {reports_offset}, total {total_label})")
                with pg_c3:
                    if st.button("Next Page", disabled=not reports_summary["has_next"], key="rep_next"):
                        st.session_state["reports_page"] = current_page + 1
                        st.rerun()
            if reports_list:
                for rep in reports_list:
                    risk = rep.get("risk_score", 0)
                    category = rep.get("risk_category") or DEFAULT_RISK_POLICY.get_category_for_score(risk)
                    color_map = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
                    color = color_map.get(category, "⚪")
                    ts_label = sanitize_markdown_text(rep.get("timestamp", ""))
                    cls_label = sanitize_markdown_text(rep.get("attack_classification", "Unknown"))
                    cat_label = sanitize_markdown_text(category)

                    with st.expander(f"{color} {ts_label} | {cls_label} ({cat_label} - Risk: {risk}/100)"):
                        st.markdown(f"**Incident ID:** `{sanitize_markdown_text(rep.get('incident_id'))}`")
                        st.markdown(f"**Anomalous Events Triaged:** {rep.get('anomalous_events_count', 'N/A')}")
                        if rep.get("risk_policy_version"):
                            st.markdown(f"**Risk Policy Version:** `{sanitize_markdown_text(rep.get('risk_policy_version'))}`")
                        st.subheader("Advisory Mitigation Plan (Human Review Required)")
                        for step in rep.get("mitigation_plan", []):
                            st.markdown(f"- {sanitize_markdown_text(step)}")
                        st.subheader("Threat Intelligence")
                        st.json(rep.get("threat_intel"))
            elif has_any_reports:
                st.warning(
                    "No readable report artifacts on this page (incidents exist; artifacts may be unavailable or pending recovery)."
                )
            else:
                st.info("No incidents generated yet.")

    with tab4:
        st.header("Threat Correlation Graph")
        graph_data = fetch_threat_graph(
            api_url=api_url,
            auth_headers=auth_headers,
            minutes=15,
            timeout=settings.request_timeout_seconds,
        )
        if graph_data.get("unauthorized"):
            clear_auth_session(st.session_state)
            st.error("Session expired or unauthorized (HTTP 401). Please sign in again.")
            st.stop()
        if graph_data.get("status") == "unavailable":
            st.error(f"🔴 Threat Graph Unavailable: {sanitize_markdown_text(graph_data.get('error', 'Unable to query backend'))}")
        else:
            dot_graph = graph_data.get("dot_graph", "")
            top_entities = graph_data.get("top_entities", [])
            centrality_score = graph_data.get("centrality_score", 0.0)
            total_nodes = graph_data.get("total_nodes", 0)
            total_edges = graph_data.get("total_edges", 0)
            c_g1, c_g2, c_g3 = st.columns(3)
            c_g1.metric("Graph Entities (Nodes)", total_nodes)
            c_g2.metric("Correlated Links (Edges)", total_edges)
            c_g3.metric("Max Centrality Score", f"{centrality_score:.1f}/100")
            if graph_data.get("truncated"):
                st.warning("⚠️ Threat graph bounded by safety limits.")
            if dot_graph and total_nodes > 0:
                st.graphviz_chart(dot_graph)
                if top_entities:
                    st.markdown("**Top Highly Connected Entities**")
                    for ent in top_entities:
                        st.markdown(f"- `{sanitize_markdown_text(ent)}`")
            else:
                st.info("No active threat relationships in the current time window.")


if __name__ == "__main__":
    main()
