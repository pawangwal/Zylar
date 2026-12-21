from __future__ import annotations

from unittest.mock import patch

import pytest
from api.main import app
from fastapi.testclient import TestClient

from zylar.core.security import Role, create_access_token, get_user_store

client = TestClient(app)


@pytest.fixture(autouse=True)
def ensure_test_users():
    """Ensures test database and required users exist in user store for RBAC tests."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from zylar.core.security import get_login_throttler, reset_user_store
    from zylar.core.settings import get_settings
    from zylar.persistence.models import Base

    reset_user_store()
    get_login_throttler().reset()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine, tables=[Base.metadata.tables["users"]])
    session_factory = sessionmaker(bind=engine)

    store = get_user_store(session_factory=session_factory)
    settings = get_settings()

    # Provision bootstrap admin for auth tests
    admin_user = settings.bootstrap_admin_username
    admin_pass = settings.bootstrap_admin_password.get_secret_value()
    if not store.get_user(admin_user):
        store.create_user(admin_user, admin_pass, Role.ADMIN)

    if not store.get_user("analyst_test"):
        store.create_user("analyst_test", "AnalystPass123!", Role.ANALYST)
    if not store.get_user("viewer_test"):
        store.create_user("viewer_test", "ViewerPass123!", Role.VIEWER)

    yield store

    Base.metadata.drop_all(engine, tables=[Base.metadata.tables["users"]])
    engine.dispose()
    reset_user_store()
    get_login_throttler().reset()


def test_token_endpoint_authenticates_bootstrap_admin():
    from zylar.core.settings import get_settings

    settings = get_settings()
    response = client.post(
        "/api/auth/token",
        json={
            "username": settings.bootstrap_admin_username,
            "password": settings.bootstrap_admin_password.get_secret_value(),
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"].lower() == "bearer"
    assert data["role"] == "admin"


def test_token_endpoint_rejects_invalid_password():
    from zylar.core.settings import get_settings

    settings = get_settings()
    response = client.post(
        "/api/auth/token",
        json={"username": settings.bootstrap_admin_username, "password": "wrong-password"},
    )
    assert response.status_code == 401
    assert "Invalid username or password" in response.text


def test_token_endpoint_rejects_unknown_user():
    response = client.post(
        "/api/auth/token",
        json={"username": "non_existent_user", "password": "any-password"},
    )
    assert response.status_code == 401


@pytest.mark.parametrize(
    ("method", "route", "body"),
    [
        ("post", "/api/workflow/run", {"events": []}),
        ("get", "/api/logs/recent", None),
        ("get", "/api/reports", None),
        ("get", "/api/offenders", None),
        ("get", "/api/ingestion/status", None),
        ("get", "/api/threat-graph", None),
    ],
)
def test_unauthenticated_requests_return_401(method: str, route: str, body: dict | None):
    if method == "post":
        response = client.post(route, json=body)
    else:
        response = client.get(route)
    assert response.status_code == 401
    assert (
        "Authorization" in response.text
        or "credentials" in response.text
        or "token" in response.text.lower()
    )


def test_workflow_run_rbac_viewer_forbidden():
    viewer_token = create_access_token("viewer_test", Role.VIEWER)
    headers = {"Authorization": f"Bearer {viewer_token}"}
    payload = {
        "events": [
            {
                "event_id": "test-1",
                "timestamp": "2026-10-25T14:00:00Z",
                "event_type": "network",
            }
        ]
    }
    response = client.post("/api/workflow/run", json=payload, headers=headers)
    assert response.status_code == 403
    assert "Forbidden" in response.text


def test_workflow_run_rbac_analyst_and_admin_allowed():
    payload = {
        "events": [
            {
                "event_id": "test-1",
                "timestamp": "2026-10-25T14:00:00Z",
                "event_type": "network",
                "source_ip": "10.0.0.1",
            }
        ]
    }

    with patch("ollama.Client"):
        # Analyst allowed
        analyst_token = create_access_token("analyst_test", Role.ANALYST)
        res_analyst = client.post(
            "/api/workflow/run",
            json=payload,
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert res_analyst.status_code == 200

        # Admin allowed (use configured bootstrap admin subject for DB-backed verification)
        from zylar.core.settings import get_settings

        admin_token = create_access_token(get_settings().bootstrap_admin_username, Role.ADMIN)
        res_admin = client.post(
            "/api/workflow/run",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert res_admin.status_code == 200


def test_read_routes_accessible_by_authenticated_viewer():
    viewer_token = create_access_token("viewer_test", Role.VIEWER)
    headers = {"Authorization": f"Bearer {viewer_token}"}

    # /api/reports
    res_reports = client.get("/api/reports", headers=headers)
    assert res_reports.status_code == 200

    # /api/offenders (mock storage helper so RBAC test stays isolated from live PostgreSQL)
    with patch("api.main.get_top_offenders", return_value={"ips": [], "users": []}):
        res_offenders = client.get("/api/offenders", headers=headers)
    assert res_offenders.status_code == 200


def test_request_correlation_id_propagated():
    from zylar.core.settings import get_settings

    settings = get_settings()
    creds = {
        "username": settings.bootstrap_admin_username,
        "password": settings.bootstrap_admin_password.get_secret_value(),
    }
    # When client sends X-Correlation-ID
    client_corr_id = "test-corr-id-12345"
    response = client.post(
        "/api/auth/token",
        json=creds,
        headers={"X-Correlation-ID": client_corr_id},
    )
    assert response.headers.get("X-Correlation-ID") == client_corr_id

    # When client does not send X-Correlation-ID, server generates one
    res_auto = client.post(
        "/api/auth/token",
        json=creds,
    )
    generated_id = res_auto.headers.get("X-Correlation-ID")
    assert generated_id is not None
    assert generated_id.startswith("req-")


def test_exception_redaction_on_workflow_failure():
    analyst_token = create_access_token("analyst_test", Role.ANALYST)
    payload = {
        "events": [
            {
                "event_id": "test-1",
                "timestamp": "2026-10-25T14:00:00Z",
                "event_type": "network",
                "source_ip": "10.0.0.1",
            }
        ]
    }
    with patch("api.main.build_workflow") as mock_wf:
        mock_wf.side_effect = RuntimeError("sensitive_internal_connection_failure_host_secret_db")
        res = client.post(
            "/api/workflow/run",
            json=payload,
            headers={
                "Authorization": f"Bearer {analyst_token}",
                "X-Correlation-ID": "test-redact-corr",
            },
        )
    assert res.status_code == 500
    data = res.json()
    assert "error" in data
    # Sensitive internal error must be completely redacted from the client response
    assert "sensitive_internal_connection_failure_host_secret_db" not in data["error"]
    assert data["error"] == "Workflow execution failed due to an internal processing error."
    assert data["correlation_id"] == "test-redact-corr"


def test_exception_redaction_on_logs_failure():
    viewer_token = create_access_token("viewer_test", Role.VIEWER)
    with patch("api.main.Elasticsearch") as mock_es:
        mock_es.return_value.search.side_effect = ConnectionError(
            "internal_es_failed_on_private_port_9200"
        )
        res = client.get(
            "/api/logs/recent",
            headers={"Authorization": f"Bearer {viewer_token}", "X-Correlation-ID": "test-es-fail"},
        )
    assert res.status_code == 502
    data = res.json()
    assert "internal_es_failed_on_private_port_9200" not in data["error"]
    assert data["error"] == "Failed to retrieve recent logs from search backend."
    assert data["correlation_id"] == "test-es-fail"


def test_exception_redaction_on_offenders_failure():
    viewer_token = create_access_token("viewer_test", Role.VIEWER)
    with patch("api.main.get_top_offenders", side_effect=Exception("sqlite_table_locked_on_disk")):
        res = client.get(
            "/api/offenders",
            headers={
                "Authorization": f"Bearer {viewer_token}",
                "X-Correlation-ID": "test-sqlite-fail",
            },
        )
    assert res.status_code == 502
    data = res.json()
    assert "sqlite_table_locked_on_disk" not in data["error"]
    assert data["error"] == "Failed to retrieve offender statistics from storage backend."
    assert data["correlation_id"] == "test-sqlite-fail"


# ---------------------------------------------------------------------------
# Phase 9 P9.03: JWT Claim Validation, Immediate Revocation & Throttling
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("missing_claim", ["exp", "iat", "sub", "iss", "aud", "role"])
def test_jwt_missing_required_claim_rejected(missing_claim: str):
    from datetime import UTC, datetime, timedelta

    import jwt

    from zylar.core.security import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
    from zylar.core.settings import get_settings

    now = datetime.now(UTC)
    payload = {
        "sub": "analyst_test",
        "role": "analyst",
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    payload.pop(missing_claim)
    token = jwt.encode(
        payload,
        get_settings().auth_signing_key.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )
    res = client.get("/api/reports", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401


@pytest.mark.parametrize(
    ("claim_key", "bad_value"),
    [("iss", "wrong-issuer"), ("aud", "wrong-audience")],
)
def test_jwt_wrong_issuer_or_audience_rejected(claim_key: str, bad_value: str):
    from datetime import UTC, datetime, timedelta

    import jwt

    from zylar.core.security import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
    from zylar.core.settings import get_settings

    now = datetime.now(UTC)
    payload = {
        "sub": "analyst_test",
        "role": "analyst",
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    payload[claim_key] = bad_value
    token = jwt.encode(
        payload,
        get_settings().auth_signing_key.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )
    res = client.get("/api/reports", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401


def test_expired_jwt_rejected():
    from datetime import timedelta

    expired_token = create_access_token(
        "analyst_test", Role.ANALYST, expires_delta=timedelta(seconds=-10)
    )
    res = client.get("/api/reports", headers={"Authorization": f"Bearer {expired_token}"})
    assert res.status_code == 401
    assert "expired" in res.text.lower()


def test_disabled_user_token_rejected_immediately(ensure_test_users):
    store = ensure_test_users
    token = create_access_token("analyst_test", Role.ANALYST)
    headers = {"Authorization": f"Bearer {token}"}

    # Valid before disabling
    assert client.get("/api/reports", headers=headers).status_code == 200

    # Immediately revoked once disabled in DB
    store.disable_user("analyst_test")
    res = client.get("/api/reports", headers=headers)
    assert res.status_code == 401


def test_deleted_user_token_rejected_immediately():
    ghost_token = create_access_token("deleted_operator", Role.ADMIN)
    res = client.get("/api/reports", headers={"Authorization": f"Bearer {ghost_token}"})
    assert res.status_code == 401


def test_role_downgrade_in_db_takes_effect_immediately(ensure_test_users):
    from zylar.persistence.repositories import UserRepository

    store = ensure_test_users
    stale_analyst_token = create_access_token("analyst_test", Role.ANALYST)
    with store._session_factory() as session:
        with session.begin():
            repo = UserRepository(session)
            user = repo.get_by_username("analyst_test")
            assert user is not None
            repo.update_role(user.id, "viewer")

    payload = {
        "events": [
            {
                "event_id": "downgrade-1",
                "timestamp": "2026-10-25T14:00:00Z",
                "event_type": "network",
                "source_ip": "10.0.0.1",
            }
        ]
    }
    res = client.post(
        "/api/workflow/run",
        json=payload,
        headers={"Authorization": f"Bearer {stale_analyst_token}"},
    )
    assert res.status_code == 403
    assert "viewer" in res.text.lower()


def test_login_throttler_shares_bucket_across_case_and_whitespace():
    variants = ["Analyst_Test", " analyst_test ", "ANALYST_TEST", "analyst_test", "  AnAlYsT_tEsT"]
    for idx, username in enumerate(variants):
        res = client.post(
            "/api/auth/token",
            json={"username": username, "password": f"wrong-{idx}"},
        )
        assert res.status_code == 401

    locked_res = client.post(
        "/api/auth/token",
        json={"username": "analyst_test", "password": "AnalystPass123!"},
    )
    assert locked_res.status_code == 429
    assert "Retry-After" in locked_res.headers


def test_identity_store_error_fails_closed_with_503():
    token = create_access_token("analyst_test", Role.ANALYST)
    with patch("zylar.core.security.get_user_store", side_effect=RuntimeError("db down")):
        res = client.get("/api/reports", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 503
    assert "db down" not in res.text


def test_public_probes_and_metrics_accessible_without_auth():
    assert client.get("/health/live").status_code == 200
    metrics_res = client.get("/metrics")
    assert metrics_res.status_code == 200
    assert "text/plain" in metrics_res.headers.get("content-type", "")


def test_viewer_read_routes_ingestion_status_and_threat_graph():
    from unittest.mock import MagicMock

    viewer_token = create_access_token("viewer_test", Role.VIEWER)
    headers = {"Authorization": f"Bearer {viewer_token}"}

    with patch("api.main.UnitOfWork") as mock_uow_cls:
        mock_uow = MagicMock()
        mock_uow.__enter__.return_value = mock_uow
        mock_uow.checkpoints.get.return_value = None
        mock_uow.checkpoints.get_checkpoint_lag_seconds.return_value = None
        mock_uow.checkpoints.get_dead_letter_count.return_value = 0
        mock_uow.workers.get_active_workers.return_value = []
        mock_uow_cls.return_value = mock_uow
        assert client.get("/api/ingestion/status", headers=headers).status_code == 200

    with patch("api.main.Elasticsearch") as mock_es:
        mock_es.return_value.search.return_value = {"hits": {"hits": []}}
        assert client.get("/api/threat-graph", headers=headers).status_code == 200
