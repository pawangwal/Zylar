from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from api.main import app
from fastapi.testclient import TestClient

from zylar.core.security import Role, UserPrincipal, get_current_user
from zylar.persistence.exceptions import IdempotencyConflictError, PersistenceError

_SAMPLE_PAYLOAD = {
    "events": [
        {
            "event_id": "test-ev-1",
            "timestamp": "2026-12-21T18:00:00Z",
            "event_type": "authentication",
            "source_ip": "198.51.100.1",
            "user": "test_user",
            "status": "failed",
            "destination_port": 22,
            "details": "test event",
        }
    ]
}


@pytest.fixture
def workflow_client():
    had_override = get_current_user in app.dependency_overrides
    previous_override = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
        subject="test_analyst",
        role=Role.ANALYST,
    )
    client = TestClient(app)
    try:
        yield client
    finally:
        client.close()
        if had_override:
            app.dependency_overrides[get_current_user] = previous_override
        else:
            app.dependency_overrides.pop(get_current_user, None)


def test_run_workflow_returns_409_on_idempotency_conflict(workflow_client: TestClient):
    fake_graph = MagicMock()
    fake_graph.invoke.side_effect = IdempotencyConflictError(
        "duplicate conflicting payload internal_key=secret-key-99"
    )
    with patch("api.main.build_workflow", return_value=fake_graph):
        resp = workflow_client.post("/api/workflow/run", json=_SAMPLE_PAYLOAD)
    assert resp.status_code == 409
    body = resp.json()
    assert body["error"] == "The workflow conflicts with an existing request."
    assert "correlation_id" in body
    assert "duplicate conflicting payload" not in resp.text
    assert "secret-key-99" not in resp.text


def test_run_workflow_does_not_map_generic_persistence_error_to_409(workflow_client: TestClient):
    fake_graph = MagicMock()
    fake_graph.invoke.side_effect = PersistenceError("db write failed")
    with patch("api.main.build_workflow", return_value=fake_graph):
        resp = workflow_client.post("/api/workflow/run", json=_SAMPLE_PAYLOAD)
    assert resp.status_code == 500
    assert "db write failed" not in resp.text


def test_workflow_client_fixture_preserves_unrelated_dependency_overrides():
    sentinel_dep = object()
    sentinel_override = object()
    app.dependency_overrides[sentinel_dep] = sentinel_override  # type: ignore[index]
    try:
        had_override = get_current_user in app.dependency_overrides
        previous_override = app.dependency_overrides.get(get_current_user)
        app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
            subject="test_analyst",
            role=Role.ANALYST,
        )
        client = TestClient(app)
        client.close()
        if had_override:
            app.dependency_overrides[get_current_user] = previous_override
        else:
            app.dependency_overrides.pop(get_current_user, None)
        assert app.dependency_overrides.get(sentinel_dep) is sentinel_override
    finally:
        app.dependency_overrides.pop(sentinel_dep, None)
