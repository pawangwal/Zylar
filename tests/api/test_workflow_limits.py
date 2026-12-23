from __future__ import annotations

import threading
from unittest.mock import MagicMock, patch

import pytest
from api.main import app
from fastapi.testclient import TestClient
from pydantic import ValidationError

from zylar.core.security import Role, create_access_token, reset_user_store
from zylar.domain.events import NormalizedEvent

client = TestClient(app)


@pytest.fixture(autouse=True)
def _users_for_limits():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from zylar.core.security import get_user_store
    from zylar.persistence.models import Base

    reset_user_store()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine, tables=[Base.metadata.tables["users"]])
    store = get_user_store(session_factory=sessionmaker(bind=engine))
    store.create_user("analyst_limits", "AnalystLimits123!", Role.ANALYST)
    yield
    Base.metadata.drop_all(engine, tables=[Base.metadata.tables["users"]])
    engine.dispose()
    reset_user_store()


def _event(idx: int, source: str = "zeek") -> dict:
    return {
        "event_id": f"ev-{idx}",
        "timestamp": "2026-10-25T14:00:00Z",
        "event_type": "network",
        "source_ip": "10.0.0.1",
        "source": source,
    }


def _analyst_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token('analyst_limits', Role.ANALYST)}"}


def test_workflow_empty_batch_rejected():
    res = client.post("/api/workflow/run", json={"events": []}, headers=_analyst_headers())
    assert res.status_code == 422


def test_workflow_exact_max_batch_accepted_and_oversized_rejected():
    with patch("ollama.Client"), patch("api.main.build_workflow") as mock_wf:
        mock_wf.return_value.invoke.return_value = {
            "incident_id": "INC-MAX",
            "attack_classification": "None",
            "risk_score": 0,
            "risk_category": "Low",
            "mitigation_plan": [],
        }
        ok = client.post(
            "/api/workflow/run",
            json={"events": [_event(i) for i in range(500)]},
            headers=_analyst_headers(),
        )
        assert ok.status_code == 200

    too_big = client.post(
        "/api/workflow/run",
        json={"events": [_event(i) for i in range(501)]},
        headers=_analyst_headers(),
    )
    assert too_big.status_code == 422


def test_workflow_duplicate_event_ids_rejected():
    res = client.post(
        "/api/workflow/run",
        json={"events": [_event(1), _event(1)]},
        headers=_analyst_headers(),
    )
    assert res.status_code == 422


@pytest.mark.parametrize("length", [64, 128])
def test_normalized_event_source_length_accepted(length: int):
    ev = NormalizedEvent.model_validate(_event(1, source="s" * length))
    assert len(ev.source) == length


def test_normalized_event_source_length_129_rejected():
    with pytest.raises(ValidationError):
        NormalizedEvent.model_validate(_event(1, source="s" * 129))


def test_workflow_concurrency_saturation_returns_429_and_releases_on_error():
    import api.main as api_main

    # Replace module semaphore with capacity 1 and acquire it to simulate saturation
    orig_sem = api_main._workflow_semaphore
    test_sem = threading.BoundedSemaphore(1)
    assert test_sem.acquire(blocking=False) is True
    api_main._workflow_semaphore = test_sem
    try:
        res_sat = client.post(
            "/api/workflow/run",
            json={"events": [_event(1)]},
            headers=_analyst_headers(),
        )
        assert res_sat.status_code == 429
        assert res_sat.headers.get("Retry-After") == "1"

        # Release and confirm exception inside workflow still releases permit
        test_sem.release()
        with patch("api.main.build_workflow") as mock_wf:
            mock_graph = MagicMock()
            mock_graph.invoke.side_effect = RuntimeError("boom")
            mock_wf.return_value = mock_graph
            res_err = client.post(
                "/api/workflow/run",
                json={"events": [_event(2)]},
                headers=_analyst_headers(),
            )
        assert res_err.status_code == 500
        # Permit must be back (can acquire immediately)
        assert test_sem.acquire(blocking=False) is True
    finally:
        api_main._workflow_semaphore = orig_sem
