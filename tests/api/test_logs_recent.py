from __future__ import annotations

from unittest.mock import patch

import pytest
from api.main import app
from elasticsearch.exceptions import AuthenticationException, ConnectionTimeout, NotFoundError
from fastapi.testclient import TestClient

from zylar.core.security import Role, create_access_token, get_user_store, reset_user_store

client = TestClient(app)


@pytest.fixture(autouse=True)
def _logs_test_users():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from zylar.persistence.models import Base

    reset_user_store()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine, tables=[Base.metadata.tables["users"]])
    store = get_user_store(session_factory=sessionmaker(bind=engine))
    store.create_user("logs_viewer", "LogsViewerPass!123", Role.VIEWER)
    yield
    Base.metadata.drop_all(engine, tables=[Base.metadata.tables["users"]])
    engine.dispose()
    reset_user_store()


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token('logs_viewer', Role.VIEWER)}"}


def test_logs_recent_unauthenticated_returns_401():
    assert client.get("/api/logs/recent").status_code == 401


def test_logs_recent_missing_index_returns_empty_list():
    with patch("api.main.Elasticsearch") as mock_es:
        mock_es.return_value.search.side_effect = NotFoundError(
            "index_not_found_exception",
            meta=None,
            body=None,  # type: ignore[arg-type]
        )
        res = client.get("/api/logs/recent", headers=_headers())
    assert res.status_code == 200
    assert res.json() == {"logs": []}


def test_logs_recent_existing_empty_index_returns_empty_list():
    with patch("api.main.Elasticsearch") as mock_es:
        mock_es.return_value.search.return_value = {"hits": {"hits": []}}
        res = client.get("/api/logs/recent", headers=_headers())
    assert res.status_code == 200
    assert res.json() == {"logs": []}


def test_logs_recent_returns_hits_for_authorized_user():
    sample = {"event_id": "ev-1", "event_type": "network", "source_ip": "10.0.0.1"}
    with patch("api.main.Elasticsearch") as mock_es:
        mock_es.return_value.search.return_value = {"hits": {"hits": [{"_source": sample}]}}
        res = client.get("/api/logs/recent", headers=_headers())
    assert res.status_code == 200
    assert res.json() == {"logs": [sample]}


def test_logs_recent_timeout_returns_502():
    with patch("api.main.Elasticsearch") as mock_es:
        mock_es.return_value.search.side_effect = ConnectionTimeout("timed out")
        res = client.get("/api/logs/recent", headers=_headers())
    assert res.status_code == 502


def test_logs_recent_auth_failure_does_not_return_empty_list():
    with patch("api.main.Elasticsearch") as mock_es:
        mock_es.return_value.search.side_effect = AuthenticationException(
            "security_exception",
            meta=None,
            body=None,  # type: ignore[arg-type]
        )
        res = client.get("/api/logs/recent", headers=_headers())
    assert res.status_code == 502
    assert res.json().get("logs") is None
