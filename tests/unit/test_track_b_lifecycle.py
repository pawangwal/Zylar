"""Unit tests for Phase 7.9 Track B: Lifecycle, Security, and Process Boundaries.

Covers:
1. Canonical Username Normalization (case-insensitive lookup, lowercase enforcement, collision rejection).
2. Lifespan-managed Elasticsearch client lifecycle in FastAPI (initialization, retrieval, graceful closure).
3. Fail-closed production settings validation (rejection of unencrypted ES, weak secrets, missing cert checks).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from api.main import get_elasticsearch_client, lifespan
from fastapi import FastAPI, Request
from pydantic import SecretStr, ValidationError
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from zylar.core.security import Role, UserStore, reset_user_store
from zylar.core.settings import Settings
from zylar.persistence.database import reset_database_manager
from zylar.persistence.exceptions import ConstraintViolationError
from zylar.persistence.models import Base, UserModel
from zylar.persistence.repositories import UserRepository


# -----------------------------------------------------------------------------
# 1. Username Canonical Normalization & Identity Integrity
# -----------------------------------------------------------------------------
def test_user_repository_normalizes_username_to_lowercase():
    """Verify UserRepository creates users with canonical lowercase username."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine, tables=[Base.metadata.tables["users"]])
    session_factory = sessionmaker(bind=engine)

    with session_factory() as session:
        repo = UserRepository(session)
        user = repo.create_user(
            username="  Analyst_Alice  ",
            hashed_password="$2b$12$dummyhashvaluehere12345678901234567890123456",
            role="analyst",
        )
        session.commit()
        assert user.username == "analyst_alice"

    # Case-insensitive canonical lookup
    with session_factory() as session:
        repo = UserRepository(session)
        retrieved_upper = repo.get_by_username("ANALYST_ALICE")
        assert retrieved_upper is not None
        assert retrieved_upper.username == "analyst_alice"

        retrieved_mixed = repo.get_by_username("  Analyst_Alice  ")
        assert retrieved_mixed is not None
        assert retrieved_mixed.username == "analyst_alice"

    # Duplicate creation with different casing rejected as collision
    with session_factory() as session:
        repo = UserRepository(session)
        with pytest.raises(ConstraintViolationError, match="already exists"):
            repo.create_user(
                username="ANALYST_ALICE",
                hashed_password="$2b$12$anotherhashdummy12345678901234567890",
                role="analyst",
            )

    Base.metadata.drop_all(engine, tables=[Base.metadata.tables["users"]])
    engine.dispose()


def test_user_model_check_constraint_rejects_uppercase_username():
    """Verify database check constraint chk_users_username_lowercase enforces lowercase."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine, tables=[Base.metadata.tables["users"]])
    session_factory = sessionmaker(bind=engine)

    with session_factory() as session:
        # Bypassing repository normalization by constructing UserModel directly with uppercase
        raw_user = UserModel(
            username="UPPERCASE_USER",
            hashed_password="$2b$12$dummyhashvaluehere12345678901234567890123456",
            role="viewer",
        )
        session.add(raw_user)
        with pytest.raises(IntegrityError):
            session.commit()

    Base.metadata.drop_all(engine, tables=[Base.metadata.tables["users"]])
    engine.dispose()


def test_user_store_authenticates_case_insensitively():
    """Verify UserStore creates and authenticates users case-insensitively."""
    reset_user_store()
    reset_database_manager()

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine, tables=[Base.metadata.tables["users"]])
    session_factory = sessionmaker(bind=engine)

    store = UserStore(session_factory=session_factory)
    created_user = store.create_user("  SOC_Analyst_Bob  ", "ComplexPass123!", Role.ANALYST)
    assert created_user.username == "soc_analyst_bob"

    # Authentication with varied casing succeeds
    principal = store.authenticate("SOC_ANALYST_BOB", "ComplexPass123!")
    assert principal is not None
    assert principal.subject == "soc_analyst_bob"
    assert principal.role == Role.ANALYST

    principal2 = store.authenticate("soc_analyst_bob", "ComplexPass123!")
    assert principal2 is not None

    Base.metadata.drop_all(engine, tables=[Base.metadata.tables["users"]])
    engine.dispose()
    reset_user_store()


# -----------------------------------------------------------------------------
# 2. FastAPI Lifespan Elasticsearch Client Lifecycle
# -----------------------------------------------------------------------------
def test_fastapi_lifespan_manages_es_client_lifecycle():
    """Verify lifespan creates app.state.es_client and closes it on shutdown."""
    test_app = FastAPI()
    mock_es = MagicMock()
    mock_db = MagicMock()
    mock_scheduler = MagicMock()

    with (
        patch("api.main.Elasticsearch", return_value=mock_es) as mock_es_cls,
        patch("api.main.get_database_manager", return_value=mock_db),
        patch("api.main.BackgroundScheduler", return_value=mock_scheduler),
    ):
        cm = lifespan(test_app)
        coro_enter = cm.__aenter__()
        try:
            coro_enter.send(None)
        except StopIteration:
            pass

        # Startup phase verified
        assert hasattr(test_app.state, "es_client")
        assert test_app.state.es_client is mock_es
        mock_es_cls.assert_called_once()
        mock_es.close.assert_not_called()

        coro_exit = cm.__aexit__(None, None, None)
        try:
            coro_exit.send(None)
        except StopIteration:
            pass

        # Shutdown phase completed
        mock_es.close.assert_called_once()
        mock_db.dispose.assert_called_once()


def test_get_elasticsearch_client_helper():
    """Verify get_elasticsearch_client returns app.state client or fallback."""
    mock_request = MagicMock(spec=Request)
    mock_es_instance = MagicMock()
    mock_request.app.state.es_client = mock_es_instance

    # When app.state.es_client exists, reuse it
    client = get_elasticsearch_client(mock_request)
    assert client is mock_es_instance

    # When app.state.es_client is None, create standalone client
    mock_request.app.state.es_client = None
    with patch("api.main.Elasticsearch") as mock_fallback_cls:
        fallback_client = get_elasticsearch_client(mock_request)
        mock_fallback_cls.assert_called_once()
        assert fallback_client is mock_fallback_cls.return_value


# -----------------------------------------------------------------------------
# 3. Fail-Closed Production Configuration Validation
# -----------------------------------------------------------------------------
def test_production_settings_rejects_http_elasticsearch():
    """In production, Elasticsearch must use HTTPS."""
    with pytest.raises(ValidationError, match="must use HTTPS"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SecretStr("a-very-strong-production-signing-key-32-chars!"),
            bootstrap_admin_password=SecretStr("ProductionAdminPass123!"),
            database_url="postgresql+psycopg://zylar_app:StrongAppPass123!@127.0.0.1:5432/zylar_db",
            elasticsearch_url="http://127.0.0.1:9200",  # HTTP rejected
            elasticsearch_username="elastic",
            elasticsearch_password=SecretStr("StrongESPass123!"),
        )


def test_production_settings_rejects_disabled_tls_verification():
    """In production, ZYLAR_ELASTICSEARCH_VERIFY_CERTS cannot be false."""
    with pytest.raises(ValidationError, match="must not be disabled"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SecretStr("a-very-strong-production-signing-key-32-chars!"),
            bootstrap_admin_password=SecretStr("ProductionAdminPass123!"),
            database_url="postgresql+psycopg://zylar_app:StrongAppPass123!@127.0.0.1:5432/zylar_db",
            elasticsearch_url="https://127.0.0.1:9200",
            elasticsearch_username="elastic",
            elasticsearch_password=SecretStr("StrongESPass123!"),
            elasticsearch_verify_certs=False,  # Rejected
        )


def test_production_settings_rejects_missing_es_credentials():
    """In production, unauthenticated Elasticsearch is rejected."""
    with pytest.raises(ValidationError, match="Elasticsearch authentication is required"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SecretStr("a-very-strong-production-signing-key-32-chars!"),
            bootstrap_admin_password=SecretStr("ProductionAdminPass123!"),
            database_url="postgresql+psycopg://zylar_app:StrongAppPass123!@127.0.0.1:5432/zylar_db",
            elasticsearch_url="https://127.0.0.1:9200",
        )


def test_production_settings_accepts_valid_https_configuration():
    """Valid HTTPS and strong secrets succeed in production mode."""
    prod_settings = Settings(
        _env_file=None,
        environment="production",
        auth_signing_key=SecretStr("a-very-strong-production-signing-key-32-chars!"),
        bootstrap_admin_password=SecretStr("ProductionAdminPass123!"),
        database_url="postgresql+psycopg://zylar_app:StrongAppPass123!@127.0.0.1:5432/zylar_db",
        elasticsearch_url="https://elasticsearch.internal:9200",
        elasticsearch_username="elastic",
        elasticsearch_password=SecretStr("StrongESPassword123!"),
        elasticsearch_verify_certs=True,
    )
    assert prod_settings.environment == "production"
    assert prod_settings.elasticsearch_verify_certs is True
