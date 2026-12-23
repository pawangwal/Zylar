from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from pydantic import SecretStr, ValidationError

from zylar.core.settings import Settings

SYNTHETIC_KEY_32 = "synthetic-test-key-0123456789abcdef-32chars"
SYNTHETIC_ADMIN_PWD = "synthetic-admin-pass-12345"
SYNTHETIC_DB_URL = (
    "postgresql+psycopg://synthetic_app:synthetic_db_pass_123@synthetic.internal:5432/zylar_test"
)
SYNTHETIC_ES_URL = "https://synthetic-es.internal:9200"


def test_production_accepts_valid_api_key():
    """Production mode must accept HTTPS Elasticsearch with API key authentication."""
    s = Settings(
        _env_file=None,
        environment="production",
        auth_signing_key=SYNTHETIC_KEY_32,
        bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
        database_url=SYNTHETIC_DB_URL,
        elasticsearch_url=SYNTHETIC_ES_URL,
        elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
    )
    assert s.elasticsearch_api_key is not None
    assert s.elasticsearch_api_key.get_secret_value() == "valid-production-api-key-1234"
    kwargs = s.elasticsearch_client_kwargs
    assert kwargs.get("api_key") == "valid-production-api-key-1234"
    assert "basic_auth" not in kwargs
    assert kwargs.get("verify_certs") is True


def test_production_accepts_valid_basic_auth():
    """Production mode must accept HTTPS Elasticsearch with explicit username and password."""
    s = Settings(
        _env_file=None,
        environment="production",
        auth_signing_key=SYNTHETIC_KEY_32,
        bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
        database_url=SYNTHETIC_DB_URL,
        elasticsearch_url=SYNTHETIC_ES_URL,
        elasticsearch_username="secops_worker",
        elasticsearch_password=SecretStr("valid-production-es-password-1234"),
    )
    assert s.elasticsearch_password is not None
    assert s.elasticsearch_password.get_secret_value() == "valid-production-es-password-1234"
    kwargs = s.elasticsearch_client_kwargs
    assert kwargs.get("basic_auth") == ("secops_worker", "valid-production-es-password-1234")
    assert "api_key" not in kwargs
    assert kwargs.get("verify_certs") is True


def test_production_rejects_missing_elasticsearch_credentials():
    """Production mode must fail closed if no credentials (password or API key) are provided."""
    with pytest.raises(ValidationError, match="Elasticsearch authentication is required"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_password=None,
            elasticsearch_api_key=None,
        )


def test_production_rejects_http_scheme():
    """Production mode must reject insecure HTTP Elasticsearch URLs."""
    with pytest.raises(ValidationError, match="ZYLAR_ELASTICSEARCH_URL must use HTTPS"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url="http://synthetic-es.internal:9200",
            elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
        )


def test_production_rejects_omitted_username_with_password():
    """Production mode must reject password authentication when username is omitted (None)."""
    with pytest.raises(ValidationError, match="ZYLAR_ELASTICSEARCH_USERNAME must be explicitly specified"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_username=None,
            elasticsearch_password=SecretStr("valid-production-es-password-1234"),
        )


def test_production_rejects_default_unsupplied_username_with_password():
    """Production mode must reject password authentication when username parameter is not supplied at all."""
    with pytest.raises(ValidationError, match="ZYLAR_ELASTICSEARCH_USERNAME must be explicitly specified"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_password=SecretStr("valid-production-es-password-1234"),
        )


def test_production_rejects_empty_or_whitespace_username_with_password():
    """Production mode must reject password authentication when username is whitespace."""
    with pytest.raises(ValidationError, match="ZYLAR_ELASTICSEARCH_USERNAME must be explicitly specified"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_username="   ",
            elasticsearch_password=SecretStr("valid-production-es-password-1234"),
        )


def test_production_rejects_conflicting_authentication_methods():
    """Production mode must reject configuring both basic authentication and API key."""
    with pytest.raises(ValidationError, match="cannot configure both"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_username="secops_worker",
            elasticsearch_password=SecretStr("valid-production-es-password-1234"),
            elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
        )


def test_production_rejects_embedded_url_credentials():
    """Production mode must reject credentials embedded directly in the connection URL."""
    with pytest.raises(ValidationError, match="must not embed credentials"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url="https://secops_user:super_secret_pwd@synthetic-es.internal:9200",
            elasticsearch_password=SecretStr("valid-production-es-password-1234"),
        )


def test_production_rejects_disabled_tls_verification():
    """Production mode must reject disabling TLS certificate verification."""
    with pytest.raises(ValidationError, match="ZYLAR_ELASTICSEARCH_VERIFY_CERTS must not be disabled"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_verify_certs=False,
            elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
        )


def test_production_rejects_missing_ca_cert_file(tmp_path: Path):
    """Production mode must fail closed if a configured CA certificate bundle file does not exist on disk."""
    nonexistent = tmp_path / "missing_ca.crt"
    with pytest.raises(ValidationError, match="CA certificate bundle file does not exist"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_ca_certs=str(nonexistent),
            elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
        )


def test_production_accepts_custom_ca_cert_path_propagation(tmp_path: Path):
    """Production mode verifies CA bundle path exists and propagates the path to client kwargs."""
    ca_file = tmp_path / "custom_ca.crt"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nTEST_CERT_BUNDLE\n-----END CERTIFICATE-----\n")
    s = Settings(
        _env_file=None,
        environment="production",
        auth_signing_key=SYNTHETIC_KEY_32,
        bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
        database_url=SYNTHETIC_DB_URL,
        elasticsearch_url=SYNTHETIC_ES_URL,
        elasticsearch_ca_certs=str(ca_file),
        elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
    )
    kwargs = s.elasticsearch_client_kwargs
    assert kwargs.get("ca_certs") == str(ca_file)
    assert kwargs.get("verify_certs") is True


def test_production_accepts_system_ca_trust():
    """Custom CA is optional; HTTPS with default system CA trust must verify certificates."""
    s = Settings(
        _env_file=None,
        environment="production",
        auth_signing_key=SYNTHETIC_KEY_32,
        bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
        database_url=SYNTHETIC_DB_URL,
        elasticsearch_url=SYNTHETIC_ES_URL,
        elasticsearch_ca_certs=None,
        elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
    )
    kwargs = s.elasticsearch_client_kwargs
    assert kwargs.get("verify_certs") is True
    assert "ca_certs" not in kwargs


def test_single_instance_connection_budget_validation():
    """Total connection budget formula must reject configurations exceeding safe headroom (50)."""
    with pytest.raises(ValidationError, match="total database connection budget .* exceeds safe single-instance capacity limit"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_api_key=SecretStr("valid-production-api-key-1234"),
            api_db_pool_size=25,
            api_db_max_overflow=15,
            worker_db_pool_size=15,
            worker_db_max_overflow=10,
        )


def test_default_pool_settings_and_workflow_concurrency():
    """Default pool settings and workflow concurrency must have explicit, documented bounds."""
    s = Settings(_env_file=None)
    assert s.api_db_pool_size == 10
    assert s.api_db_max_overflow == 10
    assert s.worker_db_pool_size == 5
    assert s.worker_db_max_overflow == 5
    assert s.max_workflow_concurrency == 5

    # Single-instance total budget: 1 * (10 + 10) + 1 * (5 + 5) + 5 = 35 <= 50
    total_budget = (
        s.api_db_pool_size
        + s.api_db_max_overflow
        + s.worker_db_pool_size
        + s.worker_db_max_overflow
        + 5
    )
    assert total_budget == 35
    assert total_budget <= 50


def test_staging_enforces_production_secret_validation():
    """Staging environment must reject placeholder JWT signing keys and HTTP Elasticsearch."""
    with pytest.raises(ValidationError, match="In staging, ZYLAR_AUTH_SIGNING_KEY"):
        Settings(
            _env_file=None,
            environment="staging",
            auth_signing_key=SecretStr("dev_jwt_secret_key_minimum_32_chars_long!"),
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url=SYNTHETIC_ES_URL,
            elasticsearch_api_key=SecretStr("valid-staging-api-key-1234"),
        )

    with pytest.raises(ValidationError, match="In staging, ZYLAR_ELASTICSEARCH_URL must use HTTPS"):
        Settings(
            _env_file=None,
            environment="staging",
            auth_signing_key=SYNTHETIC_KEY_32,
            bootstrap_admin_password=SYNTHETIC_ADMIN_PWD,
            database_url=SYNTHETIC_DB_URL,
            elasticsearch_url="http://synthetic-es.internal:9200",
            elasticsearch_api_key=SecretStr("valid-staging-api-key-1234"),
        )


def test_effective_api_url_separates_bind_address_from_client_url():
    s_default = Settings(_env_file=None, api_host="0.0.0.0", api_port=8000, api_url=None)
    assert s_default.effective_api_url == "http://127.0.0.1:8000"

    s_explicit = Settings(
        _env_file=None, api_host="0.0.0.0", api_port=8000, api_url="http://api:8000/"
    )
    assert s_explicit.effective_api_url == "http://api:8000"


def test_development_backward_compatibility():
    """Development environment must permit HTTP without credentials and with default pool settings."""
    s = Settings(_env_file=None, environment="development")
    assert s.environment == "development"
    assert str(s.elasticsearch_url) == "http://127.0.0.1:9200/"
    assert s.elasticsearch_password is None
    assert s.elasticsearch_api_key is None
    assert s.elasticsearch_username is None
    kwargs = s.elasticsearch_client_kwargs
    assert kwargs["hosts"] == ["http://127.0.0.1:9200"]
    assert "basic_auth" not in kwargs
    assert "api_key" not in kwargs


def test_development_falls_back_to_elastic_username_when_password_provided():
    """Development environment defaults username to 'elastic' if password is set but username is omitted."""
    s = Settings(
        _env_file=None,
        environment="development",
        elasticsearch_password=SecretStr("dev-local-password"),
    )
    kwargs = s.elasticsearch_client_kwargs
    assert kwargs.get("basic_auth") == ("elastic", "dev-local-password")


def test_secrets_never_leak_in_redacted_urls_or_errors():
    """Passphrase and API key secrets must be masked in redacted URLs."""
    s = Settings(
        _env_file=None,
        elasticsearch_url="https://127.0.0.1:9200",
        elasticsearch_api_key=SecretStr("secret-top-token-9999"),
    )
    redacted = s.redacted_elasticsearch_url
    assert "secret-top-token-9999" not in redacted
    assert "***" in redacted


def test_elasticsearch_client_initialization_compatibility():
    """Elasticsearch client kwargs can be consumed by elasticsearch.Elasticsearch constructor."""
    s = Settings(
        _env_file=None,
        elasticsearch_url="https://es.example.internal:9200",
        elasticsearch_api_key=SecretStr("valid-api-key-1234"),
    )
    kwargs = s.elasticsearch_client_kwargs
    with patch("elasticsearch.Elasticsearch") as mock_es:
        mock_es(**kwargs)
        mock_es.assert_called_once_with(
            hosts=["https://es.example.internal:9200"],
            request_timeout=10,
            verify_certs=True,
            api_key="valid-api-key-1234",
        )


@pytest.mark.parametrize("env_name", ["staging", "production"])
def test_runtime_settings_succeed_without_bootstrap_admin_password(env_name: str):
    """API and worker processes must construct settings without bootstrap-only credentials."""
    s = Settings(
        _env_file=None,
        environment=env_name,
        auth_signing_key=SecretStr("super-strong-signing-key-at-least-32-chars!!"),
        database_url="postgresql+psycopg://zylar_app:StrongDbPass!99@db.internal:5432/zylar_prod",
        elasticsearch_url="https://es.internal:9200",
        elasticsearch_username="elastic",
        elasticsearch_password=SecretStr("StrongEsPass!99"),
        elasticsearch_verify_certs=True,
    )
    assert s.environment == env_name
    assert s.reports_dir == "reports"


def test_disable_env_file_ignores_dotenv_completely(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """When ZYLAR_DISABLE_ENV_FILE=1, Settings must not read values from a `.env` file."""
    dotenv = tmp_path / ".env"
    dotenv.write_text("ZYLAR_OLLAMA_MODEL=leaked_from_dotenv\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ZYLAR_DISABLE_ENV_FILE", "1")
    monkeypatch.delenv("ZYLAR_OLLAMA_MODEL", raising=False)
    s = Settings()
    assert s.ollama_model == "mistral"


def test_reports_dir_configurable_and_no_site_packages_side_effect(monkeypatch: pytest.MonkeyPatch, tmp_path):
    """Report agent resolves Settings.reports_dir dynamically instead of writing next to module."""
    import agents.report_agent as ra

    monkeypatch.setattr(ra, "REPORTS_DIR", None)
    monkeypatch.setenv("ZYLAR_REPORTS_DIR", str(tmp_path / "custom_reports"))
    from zylar.core.settings import get_settings

    get_settings.cache_clear()
    try:
        assert ra.get_reports_dir() == (tmp_path / "custom_reports").resolve()
    finally:
        get_settings.cache_clear()

