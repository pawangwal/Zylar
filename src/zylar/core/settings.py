"""Typed configuration loaded from environment variables and an optional .env file."""

from __future__ import annotations

import os
import urllib.parse
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import AnyHttpUrl, Field, PositiveInt, SecretStr, model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

KNOWN_PLACEHOLDER_KEYS: frozenset[str] = frozenset(
    {
        "replace-with-a-long-random-secret",
        "secret",
        "changeme",
        "default",
        "jwt-secret",
        "replace-me",
        "dev_jwt_secret_key_minimum_32_chars_long!",
    }
)

KNOWN_PLACEHOLDER_PASSWORDS: frozenset[str] = frozenset(
    {
        "change-admin-password-in-production",
        "change-me",
        "changeme",
        "password",
        "admin",
        "root",
        "secret",
        "replace-me",
        "123456",
        "test",
        "dev_admin_password_123",
        "postgres_dev_password_123",
        "dev_migration_pass_123",
        "dev_app_pass_123",
        "dev_read_pass_123",
        "elastic_password_123",
    }
)


class Settings(BaseSettings):
    """Runtime settings for Zylar.

    Environment variables are prefixed with ``ZYLAR_`` so unrelated process
    configuration cannot accidentally change security-sensitive values.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="ZYLAR_",
        extra="ignore",
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Omits implicit `.env` loading when `ZYLAR_DISABLE_ENV_FILE` is truthy (e.g., pytest / CI).

        Explicitly supplied non-`.env` paths (e.g. `Settings(_env_file=custom_path)`) remain honored.
        """
        disable = os.environ.get("ZYLAR_DISABLE_ENV_FILE", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        if disable:
            env_file = getattr(dotenv_settings, "env_file", None)
            is_default_dotenv = env_file in (None, ".env", Path(".env"))
            if is_default_dotenv:
                return (init_settings, env_settings, file_secret_settings)
        return (init_settings, env_settings, dotenv_settings, file_secret_settings)

    environment: Literal["development", "test", "staging", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    api_host: str = "127.0.0.1"
    api_port: PositiveInt = 8000
    api_url: AnyHttpUrl | None = Field(
        default=None,
        description="Explicit client-facing API base URL (e.g., http://api:8000); distinct from server bind host.",
    )
    request_timeout_seconds: PositiveInt = 10
    max_batch_size: PositiveInt = 500
    max_query_window_minutes: PositiveInt = 60

    elasticsearch_url: AnyHttpUrl = cast(AnyHttpUrl, "http://127.0.0.1:9200")
    elasticsearch_index: str = Field(default="zylar-logs", min_length=1, max_length=255)
    elasticsearch_username: str | None = Field(
        default=None,
        max_length=128,
        description="Username for Elasticsearch basic authentication.",
    )
    elasticsearch_password: SecretStr | None = None
    elasticsearch_api_key: SecretStr | None = Field(
        default=None,
        description="API key for authenticating with Elasticsearch.",
    )
    elasticsearch_ca_certs: str | None = Field(
        default=None,
        description="Path to trusted CA certificate bundle for Elasticsearch TLS.",
    )
    elasticsearch_verify_certs: bool = Field(
        default=True,
        description="Whether to verify TLS certificates when connecting to HTTPS Elasticsearch.",
    )
    enable_ingestion_scheduler: bool = Field(
        default=True,
        description="Controls whether this process starts the autonomous background ingestion scheduler.",
    )
    database_url: str = "postgresql+psycopg://zylar:change-me@127.0.0.1:5434/zylar_db"
    db_pool_size: PositiveInt = 10
    db_max_overflow: int = Field(default=20, ge=0)
    db_pool_timeout_seconds: PositiveInt = 30
    db_pool_recycle_seconds: PositiveInt = 1800
    db_pool_pre_ping: bool = True

    api_db_pool_size: PositiveInt = Field(
        default=10,
        description="SQLAlchemy connection pool size for API process.",
    )
    api_db_max_overflow: int = Field(
        default=10,
        ge=0,
        description="SQLAlchemy connection max overflow for API process.",
    )
    worker_db_pool_size: PositiveInt = Field(
        default=5,
        description="SQLAlchemy connection pool size for Worker process.",
    )
    worker_db_max_overflow: int = Field(
        default=5,
        ge=0,
        description="SQLAlchemy connection max overflow for Worker process.",
    )
    worker_name: str = Field(
        default="worker-1",
        min_length=1,
        max_length=128,
        description="Logical name for this worker instance.",
    )
    worker_metrics_port: PositiveInt = Field(
        default=9102,
        description="Port for worker process Prometheus metrics HTTP server.",
    )
    max_workflow_concurrency: PositiveInt = Field(
        default=5,
        description="Process-local maximum concurrent LangGraph workflow runs in API process.",
    )
    reports_dir: str = Field(
        default="reports",
        min_length=1,
        description="Filesystem root directory for generated incident report artifacts.",
    )

    ollama_url: AnyHttpUrl = cast(AnyHttpUrl, "http://127.0.0.1:11434")
    ollama_model: str = Field(default="mistral", min_length=1, max_length=128)
    ollama_connect_timeout_seconds: float = Field(default=2.0, gt=0.0, le=30.0)
    ollama_read_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    ollama_total_deadline_seconds: float = Field(default=8.0, gt=0.0, le=120.0)
    ollama_max_predict_tokens: PositiveInt = 256
    ollama_circuit_breaker_failures: PositiveInt = 3
    ollama_circuit_breaker_cooldown_seconds: float = Field(default=30.0, gt=0.0, le=600.0)
    enrichment_enabled: bool = Field(
        default=True,
        description="Enable bounded post-commit advisory LLM enrichment inside the worker runner.",
    )
    enrichment_max_per_cycle: PositiveInt = Field(
        default=2,
        description="Maximum pending enrichment incidents processed per worker polling cycle.",
    )
    enrichment_cycle_budget_seconds: float = Field(
        default=10.0,
        gt=0.0,
        le=120.0,
        description="Wall-clock budget for post-commit enrichment per worker polling cycle.",
    )
    enrichment_max_attempts: PositiveInt = Field(
        default=3,
        description="Maximum enrichment retry attempts before transitioning to terminal FAILED.",
    )
    enrichment_lease_seconds: PositiveInt = Field(
        default=30,
        description="Lease duration in seconds for post-commit enrichment claims.",
    )
    auth_signing_key: SecretStr = SecretStr("replace-with-a-long-random-secret")
    bootstrap_admin_username: str = Field(default="admin", min_length=1, max_length=64)
    bootstrap_admin_password: SecretStr = SecretStr("change-admin-password-in-production")
    token_expire_minutes: PositiveInt = 60
    trusted_proxies: list[str] = Field(
        default_factory=lambda: ["127.0.0.1", "::1"],
        description="Trusted reverse proxy IP addresses allowed to provide forwarded headers",
    )

    @property
    def effective_api_url(self) -> str:
        """Returns explicit client-facing API URL when configured, else loopback/host URL from bind settings."""
        if self.api_url is not None:
            return str(self.api_url).rstrip("/")
        host = "127.0.0.1" if self.api_host in ("0.0.0.0", "::") else self.api_host
        return f"http://{host}:{self.api_port}"

    @property
    def redacted_database_url(self) -> str:
        """Returns the database URL with password and sensitive query params masked."""
        return _redact_url_credentials_and_query(
            self.database_url, fallback="[redacted-database-url]"
        )

    @property
    def redacted_elasticsearch_url(self) -> str:
        """Returns the Elasticsearch URL with credentials and sensitive query params masked."""
        extra: str | None = None
        if self.elasticsearch_password:
            extra = f"{self.elasticsearch_username or 'elastic'}:***"
        elif self.elasticsearch_api_key:
            extra = "[api-key:***]"
        return _redact_url_credentials_and_query(
            str(self.elasticsearch_url),
            fallback="[redacted-elasticsearch-url]",
            extra_userinfo=extra,
        )

    @property
    def elasticsearch_client_kwargs(self) -> dict[str, Any]:
        """Returns connection arguments for the elasticsearch.Elasticsearch client.

        Extracts a clean, credential-free host URL and supplies explicit basic_auth
        or api_key credentials from settings, enforcing TLS verification for HTTPS.
        """
        url_str = str(self.elasticsearch_url).rstrip("/")
        parsed = urllib.parse.urlsplit(url_str)
        host = parsed.hostname or "127.0.0.1"
        port_str = f":{parsed.port}" if parsed.port is not None else ""
        clean_url = f"{parsed.scheme}://{host}{port_str}{parsed.path}".rstrip("/")

        kwargs: dict[str, Any] = {
            "hosts": [clean_url],
            "request_timeout": self.request_timeout_seconds,
        }
        if parsed.scheme.lower() == "https":
            kwargs["verify_certs"] = self.elasticsearch_verify_certs
            if self.elasticsearch_ca_certs:
                kwargs["ca_certs"] = self.elasticsearch_ca_certs

        if self.elasticsearch_api_key:
            kwargs["api_key"] = self.elasticsearch_api_key.get_secret_value()
        elif self.elasticsearch_password:
            username = self.elasticsearch_username or parsed.username or "elastic"
            kwargs["basic_auth"] = (
                username,
                self.elasticsearch_password.get_secret_value(),
            )
        elif parsed.password:
            kwargs["basic_auth"] = (parsed.username or "elastic", parsed.password)

        return kwargs

    @model_validator(mode="after")
    def validate_llm_lease_and_deadlines(self) -> Settings:
        """Ensures enrichment lease duration covers at least the per-item LLM deadline."""
        if self.enrichment_lease_seconds < self.ollama_total_deadline_seconds:
            raise ValueError(
                f"enrichment_lease_seconds ({self.enrichment_lease_seconds}) must be >= "
                f"ollama_total_deadline_seconds ({self.ollama_total_deadline_seconds})."
            )
        return self

    @model_validator(mode="after")
    def validate_production_secrets(self) -> Settings:
        """Enforces that staging and production deployments do not use placeholder or weak secrets."""
        if self.environment in ("production", "staging"):
            env_name = self.environment
            key_val = self.auth_signing_key.get_secret_value().strip()
            if key_val in KNOWN_PLACEHOLDER_KEYS or len(key_val) < 32:
                raise ValueError(
                    f"In {env_name}, ZYLAR_AUTH_SIGNING_KEY must be a cryptographically strong "
                    "secret at least 32 characters long."
                )

            try:
                from sqlalchemy.engine import make_url as _sa_make_url

                parsed_sa = _sa_make_url(self.database_url)
                parsed = urllib.parse.urlsplit(self.database_url)
            except Exception as exc:
                raise ValueError(
                    f"In {env_name}, ZYLAR_DATABASE_URL is not a valid RFC-3986/SQLAlchemy URL."
                ) from exc

            scheme = (parsed_sa.drivername or parsed.scheme).lower()
            if not (scheme == "postgresql" or scheme.startswith("postgresql+")):
                raise ValueError(
                    f"In {env_name}, ZYLAR_DATABASE_URL must use a PostgreSQL scheme (e.g., postgresql+psycopg://)."
                )

            bad_q = {k.lower() for k in parsed_sa.query} & {
                "password",
                "passwd",
                "host",
                "hostaddr",
                "service",
                "passfile",
            }
            if bad_q:
                raise ValueError(
                    f"In {env_name}, ZYLAR_DATABASE_URL must not pass override/credential query parameters."
                )

            if not (parsed_sa.host or parsed.hostname):
                raise ValueError(f"In {env_name}, ZYLAR_DATABASE_URL must specify a database host.")

            sa_user = (parsed_sa.username or parsed.username or "").strip()
            if not sa_user or sa_user in KNOWN_PLACEHOLDER_PASSWORDS:
                raise ValueError(
                    f"In {env_name}, ZYLAR_DATABASE_URL must specify a non-empty, non-placeholder username."
                )

            if parsed_sa.password is not None:
                raw_db_password = parsed_sa.password.strip()
            elif parsed.password is not None:
                raw_db_password = urllib.parse.unquote(parsed.password).strip()
            else:
                raw_db_password = ""
            if not raw_db_password:
                raise ValueError(
                    f"In {env_name}, ZYLAR_DATABASE_URL must specify a non-empty database password."
                )
            if raw_db_password in KNOWN_PLACEHOLDER_PASSWORDS:
                raise ValueError(
                    f"In {env_name}, ZYLAR_DATABASE_URL password must not use a known placeholder value."
                )
            if len(raw_db_password) < 8:
                raise ValueError(
                    f"In {env_name}, ZYLAR_DATABASE_URL password must be at least 8 characters long."
                )

            # Single-instance database connection budget validation (1 API instance + 1 Worker instance + 5 reserved)
            total_budget = (
                self.api_db_pool_size
                + self.api_db_max_overflow
                + self.worker_db_pool_size
                + self.worker_db_max_overflow
                + 5
            )
            if total_budget > 50:
                raise ValueError(
                    f"In {env_name}, total database connection budget ({total_budget}) exceeds "
                    "safe single-instance capacity limit of 50 connections."
                )

            if self.elasticsearch_password:
                es_pwd = self.elasticsearch_password.get_secret_value().strip()
                if es_pwd in KNOWN_PLACEHOLDER_PASSWORDS or len(es_pwd) < 8:
                    raise ValueError(
                        f"In {env_name}, ZYLAR_ELASTICSEARCH_PASSWORD must not use a known placeholder "
                        "and must be at least 8 characters long."
                    )

            try:
                parsed_es = urllib.parse.urlsplit(str(self.elasticsearch_url))
            except Exception as exc:
                raise ValueError(f"In {env_name}, ZYLAR_ELASTICSEARCH_URL is not a valid RFC-3986 URL.") from exc

            if parsed_es and parsed_es.password:
                raw_es_pwd = urllib.parse.unquote(parsed_es.password).strip()
                if raw_es_pwd in KNOWN_PLACEHOLDER_PASSWORDS or len(raw_es_pwd) < 8:
                    raise ValueError(
                        f"In {env_name}, ZYLAR_ELASTICSEARCH_PASSWORD in URL must not use a known placeholder "
                        "and must be at least 8 characters long."
                    )

            if parsed_es and (parsed_es.username or parsed_es.password):
                raise ValueError(
                    f"In {env_name}, ZYLAR_ELASTICSEARCH_URL must not embed credentials. "
                    "Configure credentials via ZYLAR_ELASTICSEARCH_USERNAME and ZYLAR_ELASTICSEARCH_PASSWORD "
                    "or ZYLAR_ELASTICSEARCH_API_KEY."
                )

            if parsed_es and parsed_es.scheme.lower() != "https":
                raise ValueError(
                    f"In {env_name}, ZYLAR_ELASTICSEARCH_URL must use HTTPS (e.g., https://elasticsearch:9200)."
                )

            if not self.elasticsearch_verify_certs:
                raise ValueError(
                    f"In {env_name}, ZYLAR_ELASTICSEARCH_VERIFY_CERTS must not be disabled."
                )

            if self.elasticsearch_ca_certs is not None:
                ca_path = Path(self.elasticsearch_ca_certs)
                if not ca_path.exists() or not ca_path.is_file():
                    raise ValueError(
                        f"In {env_name}, configured CA certificate bundle file does not exist: {self.elasticsearch_ca_certs}"
                    )

            if self.elasticsearch_api_key and self.elasticsearch_password:
                raise ValueError(
                    f"In {env_name}, cannot configure both ZYLAR_ELASTICSEARCH_PASSWORD and "
                    "ZYLAR_ELASTICSEARCH_API_KEY. Choose one authentication method."
                )

            if not self.elasticsearch_api_key and not self.elasticsearch_password:
                raise ValueError(
                    f"In {env_name}, Elasticsearch authentication is required. Provide either "
                    "ZYLAR_ELASTICSEARCH_PASSWORD (with ZYLAR_ELASTICSEARCH_USERNAME) or ZYLAR_ELASTICSEARCH_API_KEY."
                )

            if self.elasticsearch_password:
                if not self.elasticsearch_username or not self.elasticsearch_username.strip():
                    raise ValueError(
                        f"In {env_name}, ZYLAR_ELASTICSEARCH_USERNAME must be explicitly specified "
                        "when using password authentication."
                    )

            if self.elasticsearch_api_key:
                api_key_val = self.elasticsearch_api_key.get_secret_value().strip()
                if len(api_key_val) < 8:
                    raise ValueError(
                        f"In {env_name}, ZYLAR_ELASTICSEARCH_API_KEY must be at least 8 characters long."
                    )
        return self


def _redact_url_credentials_and_query(raw_url: str, *, fallback: str, extra_userinfo: str | None = None) -> str:
    """Delegates URL password, query-param, and IPv6-safe redaction to shared helper."""
    from zylar.core.redaction import redact_url_for_log

    return redact_url_for_log(raw_url, fallback=fallback, extra_userinfo=extra_userinfo)


@lru_cache
def get_settings() -> Settings:
    """Return the immutable process-wide settings instance."""

    return Settings()
