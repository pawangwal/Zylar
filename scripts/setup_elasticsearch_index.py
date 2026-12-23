#!/usr/bin/env python3
"""Zylar Elasticsearch Index Provisioning & Mapping Verification CLI.

Thin CLI entry point wrapping `zylar.ingestion.elasticsearch_index`.
Defaults to verification-only mode in ALL environments; explicit `--allow-create`
is required to create a missing index on fresh installations or isolated CI.
Fails closed on authentication/authorization failures, invalid settings,
disallowed index names, and incompatible mappings, without exposing secrets.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Literal, cast

from elasticsearch import ApiError, Elasticsearch
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from elasticsearch.exceptions import ConnectionTimeout, TransportError
from pydantic import AnyHttpUrl, Field, PositiveInt, SecretStr, model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

from zylar.core.security import sanitize_audit_details
from zylar.core.settings import KNOWN_PLACEHOLDER_PASSWORDS
from zylar.ingestion.elasticsearch_index import (
    MAX_INDEX_NAME_BYTES,
    MIN_EVENT_ID_IGNORE_ABOVE,
    ZYLAR_LOG_INDEX_MAPPINGS,
    ZYLAR_LOG_INDEX_SETTINGS,
    ensure_elasticsearch_index,
    validate_index_mapping,
    validate_index_name,
)

__all__ = [
    "MAX_INDEX_NAME_BYTES",
    "MIN_EVENT_ID_IGNORE_ABOVE",
    "ZYLAR_LOG_INDEX_MAPPINGS",
    "ZYLAR_LOG_INDEX_SETTINGS",
    "ensure_elasticsearch_index",
    "main",
    "parse_arguments",
    "validate_index_mapping",
    "validate_index_name",
]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.setup_es_index")


class ElasticsearchInitSettings(BaseSettings):
    """Minimal Elasticsearch-scoped settings for least-privilege init job execution.

    Avoids requiring unrelated API/DB secrets (ZYLAR_AUTH_SIGNING_KEY, ZYLAR_DATABASE_URL)
    in the init-elasticsearch container while preserving all staging/production ES checks.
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
        disable = os.environ.get("ZYLAR_DISABLE_ENV_FILE", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        if disable:
            env_file = getattr(dotenv_settings, "env_file", None)
            if env_file in (None, ".env", Path(".env")):
                return (init_settings, env_settings, file_secret_settings)
        return (init_settings, env_settings, dotenv_settings, file_secret_settings)

    environment: Literal["development", "test", "staging", "production"] = "development"
    request_timeout_seconds: PositiveInt = 10
    elasticsearch_url: AnyHttpUrl = cast(AnyHttpUrl, "http://127.0.0.1:9200")
    elasticsearch_index: str = Field(default="zylar-logs", min_length=1, max_length=255)
    elasticsearch_username: str | None = Field(default=None, max_length=128)
    elasticsearch_password: SecretStr | None = None
    elasticsearch_api_key: SecretStr | None = None
    elasticsearch_verify_certs: bool = True
    elasticsearch_ca_certs: str | None = None

    @property
    def elasticsearch_client_kwargs(self) -> dict[str, Any]:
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
            kwargs["basic_auth"] = (username, self.elasticsearch_password.get_secret_value())
        elif parsed.password:
            kwargs["basic_auth"] = (parsed.username or "elastic", parsed.password)
        return kwargs

    @model_validator(mode="after")
    def validate_elasticsearch_security(self) -> ElasticsearchInitSettings:
        if self.environment in ("production", "staging"):
            env_name = self.environment
            if self.elasticsearch_password:
                es_pwd = self.elasticsearch_password.get_secret_value().strip()
                if es_pwd in KNOWN_PLACEHOLDER_PASSWORDS or len(es_pwd) < 8:
                    raise ValueError(
                        f"In {env_name}, ZYLAR_ELASTICSEARCH_PASSWORD must not use a known placeholder "
                        "and must be at least 8 characters long."
                    )
            parsed_es = urllib.parse.urlsplit(str(self.elasticsearch_url))
            if parsed_es.username or parsed_es.password:
                raise ValueError(
                    f"In {env_name}, ZYLAR_ELASTICSEARCH_URL must not embed credentials."
                )
            if parsed_es.scheme.lower() != "https":
                raise ValueError(
                    f"In {env_name}, ZYLAR_ELASTICSEARCH_URL must use HTTPS."
                )
            if not self.elasticsearch_verify_certs:
                raise ValueError(
                    f"In {env_name}, ZYLAR_ELASTICSEARCH_VERIFY_CERTS must not be disabled."
                )
            if self.elasticsearch_ca_certs is not None:
                ca_path = Path(self.elasticsearch_ca_certs)
                if not ca_path.exists() or not ca_path.is_file():
                    raise ValueError(
                        f"In {env_name}, configured CA certificate bundle file does not exist."
                    )
            if self.elasticsearch_api_key and self.elasticsearch_password:
                raise ValueError(
                    f"In {env_name}, cannot configure both ZYLAR_ELASTICSEARCH_PASSWORD and "
                    "ZYLAR_ELASTICSEARCH_API_KEY."
                )
            if not self.elasticsearch_api_key and not self.elasticsearch_password:
                raise ValueError(
                    f"In {env_name}, Elasticsearch authentication is required."
                )
            if self.elasticsearch_password:
                if not self.elasticsearch_username or not self.elasticsearch_username.strip():
                    raise ValueError(
                        f"In {env_name}, ZYLAR_ELASTICSEARCH_USERNAME must be explicitly set "
                        "when using password authentication."
                    )
            if self.elasticsearch_api_key:
                api_key_val = self.elasticsearch_api_key.get_secret_value().strip()
                if len(api_key_val) < 8:
                    raise ValueError(
                        f"In {env_name}, ZYLAR_ELASTICSEARCH_API_KEY must be at least 8 characters long."
                    )
        return self


def get_settings() -> ElasticsearchInitSettings:
    """Loads Elasticsearch-scoped settings for least-privilege init execution."""
    return ElasticsearchInitSettings()


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Idempotently provision and validate the configured Zylar Elasticsearch index."
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify index existence and mappings without creating the index (default).",
    )
    parser.add_argument(
        "--allow-create",
        action="store_true",
        help="Explicitly authorize index creation for fresh installations or disposable CI.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate settings and index name and print the mapping specification without connecting.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_arguments(argv)
    if args.verify_only and args.allow_create:
        logger.error("Cannot combine --verify-only and --allow-create.")
        return 1

    try:
        settings: ElasticsearchInitSettings = get_settings()
    except Exception as exc:
        logger.error("Invalid Zylar settings (%s).", type(exc).__name__)
        return 1

    try:
        index_name = validate_index_name(settings.elasticsearch_index)
    except Exception as exc:
        logger.error(
            "Invalid Elasticsearch index name (%s): %s",
            type(exc).__name__,
            sanitize_audit_details(str(exc)),
        )
        return 1

    # Always default to verification-only across every environment unless
    # --allow-create is explicitly supplied.
    effective_verify_only = not bool(args.allow_create)

    if args.dry_run:
        spec = {
            "index": index_name,
            "verify_only": effective_verify_only,
            "settings": ZYLAR_LOG_INDEX_SETTINGS,
            "mappings": ZYLAR_LOG_INDEX_MAPPINGS,
        }
        print(json.dumps(spec, indent=2))
        logger.info("Dry run OK for index '%s' (verify_only=%s).", index_name, effective_verify_only)
        return 0

    es: Elasticsearch | None = None
    try:
        es = Elasticsearch(**settings.elasticsearch_client_kwargs)
    except Exception as exc:
        logger.error(
            "Failed to construct Elasticsearch client for index '%s' (error_type=%s).",
            index_name,
            type(exc).__name__,
        )
        return 1

    try:
        status = ensure_elasticsearch_index(es, index_name, verify_only=effective_verify_only)
        logger.info(
            "Elasticsearch index provisioning complete: index='%s' status=%s",
            index_name,
            status,
        )
        return 0
    except (ApiError, ESConnectionError, ConnectionTimeout, TransportError, OSError) as exc:
        status_code = getattr(exc, "status_code", None)
        logger.error(
            "Elasticsearch provisioning failed for index '%s' (error_type=%s, status_code=%s).",
            index_name,
            type(exc).__name__,
            status_code,
        )
        return 1
    except (ValueError, RuntimeError) as exc:
        logger.error(
            "Elasticsearch provisioning failed validation for index '%s': %s",
            index_name,
            sanitize_audit_details(str(exc)),
        )
        return 1
    except Exception as exc:
        logger.error(
            "Elasticsearch provisioning failed unexpectedly for index '%s' (error_type=%s).",
            index_name,
            type(exc).__name__,
        )
        return 1
    finally:
        if es is not None:
            try:
                es.close()
            except Exception as close_exc:
                logger.warning(
                    "Failed to close Elasticsearch client cleanly (error_type=%s).",
                    type(close_exc).__name__,
                )


if __name__ == "__main__":
    sys.exit(main())
