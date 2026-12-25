from __future__ import annotations

import pytest

from zylar.core.security import sanitize_audit_details
from zylar.core.settings import Settings
from zylar.persistence.database import sanitize_db_url


def test_sanitize_db_url_redacts_password_query_and_brackets_ipv6() -> None:
    raw = "postgresql+psycopg://app:super_secret_pw@[::1]:5432/zylar?sslpassword=key_secret&connect_timeout=5"
    redacted = sanitize_db_url(raw)
    assert "super_secret_pw" not in redacted
    assert "key_secret" not in redacted
    assert "[::1]:5432" in redacted
    assert "connect_timeout=5" in redacted
    assert "***" in redacted


def test_settings_redacted_urls_redact_query_secrets_and_ipv6() -> None:
    s = Settings(
        _env_file=None,
        environment="development",
        database_url="postgresql+psycopg://zylar:db_pw_123@[::1]:5434/zylar_db?password=query_pw&application_name=zylar",
        elasticsearch_url="http://[::1]:9200?api_key=es_q_secret",
    )
    assert "db_pw_123" not in s.redacted_database_url
    assert "query_pw" not in s.redacted_database_url
    assert "[::1]:5434" in s.redacted_database_url
    assert "application_name=zylar" in s.redacted_database_url
    assert "es_q_secret" not in s.redacted_elasticsearch_url
    assert "[::1]:9200" in s.redacted_elasticsearch_url


def test_settings_production_rejects_query_override_params() -> None:
    with pytest.raises(ValueError, match="query parameters"):
        Settings(
            _env_file=None,
            environment="production",
            auth_signing_key="a" * 40,
            database_url="postgresql+psycopg://zylar:StrongPass123!@db.internal:5432/zylar_db?host=evil.example",
            elasticsearch_url="https://es.internal:9200",
            elasticsearch_username="elastic",
            elasticsearch_password="StrongEsPassword123!",
        )


def test_sanitize_audit_details_covers_apikey_basic_and_pwd_kv() -> None:
    payload = {
        "reason": "Failed with ApiKey my_api_key_value_123 and Basic dXNlcjpwYXNz pwd=secret_pwd_99",
        "nested": {"note": "token=tok_abc_123"},
    }
    clean = sanitize_audit_details(payload)
    assert "my_api_key_value_123" not in clean["reason"]
    assert "dXNlcjpwYXNz" not in clean["reason"]
    assert "secret_pwd_99" not in clean["reason"]
    assert "tok_abc_123" not in clean["nested"]["note"]


def test_sanitize_audit_details_quoted_json_and_bytes() -> None:
    payload = {
        "quoted": 'password="my secret pass with spaces"',
        "json_str": '{"password": "super_json_secret", "ok": "yes"}',
        "raw_bytes": b"secret-bytes-payload",
    }
    clean = sanitize_audit_details(payload)
    assert "my secret pass with spaces" not in clean["quoted"]
    assert "super_json_secret" not in clean["json_str"]
    assert clean["raw_bytes"] == "[REDACTED_BYTES]"


def test_sanitize_error_message_scrubs_decoded_password_and_query() -> None:
    from zylar.persistence.database import sanitize_error_message

    raw_url = "postgresql+psycopg://app:p%40ss%21word@127.0.0.1:5432/db?sslpassword=q_secret"
    err = RuntimeError(
        "connect failed with decoded p@ss!word and encoded p%40ss%21word sslpassword=q_secret"
    )
    cleaned = sanitize_error_message(err, raw_url=raw_url)
    assert "p@ss!word" not in cleaned
    assert "p%40ss%21word" not in cleaned
    assert "q_secret" not in cleaned


def test_sanitize_text_ignores_brackets_inside_quoted_params_and_redacts_encoded_url_query() -> None:
    from zylar.core.redaction import sanitize_text

    quoted_params = "[parameters: {'password': 'secret]with[brackets', 'list': [1, 2]}]"
    clean_params = sanitize_text(quoted_params, max_len=500)
    assert "secret]with[brackets" not in clean_params
    assert clean_params == "[parameters: <redacted>]"

    encoded_url = "https://service.test/api?%74oken=credential-value&page=2."
    clean_url = sanitize_text(encoded_url, max_len=500)
    assert "credential-value" not in clean_url
    assert "page=2" in clean_url


def test_settings_production_does_not_double_decode_sqlalchemy_password() -> None:
    # Real password is 8 chars: `ab%43%44` -> URL-encoded once as `ab%2543%2544`
    s = Settings(
        _env_file=None,
        environment="production",
        auth_signing_key="a" * 40,
        database_url="postgresql+psycopg://zylar:ab%2543%2544@db.internal:5432/zylar_db",
        elasticsearch_url="https://es.internal:9200",
        elasticsearch_username="elastic",
        elasticsearch_password="StrongEsPassword123!",
    )
    assert s.environment == "production"
