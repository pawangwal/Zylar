from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from elasticsearch import ApiError
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from scripts import setup_elasticsearch_index as es_setup

from zylar.ingestion.elasticsearch_index import (
    MAX_INDEX_NAME_BYTES,
    MIN_EVENT_ID_IGNORE_ABOVE,
    ZYLAR_LOG_INDEX_MAPPINGS,
    ZYLAR_LOG_INDEX_SETTINGS,
    ensure_elasticsearch_index,
    validate_index_mapping,
    validate_index_name,
)


def _valid_mapping(
    index: str = "zylar-logs",
    *,
    ts_extra: dict | None = None,
    kw_extra: dict | None = None,
    event_id_extra: dict | None = None,
    source_cfg: dict | None = None,
) -> dict:
    ts_cfg = {"type": "date", **(ts_extra or {})}
    kw_cfg = {"type": "keyword", "ignore_above": MIN_EVENT_ID_IGNORE_ABOVE, **(kw_extra or {})}
    mappings: dict = {
        "properties": {
            "timestamp": ts_cfg,
            "event_id": {
                "type": "text",
                **(event_id_extra or {}),
                "fields": {"keyword": kw_cfg},
            },
        }
    }
    if source_cfg is not None:
        mappings["_source"] = source_cfg
    return {index: {"mappings": mappings}}


def _make_es(exists: bool, mapping: dict | None = None) -> MagicMock:
    es = MagicMock()
    es.indices.exists.return_value = exists
    es.indices.get_mapping.return_value = mapping if mapping is not None else _valid_mapping()
    return es


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "zylar-logs ",
        " zylar-logs",
        "Zylar-Logs",
        "zylar\x00logs",
        "zylar\nlogs",
        "remote:zylar-logs",
        "zylar-*",
        "zylar-?",
        "a,b",
        "a/b",
        r"a\b",
        ".internal",
        "_all",
        "-bad",
        "+bad",
        "zylar..logs",
        "a" * (MAX_INDEX_NAME_BYTES + 1),
    ],
)
def test_validate_index_name_rejects_unsafe_names(bad_name: str):
    with pytest.raises(ValueError):
        validate_index_name(bad_name)


def test_validate_index_name_accepts_concrete_lowercase_name():
    assert validate_index_name("zylar-logs_v1.0") == "zylar-logs_v1.0"
    assert len("a" * MAX_INDEX_NAME_BYTES) == MAX_INDEX_NAME_BYTES
    assert validate_index_name("a" * MAX_INDEX_NAME_BYTES) == "a" * MAX_INDEX_NAME_BYTES


def test_creates_missing_index_with_explicit_mappings():
    es = _make_es(exists=False)

    result = ensure_elasticsearch_index(es, "zylar-logs")

    assert result == "created"
    es.indices.create.assert_called_once_with(
        index="zylar-logs",
        settings=ZYLAR_LOG_INDEX_SETTINGS,
        mappings=ZYLAR_LOG_INDEX_MAPPINGS,
    )
    es.indices.get_mapping.assert_called_once_with(index="zylar-logs")
    es.indices.delete.assert_not_called()


def test_existing_compatible_index_is_verified_without_mutation():
    es = _make_es(exists=True)

    result = ensure_elasticsearch_index(es, "zylar-logs")

    assert result == "verified"
    es.indices.create.assert_not_called()
    es.indices.delete.assert_not_called()


def test_verify_only_succeeds_on_existing_compatible_index():
    es = _make_es(exists=True)

    result = ensure_elasticsearch_index(es, "zylar-logs", verify_only=True)

    assert result == "verified"
    es.indices.create.assert_not_called()


def test_verify_only_fails_when_index_missing():
    es = _make_es(exists=False)

    with pytest.raises(RuntimeError, match="does not exist"):
        ensure_elasticsearch_index(es, "zylar-logs", verify_only=True)
    es.indices.create.assert_not_called()


def test_handles_concurrent_resource_already_exists_race_with_valid_mapping():
    es = _make_es(exists=False)
    es.indices.create.side_effect = ApiError(
        message="resource_already_exists_exception",
        meta=MagicMock(status=400),
        body={"error": {"type": "resource_already_exists_exception"}},
    )

    result = ensure_elasticsearch_index(es, "zylar-logs")

    assert result == "verified"
    es.indices.get_mapping.assert_called_once_with(index="zylar-logs")


def test_concurrent_race_with_incompatible_mapping_fails_closed():
    es = _make_es(exists=False, mapping=_valid_mapping(ts_extra={"type": "text"}))
    es.indices.create.side_effect = ApiError(
        message="resource_already_exists_exception",
        meta=MagicMock(status=400),
        body={"error": {"type": "resource_already_exists_exception"}},
    )

    with pytest.raises(RuntimeError, match="'timestamp' must have type 'date'"):
        ensure_elasticsearch_index(es, "zylar-logs")
    es.indices.delete.assert_not_called()


@pytest.mark.parametrize("status_code", [401, 403])
def test_fails_closed_on_auth_error(status_code: int):
    es = _make_es(exists=False)
    es.indices.exists.side_effect = ApiError(
        message="security_exception",
        meta=MagicMock(status=status_code),
        body={"error": {"type": "security_exception"}},
    )

    with pytest.raises(ApiError):
        ensure_elasticsearch_index(es, "zylar-logs")


@pytest.mark.parametrize(
    ("bad_mapping", "expected_msg"),
    [
        ({}, "did not contain configured index"),
        (_valid_mapping(ts_extra={"type": "text"}), "'timestamp' must have type 'date'"),
        (_valid_mapping(ts_extra={"doc_values": False}), "doc_values enabled"),
        (_valid_mapping(ts_extra={"index": False}), "must be indexed"),
        (_valid_mapping(ts_extra={"format": "yyyy-MM-dd"}), "checkpoint semantics"),
        (_valid_mapping(ts_extra={"ignore_malformed": True}), "ignore_malformed=true"),
        (_valid_mapping(source_cfg={"enabled": False}), "'_source.enabled' must not be false"),
        (
            {
                "zylar-logs": {
                    "mappings": {
                        "properties": {
                            "timestamp": {"type": "date"},
                            "event_id": {"type": "text"},
                        }
                    }
                }
            },
            "'event_id.keyword' must have type 'keyword'",
        ),
        (_valid_mapping(event_id_extra={"null_value": "MISSING"}), "null_value"),
        (_valid_mapping(kw_extra={"doc_values": False}), "doc_values enabled"),
        (_valid_mapping(kw_extra={"index": False}), "must be indexed"),
        (_valid_mapping(kw_extra={"normalizer": "lowercase"}), "normalizer"),
        (_valid_mapping(kw_extra={"null_value": "MISSING"}), "null_value"),
        (_valid_mapping(kw_extra={"ignore_above": 64}), "ignore_above must be >= 256"),
        (_valid_mapping(kw_extra={"ignore_above": True}), "ignore_above must be >= 256"),
    ],
)
def test_validate_index_mapping_fails_closed_on_incompatible_schema(
    bad_mapping: dict, expected_msg: str
):
    with pytest.raises(RuntimeError, match=expected_msg):
        validate_index_mapping(bad_mapping, "zylar-logs")


def test_validate_index_mapping_accepts_explicit_source_enabled():
    validate_index_mapping(
        _valid_mapping(source_cfg={"enabled": True}),
        "zylar-logs",
    )


def test_cli_dry_run_prints_spec_and_skips_client(capsys):
    fake_settings = SimpleNamespace(
        elasticsearch_index="zylar-logs",
        elasticsearch_client_kwargs={"hosts": ["http://localhost:9200"]},
    )
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(es_setup, "Elasticsearch") as mock_es_cls,
    ):
        rc = es_setup.main(["--dry-run"])

    assert rc == 0
    mock_es_cls.assert_not_called()
    out = json.loads(capsys.readouterr().out)
    assert out["index"] == "zylar-logs"
    assert out["settings"] == ZYLAR_LOG_INDEX_SETTINGS
    assert out["mappings"] == ZYLAR_LOG_INDEX_MAPPINGS


def test_cli_dry_run_rejects_malformed_index_name():
    fake_settings = SimpleNamespace(
        elasticsearch_index="ZYLAR-*",
        elasticsearch_client_kwargs={},
    )
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(es_setup, "Elasticsearch") as mock_es_cls,
    ):
        rc = es_setup.main(["--dry-run"])

    assert rc == 1
    mock_es_cls.assert_not_called()


def test_cli_handles_invalid_settings_without_client_or_secret_leak(caplog):
    with (
        patch.object(
            es_setup,
            "get_settings",
            side_effect=ValueError("bad settings super-secret-db-pass"),
        ),
        patch.object(es_setup, "Elasticsearch") as mock_es_cls,
    ):
        rc = es_setup.main([])

    assert rc == 1
    mock_es_cls.assert_not_called()
    assert "super-secret-db-pass" not in caplog.text


def test_cli_handles_client_construction_failure_without_secret_leak(caplog):
    fake_settings = SimpleNamespace(
        elasticsearch_index="zylar-logs",
        elasticsearch_client_kwargs={},
    )
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(
            es_setup,
            "Elasticsearch",
            side_effect=RuntimeError("client init boom super-secret-api-key"),
        ),
    ):
        rc = es_setup.main([])

    assert rc == 1
    assert "super-secret-api-key" not in caplog.text


def test_cli_closes_client_on_transport_error_and_success(caplog):
    fake_settings = SimpleNamespace(
        elasticsearch_index="zylar-logs",
        elasticsearch_client_kwargs={"basic_auth": ("elastic", "super-secret-pw")},
    )
    es_err = _make_es(exists=False)
    es_err.indices.exists.side_effect = ESConnectionError("connection refused super-secret-pw")
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(es_setup, "Elasticsearch", return_value=es_err),
    ):
        rc_err = es_setup.main(["--allow-create"])

    assert rc_err == 1
    es_err.close.assert_called_once()
    assert "super-secret-pw" not in caplog.text

    es_ok = _make_es(exists=True)
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(es_setup, "Elasticsearch", return_value=es_ok),
    ):
        rc_ok = es_setup.main(["--verify-only"])

    assert rc_ok == 0
    es_ok.close.assert_called_once()


def test_cli_close_failure_does_not_leak_secrets(caplog):
    fake_settings = SimpleNamespace(
        elasticsearch_index="zylar-logs",
        elasticsearch_client_kwargs={},
    )
    es_ok = _make_es(exists=True)
    es_ok.close.side_effect = RuntimeError("close failure super-secret-close-token")
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(es_setup, "Elasticsearch", return_value=es_ok),
    ):
        rc_ok = es_setup.main([])

    assert rc_ok == 0
    assert "super-secret-close-token" not in caplog.text


@pytest.mark.parametrize("env_name", ["development", "test", "staging", "production"])
def test_cli_defaults_to_verify_only_in_all_environments_unless_allow_create(env_name: str):
    fake_settings = SimpleNamespace(
        environment=env_name,
        elasticsearch_index="zylar-logs",
        elasticsearch_client_kwargs={},
    )
    es_missing = _make_es(exists=False)
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(es_setup, "Elasticsearch", return_value=es_missing),
    ):
        rc_default = es_setup.main([])
    assert rc_default == 1
    es_missing.indices.create.assert_not_called()

    es_create = _make_es(exists=False)
    with (
        patch.object(es_setup, "get_settings", return_value=fake_settings),
        patch.object(es_setup, "Elasticsearch", return_value=es_create),
    ):
        rc_allow = es_setup.main(["--allow-create"])
    assert rc_allow == 0
    es_create.indices.create.assert_called_once()


def test_cli_rejects_verify_only_combined_with_allow_create():
    assert es_setup.main(["--verify-only", "--allow-create"]) == 1


def test_simulator_setup_index_uses_reusable_package():
    from log_generator import simulate_attacks

    mock_es = MagicMock()
    mock_es.indices.exists.return_value = True
    mock_es.indices.get_mapping.return_value = _valid_mapping(simulate_attacks.INDEX_NAME)
    with patch.object(simulate_attacks, "es", mock_es):
        simulate_attacks.setup_index()

    mock_es.indices.create.assert_not_called()
    mock_es.indices.get_mapping.assert_called_once_with(index=simulate_attacks.INDEX_NAME)

