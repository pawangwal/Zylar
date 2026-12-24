"""Regression tests for M10.4 DLQ identity namespaces, 0006 amendment, and 0007 reconciliation."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from pydantic import ValidationError
from scripts.drills.worker_crash_drill import _validate_disposable_drill_target
from scripts.setup_elasticsearch_index import ElasticsearchInitSettings
from sqlalchemy import create_engine, text

from zylar.persistence.repositories import derive_dlq_source_doc_id


def _load_migration(filename: str):
    path = Path(__file__).resolve().parents[2] / "alembic" / "versions" / filename
    spec = importlib.util.spec_from_file_location(filename.replace(".py", ""), path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_0006_upgrade_preserves_legacy_dupes_nulls_whitespace_and_0007_reconciles(
    tmp_path, monkeypatch
):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    db_path = tmp_path / "dlq_0006.db"
    engine = create_engine(f"sqlite:///{db_path}")
    mod_0006 = _load_migration("0006_dead_letter_doc_key.py")
    mod_0007 = _load_migration("0007_dlq_namespace_hardening.py")

    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE dead_letter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stream_id VARCHAR(64) NOT NULL,
                    event_id VARCHAR(128),
                    raw_event_hash VARCHAR(64) NOT NULL,
                    raw_payload TEXT NOT NULL DEFAULT '{}',
                    error_reason VARCHAR(256) NOT NULL,
                    error_details TEXT,
                    status VARCHAR(32) NOT NULL DEFAULT 'QUARANTINED',
                    quarantined_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    CONSTRAINT uq_dead_letter_stream_event UNIQUE (stream_id, event_id)
                )
                """
            )
        )
        # Legacy colliding rows: trimmed duplicate, two NULLs sharing hash, whitespace variants
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, event_id, raw_event_hash, error_reason) VALUES "
                "('s1', 'ev-1', 'h1', 'bad_ts'), "
                "('s1', ' ev-1 ', 'h1', 'bad_ts_ws'), "
                "('s1', NULL, 'h_same', 'no_id_1'), "
                "('s1', NULL, 'h_same', 'no_id_2'), "
                "('s1', '   ', 'h_same', 'blank_id')"
            )
        )

        ctx = MigrationContext.configure(conn)
        ops = Operations(ctx)
        monkeypatch.setattr(mod_0006, "op", ops)
        mod_0006.upgrade()

        rows = conn.execute(
            text("SELECT id, source_doc_id, event_id FROM dead_letter_events ORDER BY id")
        ).fetchall()
        # Every single row preserved with verbatim event_id and unique legacy-pk:<id>
        assert rows == [
            (1, "legacy-pk:1", "ev-1"),
            (2, "legacy-pk:2", " ev-1 "),
            (3, "legacy-pk:3", None),
            (4, "legacy-pk:4", None),
            (5, "legacy-pk:5", "   "),
        ]

        # Running 0007 on amended 0006 is a clean no-op
        monkeypatch.setattr(mod_0007, "op", ops)
        mod_0007.upgrade()
        assert (
            conn.execute(
                text("SELECT id, source_doc_id, event_id FROM dead_letter_events ORDER BY id")
            ).fetchall()
            == rows
        )

        # Simulate a row stamped by unamended original 0006 (unprefixed / hash: prefix)
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, source_doc_id, event_id, raw_event_hash, error_reason) "
                "VALUES ('s1', 'ev-legacy', 'ev-legacy', 'h9', 'old_0006'), "
                "('s1', 'hash:abcdef', NULL, 'abcdef', 'old_0006_null'), "
                "('s1', 'es:live-1', 'live-1', 'h10', 'live_es')"
            )
        )
        mod_0007.upgrade()
        post_0007 = conn.execute(
            text(
                "SELECT source_doc_id, event_id FROM dead_letter_events "
                "WHERE id >= 6 ORDER BY id"
            )
        ).fetchall()
        assert post_0007 == [
            ("legacy-pk:6", "ev-legacy"),
            ("legacy-pk:7", None),
            ("es:live-1", "live-1"),
        ]

        # Conditional downgrade MUST fail closed when (stream_id, event_id) duplicates exist
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, source_doc_id, event_id, raw_event_hash, error_reason) "
                "VALUES ('s1', 'es:doc-dup', 'ev-1', 'h3', 'bad_ts_2')"
            )
        )
        with pytest.raises(RuntimeError, match="duplicate"):
            mod_0006.downgrade()


def test_derive_dlq_source_doc_id_disjoint_namespaces_and_overlength_hashing():
    # Normal ES ID gets es: prefix
    assert derive_dlq_source_doc_id(doc_id="abc-123", raw_hash="h" * 64) == "es:abc-123"
    # Spoofed legacy-pk: or payload_hash: ES _id stays trapped inside es: namespace
    assert derive_dlq_source_doc_id(doc_id="legacy-pk:42", raw_hash="h" * 64) == "es:legacy-pk:42"
    assert (
        derive_dlq_source_doc_id(doc_id="payload_hash:deadbeef", raw_hash="h" * 64)
        == "es:payload_hash:deadbeef"
    )
    # Missing/blank doc_id falls back to payload_hash:<raw_hash>
    assert derive_dlq_source_doc_id(doc_id=None, raw_hash="a" * 64) == f"payload_hash:{'a' * 64}"
    assert derive_dlq_source_doc_id(doc_id="   ", raw_hash="b" * 64) == f"payload_hash:{'b' * 64}"
    # Distinct >256-char ES _ids with identical payload hash produce DISTINCT es_hash: keys
    k1 = derive_dlq_source_doc_id(doc_id="x" * 300 + "1", raw_hash="same" * 16)
    k2 = derive_dlq_source_doc_id(doc_id="x" * 300 + "2", raw_hash="same" * 16)
    assert k1.startswith("es_hash:") and k2.startswith("es_hash:")
    assert len(k1) == len("es_hash:") + 64
    assert k1 != k2


def test_drill_rejects_query_param_dbname_override():
    with pytest.raises(ValueError, match="query override"):
        _validate_disposable_drill_target(
            "postgresql+psycopg://user@localhost/zylar_ephemeral_1?dbname=zylar_db",
        )


def test_es_init_settings_requires_username_and_api_key_length(monkeypatch):
    monkeypatch.setenv("ZYLAR_DISABLE_ENV_FILE", "1")
    with pytest.raises(ValidationError, match="ZYLAR_ELASTICSEARCH_USERNAME"):
        ElasticsearchInitSettings(
            environment="production",
            elasticsearch_url="https://es.example:9200",
            elasticsearch_password="StrongPassword123!",
            elasticsearch_username=None,
        )
    with pytest.raises(ValidationError, match="at least 8 characters"):
        ElasticsearchInitSettings(
            environment="production",
            elasticsearch_url="https://es.example:9200",
            elasticsearch_api_key="short",
        )
    ok = ElasticsearchInitSettings(
        environment="production",
        elasticsearch_url="https://es.example:9200",
        elasticsearch_api_key="valid-api-key-1234",
    )
    assert ok.environment == "production"
