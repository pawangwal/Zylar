"""Regression tests for CodeRabbit follow-up fixes:
- 0006_dead_letter_doc_key migration upgrade/downgrade conditional guard
- scripts/demo_scenario.py and scripts/drills/worker_crash_drill.py query override rejection
- scripts/setup_elasticsearch_index.py explicit username and API-key length checks
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from pydantic import ValidationError
from scripts.drills.worker_crash_drill import _validate_disposable_drill_target
from scripts.setup_elasticsearch_index import ElasticsearchInitSettings
from sqlalchemy import create_engine, text


def _load_0006_module():
    path = Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0006_dead_letter_doc_key.py"
    spec = importlib.util.spec_from_file_location("mig_0006", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_0006_upgrade_backfill_and_conditional_downgrade_guard(tmp_path, monkeypatch):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    db_path = tmp_path / "dlq_0006.db"
    engine = create_engine(f"sqlite:///{db_path}")
    mod = _load_0006_module()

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
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, event_id, raw_event_hash, error_reason) "
                "VALUES ('s1', 'ev-1', 'h1', 'bad_ts'), ('s1', NULL, 'h2', 'no_id')"
            )
        )

        ctx = MigrationContext.configure(conn)
        ops = Operations(ctx)
        monkeypatch.setattr(mod, "op", ops)
        mod.upgrade()

        rows = conn.execute(
            text("SELECT source_doc_id, event_id FROM dead_letter_events ORDER BY id")
        ).fetchall()
        assert rows == [("ev-1", "ev-1"), ("hash:h2", None)]

        # Inserting a second row with same event_id but distinct source_doc_id MUST succeed
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, source_doc_id, event_id, raw_event_hash, error_reason) "
                "VALUES ('s1', 'doc-2', 'ev-1', 'h3', 'bad_ts_2')"
            )
        )

        # Conditional downgrade MUST fail closed when (stream_id, event_id) duplicates exist
        with pytest.raises(RuntimeError, match="duplicate"):
            mod.downgrade()


def test_drill_rejects_query_param_dbname_override():
    with pytest.raises(RuntimeError, match="query parameter override"):
        _validate_disposable_drill_target(
            "postgresql+psycopg://user@localhost/disposable?dbname=zylar_db",
            explicit_db_url=True,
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
