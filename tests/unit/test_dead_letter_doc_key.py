"""Regression tests for M10.4 / P10-EXIT-07 DLQ provenance, 0006 amendment, and 0007 hardening."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from pydantic import ValidationError
from scripts.drills.worker_crash_drill import _validate_disposable_drill_target
from scripts.setup_elasticsearch_index import ElasticsearchInitSettings
from sqlalchemy import create_engine, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker

from zylar.persistence.repositories import CheckpointRepository, derive_dlq_source_doc_id


@compiles(JSONB, "sqlite")
def _compile_jsonb(_element, _compiler, **_kw) -> str:
    return "JSON"


def _load_migration(filename: str):
    path = Path(__file__).resolve().parents[2] / "alembic" / "versions" / filename
    spec = importlib.util.spec_from_file_location(filename.replace(".py", ""), path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_0006_upgrade_preserves_legacy_dupes_nulls_whitespace_and_0007_records_provenance(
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
        assert rows == [
            (1, "legacy-pk:1", "ev-1"),
            (2, "legacy-pk:2", " ev-1 "),
            (3, "legacy-pk:3", None),
            (4, "legacy-pk:4", None),
            (5, "legacy-pk:5", "   "),
        ]

        # Simulate rows from unamended original 0006 — INCLUDING reserved prefixes and
        # underscore wildcard lookalikes (`esXhash:` / `payloadXhash:`).
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, source_doc_id, event_id, raw_event_hash, error_reason) VALUES "
                "('s1', 'ev-legacy', 'ev-legacy', 'h9', 'old_0006'), "
                "('s1', 'hash:abcdef', NULL, 'abcdef', 'old_0006_null'), "
                "('s1', 'es:spoofed-legacy', 'es:spoofed-legacy', 'h10', 'reserved_prefix'), "
                "('s1', 'esXhash:wildcard-test', 'esXhash:wildcard-test', 'h11', 'underscore_wildcard'), "
                "('s1', 'payloadXhash:wild2', 'payloadXhash:wild2', 'h12', 'underscore_wildcard_2')"
            )
        )

        monkeypatch.setattr(mod_0007, "op", ops)
        mod_0007.upgrade()

        post_0007 = conn.execute(
            text(
                "SELECT id, source_doc_id, id_provenance, legacy_source_doc_id, event_id "
                "FROM dead_letter_events ORDER BY id"
            )
        ).fetchall()
        assert post_0007[:5] == [
            (1, "legacy-pk:1", "legacy_pk", None, "ev-1"),
            (2, "legacy-pk:2", "legacy_pk", None, " ev-1 "),
            (3, "legacy-pk:3", "legacy_pk", None, None),
            (4, "legacy-pk:4", "legacy_pk", None, None),
            (5, "legacy-pk:5", "legacy_pk", None, "   "),
        ]
        # NONE of the original-0006 rows are trusted by prefix; all originals preserved verbatim!
        assert post_0007[5:] == [
            (6, "legacy-pk:6", "legacy_ambiguous", "ev-legacy", "ev-legacy"),
            (7, "legacy-pk:7", "legacy_ambiguous", "hash:abcdef", None),
            (8, "legacy-pk:8", "legacy_ambiguous", "es:spoofed-legacy", "es:spoofed-legacy"),
            (9, "legacy-pk:9", "legacy_ambiguous", "esXhash:wildcard-test", "esXhash:wildcard-test"),
            (10, "legacy-pk:10", "legacy_ambiguous", "payloadXhash:wild2", "payloadXhash:wild2"),
        ]

        # Conditional downgrade of 0006 MUST fail closed when (stream_id, event_id) duplicates exist
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, source_doc_id, id_provenance, event_id, raw_event_hash, error_reason) "
                "VALUES ('s1', 'es:doc-dup', 'es_doc_id', 'ev-1', 'h3', 'bad_ts_2')"
            )
        )
        with pytest.raises(RuntimeError, match="duplicate"):
            mod_0006.downgrade()


def test_quarantine_events_ignores_external_precomputed_prefix_and_dedups_migrated_replay(
    tmp_path: Path,
) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'dlq_repo.db'}", future=True)
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE dead_letter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stream_id VARCHAR(64) NOT NULL,
                    source_doc_id VARCHAR(256) NOT NULL,
                    id_provenance VARCHAR(32) NOT NULL DEFAULT 'legacy_pk',
                    legacy_source_doc_id VARCHAR(256),
                    event_id VARCHAR(128),
                    raw_event_hash VARCHAR(64) NOT NULL,
                    raw_payload JSON NOT NULL DEFAULT '{}',
                    error_reason VARCHAR(256) NOT NULL,
                    error_details TEXT,
                    status VARCHAR(32) NOT NULL DEFAULT 'QUARANTINED',
                    quarantined_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (stream_id, source_doc_id)
                )
                """
            )
        )
        # Seed a migrated legacy row with exact original ID and hash
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (stream_id, source_doc_id, id_provenance, legacy_source_doc_id, event_id, raw_event_hash, error_reason) "
                "VALUES ('s1', 'legacy-pk:1', 'legacy_ambiguous', 'doc-legacy-1', 'doc-legacy-1', :h, 'bad_ts')"
            ),
            {"h": "a" * 64},
        )
    sf = sessionmaker(bind=engine)
    try:
        with sf() as s:
            repo = CheckpointRepository(s)
            # External precomputed namespace prefix MUST NOT be accepted when doc_id is None!
            inserted = repo.quarantine_events(
                "s1",
                [
                    {
                        "doc_id": None,
                        "source_doc_id": "legacy-pk:99",
                        "event_id": "evt-x",
                        "raw_event_hash": "b" * 64,
                        "raw_payload": {"bad": True},
                        "error_reason": "MALFORMED_TIMESTAMP",
                    }
                ],
            )
            assert inserted == 1
            # Replaying exact migrated doc (same doc_id + same raw_event_hash) must NOT duplicate
            inserted_dup = repo.quarantine_events(
                "s1",
                [
                    {
                        "doc_id": "doc-legacy-1",
                        "event_id": "doc-legacy-1",
                        "raw_event_hash": "a" * 64,
                        "raw_payload": {"bad": True},
                        "error_reason": "MALFORMED_TIMESTAMP",
                    }
                ],
            )
            assert inserted_dup == 0
            # Same doc_id with DIFFERENT payload MUST coexist (never suppressed)
            inserted_diff = repo.quarantine_events(
                "s1",
                [
                    {
                        "doc_id": "doc-legacy-1",
                        "event_id": "doc-legacy-1",
                        "raw_event_hash": "c" * 64,
                        "raw_payload": {"different": True},
                        "error_reason": "MALFORMED_TIMESTAMP",
                    }
                ],
            )
            assert inserted_diff == 1
            # Identical payload on two DIFFERENT docs produces two distinct rows
            inserted_pair = repo.quarantine_events(
                "s1",
                [
                    {
                        "doc_id": "doc-same-1",
                        "event_id": "shared-eid",
                        "raw_event_hash": "d" * 64,
                        "raw_payload": {"x": 1},
                        "error_reason": "ERR",
                    },
                    {
                        "doc_id": "doc-same-2",
                        "event_id": "shared-eid",
                        "raw_event_hash": "d" * 64,
                        "raw_payload": {"x": 1},
                        "error_reason": "ERR",
                    },
                ],
            )
            assert inserted_pair == 2
            s.commit()

            rows = s.execute(
                text("SELECT source_doc_id, id_provenance FROM dead_letter_events ORDER BY id")
            ).fetchall()
            assert rows == [
                ("legacy-pk:1", "legacy_ambiguous"),
                (f"payload_hash:{'b' * 64}", "payload_hash"),
                ("es:doc-legacy-1", "es_doc_id"),
                ("es:doc-same-1", "es_doc_id"),
                ("es:doc-same-2", "es_doc_id"),
            ]
    finally:
        engine.dispose()


def test_derive_dlq_source_doc_id_disjoint_namespaces_and_overlength_hashing():
    assert derive_dlq_source_doc_id(doc_id="abc-123", raw_hash="h" * 64) == "es:abc-123"
    assert derive_dlq_source_doc_id(doc_id="legacy-pk:42", raw_hash="h" * 64) == "es:legacy-pk:42"
    assert (
        derive_dlq_source_doc_id(doc_id="payload_hash:deadbeef", raw_hash="h" * 64)
        == "es:payload_hash:deadbeef"
    )
    assert derive_dlq_source_doc_id(doc_id=None, raw_hash="a" * 64) == f"payload_hash:{'a' * 64}"
    assert derive_dlq_source_doc_id(doc_id="   ", raw_hash="b" * 64) == f"payload_hash:{'b' * 64}"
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


def test_0007_upgrade_handles_swapped_legacy_pk_keys_without_unique_collision(
    tmp_path, monkeypatch
):
    """Valid swapped legacy keys (`id=1:'legacy-pk:2'`, `id=2:'legacy-pk:1'`) must migrate cleanly."""
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    engine = create_engine(f"sqlite:///{tmp_path / 'dlq_swap_0007.db'}")
    mod_0007 = _load_migration("0007_dlq_namespace_hardening.py")

    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE dead_letter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stream_id VARCHAR(64) NOT NULL,
                    source_doc_id VARCHAR(256) NOT NULL,
                    event_id VARCHAR(128),
                    raw_event_hash VARCHAR(64) NOT NULL,
                    raw_payload TEXT NOT NULL DEFAULT '{}',
                    error_reason VARCHAR(256) NOT NULL,
                    error_details TEXT,
                    status VARCHAR(32) NOT NULL DEFAULT 'QUARANTINED',
                    quarantined_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    CONSTRAINT uq_dead_letter_stream_doc UNIQUE (stream_id, source_doc_id)
                )
                """
            )
        )
        conn.execute(
            text(
                "INSERT INTO dead_letter_events (id, stream_id, source_doc_id, event_id, raw_event_hash, error_reason) VALUES "
                "(1, 's1', 'legacy-pk:2', 'ev-a', 'h1', 'old'), "
                "(2, 's1', 'legacy-pk:1', 'ev-b', 'h2', 'old')"
            )
        )
        ops = Operations(MigrationContext.configure(conn))
        monkeypatch.setattr(mod_0007, "op", ops)
        mod_0007.upgrade()

        rows = conn.execute(
            text(
                "SELECT id, source_doc_id, id_provenance, legacy_source_doc_id "
                "FROM dead_letter_events ORDER BY id"
            )
        ).fetchall()
        assert rows == [
            (1, "legacy-pk:1", "legacy_ambiguous", "legacy-pk:2"),
            (2, "legacy-pk:2", "legacy_ambiguous", "legacy-pk:1"),
        ]
    engine.dispose()


def test_quarantine_events_does_not_suppress_distinct_doc_id_sharing_telemetry_event_id(
    tmp_path: Path,
) -> None:
    """Distinct `doc_id` with same telemetry `event_id` and hash must never be suppressed by legacy rows."""
    engine = create_engine(f"sqlite:///{tmp_path / 'dlq_distinct_doc.db'}", future=True)
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE dead_letter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stream_id VARCHAR(64) NOT NULL,
                    source_doc_id VARCHAR(256) NOT NULL,
                    id_provenance VARCHAR(32) NOT NULL DEFAULT 'legacy_pk',
                    legacy_source_doc_id VARCHAR(256),
                    event_id VARCHAR(128),
                    raw_event_hash VARCHAR(64) NOT NULL,
                    raw_payload JSON NOT NULL DEFAULT '{}',
                    error_reason VARCHAR(256) NOT NULL,
                    error_details TEXT,
                    status VARCHAR(32) NOT NULL DEFAULT 'QUARANTINED',
                    quarantined_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (stream_id, source_doc_id)
                )
                """
            )
        )
        h = "e" * 64
        conn.execute(
            text(
                "INSERT INTO dead_letter_events "
                "(stream_id, source_doc_id, id_provenance, legacy_source_doc_id, event_id, raw_event_hash, error_reason) "
                "VALUES "
                "('s1', 'legacy-pk:1', 'legacy_ambiguous', 'D1', 'E', :h, 'bad_ts'), "
                "('s1', 'legacy-pk:2', 'legacy_pk', NULL, 'D2', :h, 'bad_ts')"
            ),
            {"h": h},
        )
    sf = sessionmaker(bind=engine)
    try:
        with sf() as s:
            repo = CheckpointRepository(s)
            inserted = repo.quarantine_events(
                "s1",
                [
                    {
                        "doc_id": "D2",
                        "event_id": "E",
                        "raw_event_hash": h,
                        "raw_payload": {"bad": True},
                        "error_reason": "MALFORMED_TIMESTAMP",
                    }
                ],
            )
            assert inserted == 1
            s.commit()
    finally:
        engine.dispose()
