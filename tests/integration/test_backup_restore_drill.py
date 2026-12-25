"""Unit and real-PostgreSQL integration tests for M10.1 backup/restore drill & safety guards."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from scripts.drills import _safety
from scripts.drills import backup_and_restore_drill as drill


# -----------------------------------------------------------------------------
# Target safety & identifier validation
# -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("source_db", "target_db"),
    [
        ("zylar_db", "zylar_db"),
        ("postgres", "zylar_db"),
        ("zylar_ephemeral_1", "zylar_ephemeral_1"),
        ("zylar_ephemeral_1", "zylar_prod"),
        ("zylar_ephemeral_1", "production_db"),
        ("zylar_ephemeral_1", "zylar_restore_prod_1"),
        ("zylar_ephemeral_1", "zylar_restore_staging_1"),
        ("zylar_ephemeral_1", "zylar_restore_live_1"),
        ("zylar_ephemeral_1", "postgres"),
        ("zylar_ephemeral_1", "template1"),
        ("zylar_ephemeral_1", "arbitrary_name"),
        ("zylar_ephemeral_1", "zylar_restore_bad;drop"),
        ("zylar_ephemeral_1", ""),
    ],
)
def test_restore_target_safety_refuses_unsafe_targets(source_db: str, target_db: str) -> None:
    with pytest.raises(ValueError, match="Safety violation"):
        drill.assert_restore_target_safety(source_db=source_db, target_db=target_db)


def test_restore_target_safety_accepts_disposable_prefixed_target() -> None:
    drill.assert_restore_target_safety(
        source_db="zylar_ephemeral_abc123", target_db="zylar_restore_deadbeef"
    )
    drill.assert_restore_target_safety(
        source_db="zylar_ephemeral_abc123", target_db="zylar_restore_test_01"
    )


# -----------------------------------------------------------------------------
# URL parsing (make_url), libpq env/query overrides, and redaction
# -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_db",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/postgres",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_prod",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_staging_1",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_live_1",
        "postgresql+psycopg://admin:pw@db.internal:5432/zylar_ephemeral_1",
        "postgresql+psycopg://admin:pw@127.0.0.1,evil.internal:5432/zylar_ephemeral_1",
        "postgresql+psycopg://admin:pw@127.0.0.1%2cevil.internal:5432/zylar_ephemeral_1",
        "postgresql+psycopg://admin:pw@/zylar_ephemeral_1?host=/var/run/postgresql",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?host=evil.internal",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?hostaddr=10.0.0.1",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?dbname=zylar_prod",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?database=zylar_prod",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?service=prod",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?passfile=/etc/pgpass",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?options=-c+foo=bar",
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/zylar_ephemeral_1?password=secret",
        "mysql://admin:pw@127.0.0.1:3306/zylar_ephemeral_1",
        "sqlite:///tmp/local.db",
    ],
)
def test_parse_and_validate_db_url_rejects_unsafe_postgres_urls(bad_url: str) -> None:
    with pytest.raises(ValueError, match="Safety violation"):
        _safety.parse_and_validate_db_url(bad_url, allow_sqlite=False, env={})


@pytest.mark.parametrize(
    "env_var",
    [
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGDATABASE",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGPASSFILE",
        "PGPASSWORD",
        "PGSSLPASSWORD",
        "PGSYSCONFDIR",
        "PGTARGETSESSIONATTRS",
        "PGSSLROOTCERT",
        "PGOPTIONS",
        "PGUSER",
        "PGSSLKEY",
    ],
)
def test_parse_and_validate_db_url_rejects_inherited_libpq_env(env_var: str) -> None:
    with pytest.raises(RuntimeError, match="inherited libpq override"):
        _safety.parse_and_validate_db_url(
            "postgresql+psycopg://drill_user:pw@127.0.0.1:55432/zylar_ephemeral_abc",
            env={env_var: "override_value"},
        )


def test_redaction_scrubs_urls_query_secrets_auth_headers_and_literals() -> None:
    raw = (
        "conn=postgresql://u:SuperSecret99@127.0.0.1:5432/db?sslpassword=SslSecret&token=Tok123 "
        "Bearer jwt.abc.def Basic dXNlcjpwYXNz ApiKey ak_live_12345 literal=MyLiteralSecret "
        'password="QuotedSecret" encoded=My%2FLiteral%40Secret'
    )
    out = _safety.redact_sensitive_text(raw, extra_secrets=("MyLiteralSecret", "My/Literal@Secret"))
    for secret in (
        "SuperSecret99",
        "SslSecret",
        "Tok123",
        "jwt.abc.def",
        "dXNlcjpwYXNz",
        "ak_live_12345",
        "MyLiteralSecret",
        "QuotedSecret",
        "My%2FLiteral%40Secret",
    ):
        assert secret not in out

    ipv6_url = "postgresql+psycopg://u:SecretPw@[::1]:5432/zylar_ephemeral_1?password=Qp"
    redacted = _safety.redact_db_url(ipv6_url)
    assert "SecretPw" not in redacted
    assert "Qp" not in redacted
    assert "[::1]" in redacted


def test_build_allowlisted_child_env_strips_secrets_and_blocks_pgpassword() -> None:
    src = {
        "PATH": "/usr/bin",
        "ZYLAR_AUTH_SIGNING_KEY": "must-not-leak",
        "ZYLAR_ELASTICSEARCH_PASSWORD": "must-not-leak",
        "PGPASSWORD": "must-not-leak",
        "PGHOST": "prod.internal",
    }
    child = _safety.build_allowlisted_child_env(source_env=src, extra={"PGCONNECT_TIMEOUT": "10"})
    assert child["PATH"] == "/usr/bin"
    assert child["PGCONNECT_TIMEOUT"] == "10"
    assert "ZYLAR_AUTH_SIGNING_KEY" not in child
    assert "ZYLAR_ELASTICSEARCH_PASSWORD" not in child
    assert "PGPASSWORD" not in child
    assert "PGHOST" not in child

    with pytest.raises(ValueError, match="PGPASSWORD"):
        _safety.build_allowlisted_child_env(source_env=src, extra={"PGPASSWORD": "nope"})


# -----------------------------------------------------------------------------
# PGPASSFILE escaping & ownership verification
# -----------------------------------------------------------------------------
def test_escape_pgpass_field_handles_backslashes_colons_and_rejects_control_chars() -> None:
    assert _safety.escape_pgpass_field(r"a\b:c\\d:") == r"a\\b\:c\\\\d\:"
    for bad in ("a\nb", "a\rb", "a\x00b"):
        with pytest.raises(ValueError, match="control character"):
            _safety.escape_pgpass_field(bad)


def test_verify_owned_docker_container_enforces_labels_and_loopback_port() -> None:
    def _make_runner(inspect_stdout: str, *, context_stdout: str = "unix:///var/run/docker.sock\n"):
        def _fake(cmd, **_kwargs):
            if cmd[:3] == ["docker", "context", "inspect"]:
                return MagicMock(returncode=0, stdout=context_stdout)
            return MagicMock(returncode=0, stdout=inspect_stdout)

        return _fake

    ok_json = '{"5432/tcp":[{"HostIp":"127.0.0.1","HostPort":"55432"}]}'
    ok_runner = _make_runner(f"true|run-1234|{ok_json}\n")
    _safety.verify_owned_docker_container(
        "cid-ok-1",
        expected_run_id="run-1234",
        expected_host_port=55432,
        runner=ok_runner,
    )

    # Windows local named-pipe context accepted
    npipe_runner = _make_runner(
        f"true|run-1234|{ok_json}\n", context_stdout="npipe:////./pipe/docker_engine\n"
    )
    _safety.verify_owned_docker_container(
        "cid-ok-1",
        expected_run_id="run-1234",
        expected_host_port=55432,
        runner=npipe_runner,
    )

    # Remote Docker context MUST be rejected even when container labels match
    for remote_ep in ("tcp://remote.example:2376\n", "ssh://admin@remote.example\n"):
        remote_runner = _make_runner(f"true|run-1234|{ok_json}\n", context_stdout=remote_ep)
        with pytest.raises(RuntimeError, match="non-local Docker context"):
            _safety.verify_owned_docker_container(
                "cid-ok-1",
                expected_run_id="run-1234",
                expected_host_port=55432,
                runner=remote_runner,
            )

    # Wrong run_id rejected
    with pytest.raises(RuntimeError, match="ownership labels"):
        _safety.verify_owned_docker_container(
            "cid-ok-1",
            expected_run_id="other-run",
            expected_host_port=55432,
            runner=ok_runner,
        )

    # Wrong port binding rejected
    with pytest.raises(RuntimeError, match="port binding"):
        _safety.verify_owned_docker_container(
            "cid-ok-1",
            expected_run_id="run-1234",
            expected_host_port=5432,
            runner=ok_runner,
        )

    # Non-loopback binding rejected
    non_loop_json = '{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"55432"}]}'
    bad_runner = _make_runner(f"true|run-1234|{non_loop_json}\n")
    with pytest.raises(RuntimeError, match="port binding"):
        _safety.verify_owned_docker_container(
            "cid-ok-1",
            expected_run_id="run-1234",
            expected_host="127.0.0.1",
            expected_host_port=55432,
            runner=bad_runner,
        )

    # IPv4 container binding MUST reject IPv6 ::1 or ambiguous localhost URL host
    with pytest.raises(RuntimeError, match="port binding"):
        _safety.verify_owned_docker_container(
            "cid-ok-1",
            expected_run_id="run-1234",
            expected_host="::1",
            expected_host_port=55432,
            runner=ok_runner,
        )
    with pytest.raises(RuntimeError, match="explicit loopback IP literal"):
        _safety.verify_owned_docker_container(
            "cid-ok-1",
            expected_run_id="run-1234",
            expected_host="localhost",
            expected_host_port=55432,
            runner=ok_runner,
        )


    # Rejects NaN / Inf / oversized timeout bounds
    for bad_timeout in (float("nan"), float("inf"), float("-inf"), 0.0, -1.0, 3601.0):
        with pytest.raises(ValueError, match="finite number"):
            drill.run_drill(
                source_url="postgresql+psycopg://u:pw@127.0.0.1:55432/zylar_ephemeral_win",
                target_db="zylar_restore_win1",
                command_timeout_seconds=bad_timeout,
                dry_run=True,
            )

    # Rejects mixed-case target database identifier
    with pytest.raises(ValueError, match="Safety violation"):
        drill.assert_restore_target_safety("zylar_ephemeral_1", "ZYLAR_RESTORE_TEST1")


def test_native_windows_fails_closed_for_live_backup_drill(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(drill.os, "name", "nt")
    with pytest.raises(RuntimeError, match="non-POSIX"):
        drill.run_drill(
            source_url="postgresql+psycopg://u:pw@127.0.0.1:55432/zylar_ephemeral_win",
            target_db="zylar_restore_win1",
            expected_container_id="cid-1",
            expected_run_id="run-1234",
            dry_run=False,
        )


def test_backup_drill_cli_refuses_source_url_argv() -> None:
    import sys

    script = Path(__file__).resolve().parents[2] / "scripts" / "drills" / "backup_and_restore_drill.py"
    proc = subprocess.run(
        [sys.executable, str(script), "--source-url", "postgresql://u:pw@127.0.0.1/zylar_ephemeral_1"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode != 0
    assert "unrecognized arguments: --source-url" in proc.stderr


# -----------------------------------------------------------------------------
# Parity verification logic (exact counts, digests, sequences, schema)
# -----------------------------------------------------------------------------
def test_verify_database_parity_enforces_exact_tables_counts_digests_sequences_and_schema() -> None:
    counts = {"incidents": 2, "users": 1}
    digests = {"incidents": "aaa", "users": "bbb"}
    seqs = {"audit_logs_id_seq": {"last_value": 10, "is_called": True, "start_value": 1}}
    schema = {
        "constraints": [{"name": "c1", "table": "users", "type": "c", "definition": "CHECK (...)"}],
        "indexes": [{"table": "users", "name": "i1", "definition": "CREATE INDEX ..."}],
        "views": [{"name": "users_public_view", "definition": "SELECT ..."}],
        "alembic_versions": ["0006_dead_letter_doc_key"],
    }

    assert drill.verify_database_parity(
        counts,
        counts,
        seqs,
        seqs,
        source_digests=digests,
        target_digests=digests,
        source_schema=schema,
        target_schema=schema,
    )

    # Rejects missing table
    with pytest.raises(ValueError, match="Table set mismatch"):
        drill.verify_database_parity(counts, {"incidents": 2}, seqs, seqs)

    # Rejects row count mismatch
    with pytest.raises(ValueError, match="Row count mismatch"):
        drill.verify_database_parity(counts, {"incidents": 1, "users": 1}, seqs, seqs)

    # Rejects record-level SHA-256 digest mismatch even with identical counts
    with pytest.raises(ValueError, match="SHA-256 digest mismatch"):
        drill.verify_database_parity(
            counts, counts, seqs, seqs, source_digests=digests, target_digests={"incidents": "aaa", "users": "ccc"}
        )

    # Rejects sequence last_value BOTH lower AND higher
    with pytest.raises(ValueError, match="Sequence state mismatch"):
        drill.verify_database_parity(
            counts, counts, seqs, {"audit_logs_id_seq": {"last_value": 9, "is_called": True, "start_value": 1}}
        )
    with pytest.raises(ValueError, match="Sequence state mismatch"):
        drill.verify_database_parity(
            counts, counts, seqs, {"audit_logs_id_seq": {"last_value": 11, "is_called": True, "start_value": 1}}
        )

    # Rejects NULL vs called sequence mismatch and setval(N, false) vs (N, true) drift
    with pytest.raises(ValueError, match="Sequence state mismatch"):
        drill.verify_database_parity(
            counts,
            counts,
            {"s": {"last_value": None, "is_called": False, "start_value": 1}},
            {"s": {"last_value": 1, "is_called": True, "start_value": 1}},
        )
    with pytest.raises(ValueError, match="Sequence state mismatch"):
        drill.verify_database_parity(
            counts,
            counts,
            {"s": {"last_value": 42, "is_called": False, "start_value": 1}},
            {"s": {"last_value": 42, "is_called": True, "start_value": 1}},
        )
    with pytest.raises(ValueError, match="Sequence state mismatch"):
        drill.verify_database_parity(
            counts,
            counts,
            {"s": {"last_value": 42, "is_called": True, "start_value": 1}},
            {"s": {"last_value": 42, "is_called": True, "start_value": 10}},
        )

    # Rejects schema mismatch
    bad_schema = dict(schema, alembic_versions=["0005_user_lc_and_source_len"])
    with pytest.raises(ValueError, match="Schema parity mismatch"):
        drill.verify_database_parity(
            counts, counts, seqs, seqs, source_schema=schema, target_schema=bad_schema
        )

    # Accepts PG 16 pg_dump/pg_restore equivalent ARRAY cast formatting while rejecting value drift
    src_chk = {
        **schema,
        "constraints": [
            {
                "name": "chk_users_role",
                "table": "users",
                "type": "c",
                "definition": "CHECK (((role)::text = ANY ((ARRAY['admin'::character varying, 'analyst'::character varying])::text[])))",
            }
        ],
    }
    tgt_chk_equiv = {
        **schema,
        "constraints": [
            {
                "name": "chk_users_role",
                "table": "users",
                "type": "c",
                "definition": "CHECK (((role)::text = ANY (ARRAY[('admin'::character varying)::text, ('analyst'::character varying)::text])))",
            }
        ],
    }
    tgt_chk_drift = {
        **schema,
        "constraints": [
            {
                "name": "chk_users_role",
                "table": "users",
                "type": "c",
                "definition": "CHECK (((role)::text = ANY (ARRAY[('admin'::character varying)::text])))",
            }
        ],
    }
    assert drill.verify_database_parity(
        counts, counts, seqs, seqs, source_schema=src_chk, target_schema=tgt_chk_equiv
    )
    with pytest.raises(ValueError, match="Schema parity mismatch"):
        drill.verify_database_parity(
            counts, counts, seqs, seqs, source_schema=src_chk, target_schema=tgt_chk_drift
        )


@pytest.mark.postgres
@pytest.mark.skipif(
    os.name != "posix" or shutil.which("pg_dump") is None or shutil.which("pg_restore") is None,
    reason="Real POSIX pg_dump/pg_restore live drill runs inside isolated Linux container.",
)
def test_live_backup_restore_drill_posix_smoke() -> None:
    """Optional in-container POSIX smoke hook; exercised explicitly via M10.1 Docker runner."""
    source_url = os.environ.get("ZYLAR_DRILL_SOURCE_URL")
    cid = os.environ.get("ZYLAR_DRILL_CONTAINER_ID")
    rid = os.environ.get("ZYLAR_DRILL_RUN_ID")
    if not source_url or not cid or not rid:
        pytest.skip("Explicit ephemeral drill env vars not configured.")
    assert drill.run_drill(
        source_url=source_url,
        target_db=f"zylar_restore_{secrets.token_hex(4)}",
        expected_container_id=cid,
        expected_run_id=rid,
        command_timeout_seconds=60.0,
    )
