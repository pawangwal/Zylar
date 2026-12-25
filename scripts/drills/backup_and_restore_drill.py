#!/usr/bin/env python3
"""Zylar Automated Database Backup & Disaster Recovery Verification Drill.

Verifies end-to-end database-local backup and restore capabilities against a positively
identified, drill-owned ephemeral PostgreSQL 16 instance:
  1. Dumps authoritative PostgreSQL state using `pg_dump -Fc` streamed into a pre-created
     `0o600` dump file (no plaintext credentials in CLI argv or `PGPASSWORD`).
  2. Uses a securely created `0o600` `PGPASSFILE` inside a `0o700` temp directory with
     guaranteed cleanup across success, failure, and timeout paths.
  3. Restores into a uniquely named database created strictly by this run (never drops
     any pre-existing database) with `--exit-on-error --single-transaction`.
  4. Verifies exact parity across all 11 application tables (counts + record-level SHA-256
     digests), exact sequences (`last_value`, `is_called`), constraints, indexes, views,
     and `alembic_version`.
  5. Executes operational read and `audit_logs` insert smoke test matching actual schema
     (`timestamp`, `correlation_id`, `details`).
  6. Tears down temporary restore database, dump file, `PGPASSFILE`, and staging dir.

IMPORTANT BOUNDARIES:
  - `pg_dump` is **database-local**: it does NOT preserve cluster-global roles
    (`zylar_migration`, `zylar_app`, `zylar_read`). Roles must be provisioned separately
    via `scripts/setup_postgres_roles.py` / `init-postgres.sh`.
  - `incidents.id` and `users.id` use UUID primary keys (no integer sequences).
  - Native Windows execution fails closed for live runs because POSIX `0o600`/`0o700`
    file modes do not enforce NTFS ACLs. Execute live drills on Linux/POSIX.
  - Abrupt termination (`SIGKILL` / power loss) may leave files in the `0o700` temp dir;
    operators must inspect/purge stale `zylar-dr-*` temp directories after abnormal exit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql
from sqlalchemy.engine import URL

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(ROOT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(ROOT_DIR / "src"))

from scripts.drills._safety import (  # noqa: E402
    DISALLOWED_DB_NAMES,
    DISALLOWED_DB_TOKENS,
    build_allowlisted_child_env,
    parse_and_validate_db_url,
    redact_db_url,
    redact_sensitive_text,
    validate_pg_identifier,
    verify_owned_docker_container,
    write_pgpass_file,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.backup_drill")

CRITICAL_TABLES: tuple[str, ...] = (
    "incidents",
    "incident_event_refs",
    "ip_history",
    "user_history",
    "risk_history",
    "audit_logs",
    "ingestion_checkpoints",
    "dead_letter_events",
    "users",
    "worker_instances",
    "report_artifacts",
    "alembic_version",
)

_RESTORE_TARGET_RE = re.compile(r"^zylar_restore_[a-z0-9_]{4,49}$")
_TABLE_DIGEST_ORDER_COLUMNS: dict[str, str] = {
    "incidents": "id",
    "incident_event_refs": "id",
    "ip_history": "ip_address",
    "user_history": "username",
    "risk_history": "id",
    "audit_logs": "id",
    "ingestion_checkpoints": "stream_id",
    "dead_letter_events": "id",
    "users": "id",
    "worker_instances": "worker_instance_id",
    "report_artifacts": "id",
    "alembic_version": "version_num",
}


def assert_restore_target_safety(source_db: str, target_db: str) -> None:
    """Enforces strict safety guards on the restore target database identifier.

    Note: Identifier validation alone is NOT sufficient proof of isolation; live drills
    also require positive Docker container ownership verification and refuse pre-existing
    target databases.
    """
    src = (source_db or "").strip().lower()
    tgt = (target_db or "").strip().lower()

    if not tgt:
        raise ValueError("Safety violation: Restore target database name cannot be empty.")

    validate_pg_identifier(target_db, label="restore target database")

    if tgt == src:
        raise ValueError(
            f"Safety violation: Restore target database '{tgt}' cannot match source database '{src}'."
        )

    if tgt in DISALLOWED_DB_NAMES:
        raise ValueError(
            f"Safety violation: Restore target database '{tgt}' is a protected database."
        )

    for token in DISALLOWED_DB_TOKENS:
        if token in tgt:
            raise ValueError(
                f"Safety violation: Restore target database '{tgt}' matches forbidden pattern '{token}'."
            )

    if not _RESTORE_TARGET_RE.fullmatch(target_db):
        raise ValueError(
            f"Safety violation: Restore target database '{target_db}' must match '{_RESTORE_TARGET_RE.pattern}'."
        )


def calculate_file_sha256(file_path: Path) -> str:
    """Computes SHA-256 digest of backup archive."""
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest()


def collect_table_counts(
    conn: psycopg.Connection[Any],
    tables: Sequence[str],
    *,
    require_all: bool = True,
) -> dict[str, int]:
    """Queries row counts for required tables in public schema (fails closed if any table is missing)."""
    counts: dict[str, int] = {}
    with conn.cursor() as cur:
        for t in tables:
            validate_pg_identifier(t, label="table name")
            cur.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = %s",
                (t,),
            )
            if cur.fetchone() is None:
                if require_all:
                    raise ValueError(f"Required table 'public.{t}' is missing.")
                continue
            cur.execute(sql.SQL("SELECT count(*) FROM public.{}").format(sql.Identifier(t)))
            row = cur.fetchone()
            counts[t] = int(row[0]) if row and row[0] is not None else 0
    return counts


def collect_table_digests(
    conn: psycopg.Connection[Any],
    tables: Sequence[str],
) -> dict[str, str]:
    """Computes deterministic SHA-256 record-level digests server-side without exporting raw rows."""
    digests: dict[str, str] = {}
    with conn.cursor() as cur:
        for t in tables:
            validate_pg_identifier(t, label="table name")
            order_col = _TABLE_DIGEST_ORDER_COLUMNS.get(t)
            if order_col is None:
                raise ValueError(f"No canonical digest ordering column configured for table '{t}'.")
            validate_pg_identifier(order_col, label="column name")
            query = sql.SQL(
                "SELECT COALESCE("
                "  encode(sha256(convert_to(string_agg(row_hash, ',' ORDER BY sort_key), 'UTF8')), 'hex'),"
                "  encode(sha256(''::bytea), 'hex')"
                ") "
                "FROM ("
                "  SELECT t.{}::text AS sort_key,"
                "         encode(sha256(convert_to(to_jsonb(t)::text, 'UTF8')), 'hex') AS row_hash"
                "  FROM public.{} t"
                ") sub"
            ).format(sql.Identifier(order_col), sql.Identifier(t))
            cur.execute(query)
            row = cur.fetchone()
            digests[t] = str(row[0]) if row and row[0] is not None else ""
    return digests


def collect_sequence_states(conn: psycopg.Connection[Any]) -> dict[str, dict[str, Any]]:
    """Queries authoritative `(last_value, is_called, start_value)` for all public sequences.

    PostgreSQL `pg_sequences` does not expose `is_called` directly, so each sequence is queried
    individually to detect `setval(seq, N, false)` vs `(N, true)` drift.
    """
    seqs: dict[str, dict[str, Any]] = {}
    with conn.cursor() as cur:
        cur.execute(
            "SELECT sequencename, start_value "
            "FROM pg_sequences WHERE schemaname = 'public' ORDER BY sequencename"
        )
        seq_rows = cur.fetchall()
        for r in seq_rows:
            seq_name = str(r[0])
            start_val = int(r[1]) if r[1] is not None else 1
            validate_pg_identifier(seq_name, label="sequence name")
            cur.execute(
                sql.SQL("SELECT last_value, is_called FROM public.{}").format(
                    sql.Identifier(seq_name)
                )
            )
            state_row = cur.fetchone()
            if state_row is None:
                raise ValueError(f"Could not read state for sequence 'public.{seq_name}'.")
            last_val_raw, is_called_raw = state_row[0], state_row[1]
            is_called = bool(is_called_raw)
            seqs[seq_name] = {
                "last_value": int(last_val_raw) if (last_val_raw is not None and is_called) else (
                    int(last_val_raw) if last_val_raw is not None else None
                ),
                "is_called": is_called,
                "start_value": start_val,
            }
    return seqs


def _normalize_pg_constraint_def(definition: str) -> str:
    """Canonicalizes semantically identical PG `pg_dump`/`pg_restore` CHECK array cast formatting.

    On PostgreSQL 16, `pg_restore` re-emits `ARRAY['a'::character varying, ...]::text[]` as
    `ARRAY[('a'::character varying)::text, ...]`. Normalizing only this exact cast placement
    keeps semantic constraint-definition comparison strict without false positives on restore.
    """
    collapsed = re.sub(
        r"\(ARRAY\[(.*?)\]\)::text\[\]",
        lambda m: "ARRAY[" + ", ".join(
            f"({elem.strip()})::text" if not elem.strip().endswith("::text") else elem.strip()
            for elem in m.group(1).split(",")
        ) + "]",
        definition,
    )
    return re.sub(r"\s+", " ", collapsed).strip()


def _normalize_schema_section(section: str, items: Any) -> Any:
    if section != "constraints" or not isinstance(items, list):
        return items
    return [
        {**item, "definition": _normalize_pg_constraint_def(str(item.get("definition", "")))}
        if isinstance(item, dict)
        else item
        for item in items
    ]


def collect_schema_snapshot(conn: psycopg.Connection[Any]) -> dict[str, Any]:
    """Collects constraints, indexes, views, and Alembic revision state in public schema."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT c.conname, t.relname, c.contype, pg_get_constraintdef(c.oid) "
            "FROM pg_constraint c "
            "JOIN pg_class t ON c.conrelid = t.oid "
            "JOIN pg_namespace n ON t.relnamespace = n.oid "
            "WHERE n.nspname = 'public' "
            "ORDER BY t.relname, c.conname"
        )
        constraints = [
            {"name": str(r[0]), "table": str(r[1]), "type": str(r[2]), "definition": str(r[3])}
            for r in cur.fetchall()
        ]

        cur.execute(
            "SELECT tablename, indexname, indexdef "
            "FROM pg_indexes WHERE schemaname = 'public' "
            "ORDER BY tablename, indexname"
        )
        indexes = [
            {"table": str(r[0]), "name": str(r[1]), "definition": str(r[2])}
            for r in cur.fetchall()
        ]

        cur.execute(
            "SELECT table_name, view_definition "
            "FROM information_schema.views WHERE table_schema = 'public' "
            "ORDER BY table_name"
        )
        views = [
            {"name": str(r[0]), "definition": str(r[1] or "")}
            for r in cur.fetchall()
        ]

        cur.execute("SELECT version_num FROM public.alembic_version ORDER BY version_num")
        alembic_versions = [str(r[0]) for r in cur.fetchall()]

    return {
        "constraints": constraints,
        "indexes": indexes,
        "views": views,
        "alembic_versions": alembic_versions,
    }


def verify_database_parity(
    source_counts: dict[str, int],
    target_counts: dict[str, int],
    source_sequences: dict[str, dict[str, Any]],
    target_sequences: dict[str, dict[str, Any]],
    *,
    source_digests: dict[str, str] | None = None,
    target_digests: dict[str, str] | None = None,
    source_schema: dict[str, Any] | None = None,
    target_schema: dict[str, Any] | None = None,
) -> bool:
    """Verifies exact table sets, row counts, record digests, sequences, and schema parity."""
    if set(source_counts.keys()) != set(target_counts.keys()):
        missing_on_target = sorted(set(source_counts) - set(target_counts))
        extra_on_target = sorted(set(target_counts) - set(source_counts))
        raise ValueError(
            f"Table set mismatch: missing_on_target={missing_on_target}, extra_on_target={extra_on_target}."
        )

    for t in sorted(source_counts):
        if source_counts[t] != target_counts[t]:
            raise ValueError(
                f"Row count mismatch on table '{t}': source has {source_counts[t]}, target has {target_counts[t]}."
            )

    if source_digests is not None or target_digests is not None:
        if source_digests is None or target_digests is None:
            raise ValueError("Both source_digests and target_digests must be supplied together.")
        if set(source_digests.keys()) != set(target_digests.keys()):
            raise ValueError("Record-digest table set mismatch.")
        for t in sorted(source_digests):
            if source_digests[t] != target_digests[t]:
                raise ValueError(f"Record-level SHA-256 digest mismatch on table '{t}'.")

    if set(source_sequences.keys()) != set(target_sequences.keys()):
        missing_seqs = sorted(set(source_sequences) - set(target_sequences))
        extra_seqs = sorted(set(target_sequences) - set(source_sequences))
        raise ValueError(
            f"Sequence set mismatch: missing_on_target={missing_seqs}, extra_on_target={extra_seqs}."
        )

    for seq_name in sorted(source_sequences):
        s_data = source_sequences[seq_name]
        t_data = target_sequences[seq_name]
        if s_data.get("last_value") != t_data.get("last_value"):
            raise ValueError(
                f"Sequence state mismatch on sequence '{seq_name}': "
                f"source last_value is {s_data.get('last_value')}, target last_value is {t_data.get('last_value')}."
            )
        if s_data.get("is_called") != t_data.get("is_called"):
            raise ValueError(
                f"Sequence state mismatch on sequence '{seq_name}': "
                f"source is_called is {s_data.get('is_called')}, target is_called is {t_data.get('is_called')}."
            )
        if s_data.get("start_value") != t_data.get("start_value"):
            raise ValueError(
                f"Sequence state mismatch on sequence '{seq_name}': "
                f"source start_value is {s_data.get('start_value')}, target start_value is {t_data.get('start_value')}."
            )

    if source_schema is not None or target_schema is not None:
        if source_schema is None or target_schema is None:
            raise ValueError("Both source_schema and target_schema must be supplied together.")
        for section in ("constraints", "indexes", "views", "alembic_versions"):
            src_norm = _normalize_schema_section(section, source_schema.get(section))
            tgt_norm = _normalize_schema_section(section, target_schema.get(section))
            if src_norm != tgt_norm:
                raise ValueError(f"Schema parity mismatch in section '{section}'.")

    return True


def run_data_smoke_test(
    conn: psycopg.Connection[Any],
    *,
    correlation_id: str | None = None,
) -> None:
    """Executes operational read and `audit_logs` insert smoke test matching actual schema."""
    corr_id = (correlation_id or f"dr-smoke-{secrets.token_hex(8)}")[:64]
    details_json = json.dumps({"status": "verified", "drill": "backup_and_restore"})
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM public.users")
        cur.execute("SELECT count(*) FROM public.alembic_version")
        cur.execute(
            """
            INSERT INTO public.audit_logs (action, actor, correlation_id, details, timestamp)
            VALUES ('DISASTER_RECOVERY_SMOKE_TEST', 'zylar_drill_runner', %s, %s::jsonb, NOW())
            """,
            (corr_id, details_json),
        )
    conn.commit()


def _psycopg_connect_via_pgpass(
    *,
    host: str,
    port: int,
    database: str,
    username: str,
    pgpass_path: Path,
    autocommit: bool = False,
    connect_timeout: int = 10,
    statement_timeout_ms: int = 30000,
    lock_timeout_ms: int = 10000,
) -> psycopg.Connection[Any]:
    """Connects with psycopg using explicit `passfile`, bounded timeouts, and zero DSN password."""
    stmt_ms = max(1000, int(statement_timeout_ms))
    lock_ms = max(1000, int(lock_timeout_ms))
    return psycopg.connect(
        host=host,
        port=port,
        dbname=database,
        user=username,
        passfile=str(pgpass_path),
        connect_timeout=max(1, min(10, int(connect_timeout))),
        options=f"-c statement_timeout={stmt_ms} -c lock_timeout={lock_ms}",
        autocommit=autocommit,
    )


def run_drill(
    source_url: str,
    target_db: str | None = None,
    *,
    expected_container_id: str | None = None,
    expected_run_id: str | None = None,
    command_timeout_seconds: float = 120.0,
    dry_run: bool = False,
) -> bool:
    """Executes the database-local backup and restore verification drill safely."""
    if not math.isfinite(command_timeout_seconds) or command_timeout_seconds <= 0 or command_timeout_seconds > 3600:
        raise ValueError("command_timeout_seconds must be a finite number in (0, 3600].")

    parsed_src: URL = parse_and_validate_db_url(
        source_url,
        allow_sqlite=False,
        require_loopback=True,
    )
    source_db = str(parsed_src.database)
    host = str(parsed_src.host)
    port = int(parsed_src.port or 5432)
    username = str(parsed_src.username)
    password = parsed_src.password

    if target_db is None:
        target_db = f"zylar_restore_{secrets.token_hex(6)}"

    assert_restore_target_safety(source_db=source_db, target_db=target_db)

    masked_src = redact_db_url(source_url)
    logger.info("Initiating database-local disaster recovery verification drill.")
    logger.info("Source database: %s (DB: %s)", masked_src, source_db)
    logger.info("Target restore database: %s", target_db)
    logger.info(
        "Note: pg_dump is database-local and does NOT preserve cluster-global roles "
        "(provision roles separately via scripts/setup_postgres_roles.py)."
    )

    if dry_run:
        logger.info("[DRY RUN] Validated parameters and safety guards cleanly.")
        return True

    # Native Windows lacks POSIX 0o600/0o700 enforcement; fail closed for live runs.
    if os.name != "posix":
        raise RuntimeError(
            "Live backup/restore drill fails closed on non-POSIX platforms because POSIX "
            "0o600/0o700 permissions do not enforce NTFS ACLs. Execute inside Linux/POSIX."
        )

    if not password:
        raise ValueError("Safety violation: source PostgreSQL password is required.")

    # Require positive Docker ownership verification (DB name + loopback alone are insufficient).
    verify_owned_docker_container(
        expected_container_id or "",
        expected_run_id=expected_run_id or "",
        expected_host=host,
        expected_host_port=port,
    )

    pg_dump_cmd = shutil.which("pg_dump")
    pg_restore_cmd = shutil.which("pg_restore")
    if not pg_dump_cmd:
        raise RuntimeError("pg_dump executable not found in system PATH.")
    if not pg_restore_cmd:
        raise RuntimeError("pg_restore executable not found in system PATH.")

    secrets_to_redact = (password,)
    staging_dir: Path | None = None
    pgpass_path: Path | None = None
    dump_file: Path | None = None
    target_db_created = False
    primary_error: BaseException | None = None
    drill_succeeded = False
    stmt_timeout_ms = max(1000, min(int(command_timeout_seconds * 1000), 3_600_000))
    lock_timeout_ms = max(1000, min(stmt_timeout_ms, 30_000))

    try:
        # 1. Create restricted 0o700 staging dir, 0o600 PGPASSFILE, and 0o600 dump file
        staging_dir = Path(tempfile.mkdtemp(prefix="zylar-dr-"))
        os.chmod(staging_dir, 0o700)

        pgpass_path = staging_dir / "pgpass"
        write_pgpass_file(
            pgpass_path,
            [
                (host, port, source_db, username, password),
                (host, port, "postgres", username, password),
                (host, port, target_db, username, password),
            ],
        )

        child_env = build_allowlisted_child_env(
            extra={
                "PGPASSFILE": str(pgpass_path),
                "PGCONNECT_TIMEOUT": "10",
            }
        )

        # 2. Collect source database baseline in a single consistent REPEATABLE READ READ ONLY snapshot
        logger.info("Collecting source database baseline metrics and schema snapshot...")
        with _psycopg_connect_via_pgpass(
            host=host,
            port=port,
            database=source_db,
            username=username,
            pgpass_path=pgpass_path,
            statement_timeout_ms=stmt_timeout_ms,
            lock_timeout_ms=lock_timeout_ms,
        ) as src_conn:
            with src_conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cur.execute("SET LOCAL TimeZone = 'UTC'")
            source_counts = collect_table_counts(src_conn, CRITICAL_TABLES, require_all=True)
            source_digests = collect_table_digests(src_conn, CRITICAL_TABLES)
            source_sequences = collect_sequence_states(src_conn)
            source_schema = collect_schema_snapshot(src_conn)
            src_conn.commit()

        logger.info("Source table row counts: %s", source_counts)
        logger.info(
            "Source sequences: %d | Alembic revisions: %s",
            len(source_sequences),
            source_schema["alembic_versions"],
        )

        # 3. Stream `pg_dump -Fc` directly into a pre-created 0o600 file descriptor
        dump_file = staging_dir / f"zylar_dr_{secrets.token_hex(6)}.dump"
        dump_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        dump_fd = os.open(str(dump_file), dump_flags, 0o600)
        dump_args = [
            pg_dump_cmd,
            "-Fc",
            "-w",
            "-h",
            host,
            "-p",
            str(port),
            "-U",
            username,
            "-d",
            source_db,
        ]
        logger.info("Executing pg_dump custom-format archive...")
        with os.fdopen(dump_fd, "wb") as dump_fh:
            res = subprocess.run(
                dump_args,
                stdout=dump_fh,
                stderr=subprocess.PIPE,
                env=child_env,
                timeout=command_timeout_seconds,
                shell=False,
            )
        if res.returncode != 0:
            err_msg = redact_sensitive_text(
                res.stderr.decode("utf-8", errors="replace"),
                extra_secrets=secrets_to_redact,
            )
            logger.error("pg_dump failed (rc=%d): %s", res.returncode, err_msg)
            return False

        dump_sha256 = calculate_file_sha256(dump_file)
        dump_size_bytes = dump_file.stat().st_size
        logger.info(
            "Backup archive generated: %s (%d bytes, SHA-256: %s)",
            dump_file.name,
            dump_size_bytes,
            dump_sha256,
        )

        # 4. Refuse pre-existing target DB; create clean target database owned by this run
        with _psycopg_connect_via_pgpass(
            host=host,
            port=port,
            database="postgres",
            username=username,
            pgpass_path=pgpass_path,
            autocommit=True,
            statement_timeout_ms=stmt_timeout_ms,
            lock_timeout_ms=lock_timeout_ms,
        ) as admin_conn:
            with admin_conn.cursor() as cur:
                cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (target_db,))
                if cur.fetchone() is not None:
                    raise RuntimeError(
                        f"Safety violation: target database '{target_db}' already exists; refusing to overwrite."
                    )
                cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(target_db)))
                target_db_created = True
        logger.info("Created clean target restore database: %s", target_db)

        # 5. Restore with --exit-on-error and --single-transaction (zero credentials in argv)
        restore_args = [
            pg_restore_cmd,
            "-w",
            "--no-owner",
            "--exit-on-error",
            "--single-transaction",
            "-h",
            host,
            "-p",
            str(port),
            "-U",
            username,
            "-d",
            target_db,
            "--",
            str(dump_file),
        ]
        logger.info("Executing pg_restore into %s...", target_db)
        res_rest = subprocess.run(
            restore_args,
            capture_output=True,
            text=True,
            env=child_env,
            timeout=command_timeout_seconds,
            shell=False,
        )
        if res_rest.returncode != 0:
            err_msg = redact_sensitive_text(res_rest.stderr, extra_secrets=secrets_to_redact)
            logger.error("pg_restore failed (rc=%d): %s", res_rest.returncode, err_msg)
            return False

        # 6. Verify exact parity inside a consistent REPEATABLE READ READ ONLY snapshot
        with _psycopg_connect_via_pgpass(
            host=host,
            port=port,
            database=target_db,
            username=username,
            pgpass_path=pgpass_path,
            statement_timeout_ms=stmt_timeout_ms,
            lock_timeout_ms=lock_timeout_ms,
        ) as target_conn:
            with target_conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cur.execute("SET LOCAL TimeZone = 'UTC'")
            target_counts = collect_table_counts(target_conn, CRITICAL_TABLES, require_all=True)
            target_digests = collect_table_digests(target_conn, CRITICAL_TABLES)
            target_sequences = collect_sequence_states(target_conn)
            target_schema = collect_schema_snapshot(target_conn)
            target_conn.commit()
            logger.info("Target table row counts: %s", target_counts)
            verify_database_parity(
                source_counts,
                target_counts,
                source_sequences,
                target_sequences,
                source_digests=source_digests,
                target_digests=target_digests,
                source_schema=source_schema,
                target_schema=target_schema,
            )
            logger.info("Exact record-level, sequence, and schema parity verified.")
            run_data_smoke_test(target_conn)
            logger.info("Data smoke test succeeded.")

        drill_succeeded = True

    except BaseException as exc:
        primary_error = exc
        raise

    finally:
        cleanup_errors: list[str] = []
        # Clean up target DB ONLY if created by this run
        if target_db_created and pgpass_path is not None and pgpass_path.exists():
            try:
                with _psycopg_connect_via_pgpass(
                    host=host,
                    port=port,
                    database="postgres",
                    username=username,
                    pgpass_path=pgpass_path,
                    autocommit=True,
                    statement_timeout_ms=min(stmt_timeout_ms, 30_000),
                    lock_timeout_ms=lock_timeout_ms,
                ) as admin_conn:
                    with admin_conn.cursor() as cur:
                        cur.execute(
                            sql.SQL("DROP DATABASE IF EXISTS {} (FORCE)").format(
                                sql.Identifier(target_db)
                            )
                        )
                logger.info("Torn down verification target database %s.", target_db)
            except Exception as exc:
                msg = (
                    f"Failed to teardown verification database '{target_db}': "
                    f"{redact_sensitive_text(str(exc), extra_secrets=secrets_to_redact)}"
                )
                cleanup_errors.append(msg)
                logger.error("%s", msg)
        elif target_db_created:
            msg = f"Cannot teardown verification database '{target_db}': PGPASSFILE missing."
            cleanup_errors.append(msg)
            logger.error("%s", msg)

        # Always delete dump file, PGPASSFILE, and staging directory (fail if any remain!)
        for fpath in (dump_file, pgpass_path):
            if fpath is not None:
                try:
                    fpath.unlink(missing_ok=True)
                    if fpath.exists():
                        msg = f"Temporary drill file still present after unlink: '{fpath.name}'."
                        cleanup_errors.append(msg)
                        logger.error("%s", msg)
                except OSError as exc:
                    msg = f"Failed to remove temporary drill file '{fpath.name}': {type(exc).__name__}"
                    cleanup_errors.append(msg)
                    logger.error("%s", msg)
        if staging_dir is not None:
            try:
                staging_dir.rmdir()
                if staging_dir.exists():
                    msg = f"Temporary drill staging directory still present: '{staging_dir.name}'."
                    cleanup_errors.append(msg)
                    logger.error("%s", msg)
            except OSError as exc:
                msg = f"Failed to remove temporary drill staging directory '{staging_dir.name}': {type(exc).__name__}"
                cleanup_errors.append(msg)
                logger.error("%s", msg)

        # Preserve primary error when cleanup also fails; fail closed when body succeeded!
        if primary_error is None and drill_succeeded and cleanup_errors:
            raise RuntimeError(
                "Disaster recovery drill mandatory cleanup failed: " + "; ".join(cleanup_errors)
            )

    if drill_succeeded:
        logger.info("Disaster recovery verification drill completed successfully.")
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Zylar Database Backup & Recovery Drill")
    parser.add_argument(
        "--target-db",
        default=None,
        help="Unique disposable restore target DB name (must match zylar_restore_*). Defaults to random per-run name.",
    )
    parser.add_argument(
        "--expected-container-id",
        default=os.environ.get("ZYLAR_DRILL_CONTAINER_ID"),
        help="Docker container ID of the dedicated drill-owned ephemeral PostgreSQL 16 instance.",
    )
    parser.add_argument(
        "--expected-run-id",
        default=os.environ.get("ZYLAR_DRILL_RUN_ID"),
        help="Expected zylar.drill.run_id ownership label value on the ephemeral container.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=120.0,
        help="Bounded timeout in seconds for each pg_dump / pg_restore subprocess.",
    )
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    # Plaintext DB URLs are intentionally prohibited from CLI argv.
    source_url = os.environ.get("ZYLAR_DRILL_SOURCE_URL")
    if not source_url:
        if args.dry_run:
            source_url = "postgresql://zylar_drill:unused@127.0.0.1:5432/zylar_ephemeral_dryrun"
        else:
            logger.error("Missing required ZYLAR_DRILL_SOURCE_URL environment variable.")
            return 1

    try:
        success = run_drill(
            source_url=source_url,
            target_db=args.target_db,
            expected_container_id=args.expected_container_id,
            expected_run_id=args.expected_run_id,
            command_timeout_seconds=args.timeout_seconds,
            dry_run=args.dry_run,
        )
        return 0 if success else 1
    except Exception as exc:
        extra_secrets: tuple[str, ...] = ()
        try:
            from sqlalchemy.engine import make_url

            pw = make_url(source_url).password
            if pw:
                extra_secrets = (pw,)
        except Exception:
            pass
        logger.error(
            "Disaster recovery drill failed: %s: %s",
            type(exc).__name__,
            redact_sensitive_text(str(exc), extra_secrets=extra_secrets),
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
