#!/usr/bin/env python3
"""Zylar PostgreSQL Role Provisioning & Least-Privilege Grant Runner.

Separates role/password provisioning from post-migration object ownership and
least-privilege grant enforcement:
  - Full mode (default): ensures roles exist, sets passwords safely via psycopg.sql,
    transfers ownership, revokes broad/default privileges, and grants table/column privileges.
  - --grants-only mode: applies ownership/revokes/table/column grants strictly after
    Alembic migrations without requiring role passwords (ideal for post-migration Compose job).

Note: Administrator user provisioning is owned solely by scripts/bootstrap_admin.py
(advisory-locked, idempotent, canonical lowercase). This script does not insert users.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.setup_roles")

SQL_FILE_PATH = Path(__file__).parent / "sql" / "00_init_roles.sql"
VALID_ENVIRONMENTS = {"development", "test", "testing", "staging", "production"}
MIN_PASSWORD_LENGTH_PRODUCTION = 16
DISALLOWED_PASSWORD_PLACEHOLDERS = {
    "dev_migration_pass_123",
    "dev_app_pass_123",
    "dev_read_pass_123",
    "change-me",
    "changeme",
    "password",
    "admin",
    "postgres",
    "root",
    "secret",
    "12345678",
}

APP_RW_TABLES: tuple[str, ...] = (
    "incidents",
    "ip_history",
    "user_history",
    "risk_history",
    "ingestion_checkpoints",
    "dead_letter_events",
    "worker_instances",
    "report_artifacts",
)

READ_TABLES: tuple[str, ...] = (
    "incidents",
    "incident_event_refs",
    "ip_history",
    "user_history",
    "risk_history",
    "audit_logs",
    "ingestion_checkpoints",
    "dead_letter_events",
    "worker_instances",
    "report_artifacts",
)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Idempotently provision Zylar database roles and least-privilege grants."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate parameters and template without executing against PostgreSQL.",
    )
    parser.add_argument(
        "--grants-only",
        action="store_true",
        help="Apply ownership, revokes, and table/column grants without altering role passwords.",
    )
    return parser.parse_args()


def mask_db_url(url: str) -> str:
    """Masks credentials in a database URL for safe logging."""
    try:
        parsed = urllib.parse.urlsplit(url)
        netloc = parsed.netloc
        if "@" in netloc:
            creds, hostport = netloc.split("@", 1)
            user = creds.split(":", 1)[0]
            masked_netloc = f"{user}:***@{hostport}"
        else:
            masked_netloc = netloc
        return urllib.parse.urlunsplit(
            (parsed.scheme, masked_netloc, parsed.path, parsed.query, parsed.fragment)
        )
    except Exception:
        return "[redacted-url]"


def get_required_credentials() -> tuple[str, str, str, str]:
    raw_env = os.environ.get("ZYLAR_ENVIRONMENT", "development").lower().strip()
    if raw_env not in VALID_ENVIRONMENTS:
        logger.error("Invalid ZYLAR_ENVIRONMENT: '%s'.", raw_env)
        sys.exit(1)

    admin_url = os.environ.get("ZYLAR_ADMIN_DATABASE_URL") or os.environ.get("ZYLAR_DATABASE_URL")
    if not admin_url:
        logger.error(
            "Missing admin connection string. Set ZYLAR_ADMIN_DATABASE_URL or ZYLAR_DATABASE_URL."
        )
        sys.exit(1)

    is_dev = raw_env in {"development", "test", "testing"}
    mig_pwd = os.environ.get("ZYLAR_MIGRATION_DB_PASSWORD") or (
        "dev_migration_pass_123" if is_dev else None
    )
    app_pwd = os.environ.get("ZYLAR_APP_DB_PASSWORD") or (
        "dev_app_pass_123" if is_dev else None
    )
    read_pwd = os.environ.get("ZYLAR_READ_DB_PASSWORD") or (
        "dev_read_pass_123" if is_dev else None
    )

    if raw_env in {"production", "staging"}:
        missing = [
            name
            for name, val in (
                ("ZYLAR_MIGRATION_DB_PASSWORD", mig_pwd),
                ("ZYLAR_APP_DB_PASSWORD", app_pwd),
                ("ZYLAR_READ_DB_PASSWORD", read_pwd),
            )
            if not val
        ]
        if missing:
            logger.error(
                "In %s environment, all role passwords must be explicitly set. Missing: %s",
                raw_env,
                ", ".join(missing),
            )
            sys.exit(1)

        assert mig_pwd is not None and app_pwd is not None and read_pwd is not None

        for name, val in (
            ("ZYLAR_MIGRATION_DB_PASSWORD", mig_pwd),
            ("ZYLAR_APP_DB_PASSWORD", app_pwd),
            ("ZYLAR_READ_DB_PASSWORD", read_pwd),
        ):
            if val in DISALLOWED_PASSWORD_PLACEHOLDERS:
                logger.error("In %s environment, %s cannot be a placeholder value.", raw_env, name)
                sys.exit(1)
            if len(val) < MIN_PASSWORD_LENGTH_PRODUCTION:
                logger.error(
                    "In %s environment, %s must be at least %d characters.",
                    raw_env,
                    name,
                    MIN_PASSWORD_LENGTH_PRODUCTION,
                )
                sys.exit(1)

        if len({mig_pwd, app_pwd, read_pwd}) != 3:
            logger.error(
                "In %s environment, zylar_migration, zylar_app, and zylar_read must use distinct passwords.",
                raw_env,
            )
            sys.exit(1)

    assert mig_pwd is not None and app_pwd is not None and read_pwd is not None
    return admin_url, mig_pwd, app_pwd, read_pwd


def sanitize_sql_string_literal(val: str) -> str:
    """Escapes single quotes (retained for legacy helper compatibility; runtime uses psycopg.sql)."""
    return val.replace("'", "''")


def prepare_sql_script(sql_template: str, mig_pwd: str, app_pwd: str, read_pwd: str) -> str:
    """Legacy placeholder helper retained for unit-test compatibility."""
    escaped_mig = f"'{sanitize_sql_string_literal(mig_pwd)}'"
    escaped_app = f"'{sanitize_sql_string_literal(app_pwd)}'"
    escaped_read = f"'{sanitize_sql_string_literal(read_pwd)}'"
    script = sql_template.replace(":'migration_password'", escaped_mig)
    script = script.replace(":'app_password'", escaped_app)
    script = script.replace(":'read_password'", escaped_read)
    return script


def apply_roles_and_passwords(
    cur: psycopg.Cursor[Any], mig_pwd: str, app_pwd: str, read_pwd: str
) -> None:
    """Creates roles idempotently and sets passwords safely using psycopg.sql Identifier/Literal."""
    for role_name, pwd in (
        ("zylar_migration", mig_pwd),
        ("zylar_app", app_pwd),
        ("zylar_read", read_pwd),
    ):
        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,))
        if cur.fetchone() is None:
            cur.execute(
                sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {}").format(
                    sql.Identifier(role_name),
                    sql.Literal(pwd),
                )
            )
        else:
            cur.execute(
                sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(
                    sql.Identifier(role_name),
                    sql.Literal(pwd),
                )
            )


def apply_least_privilege_grants(cur: psycopg.Cursor[Any]) -> None:
    """Applies ownership transfer, privilege revokes, and table/column-level least-privilege grants."""
    cur.execute("SELECT current_database()")
    db_row = cur.fetchone()
    if not db_row or not db_row[0]:
        raise RuntimeError("Unable to determine current PostgreSQL database.")
    db_name = str(db_row[0])

    for role_name in ("zylar_migration", "zylar_app", "zylar_read"):
        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,))
        if cur.fetchone() is None:
            raise RuntimeError(
                f"Required PostgreSQL role '{role_name}' does not exist. Provision roles first."
            )
        cur.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(db_name), sql.Identifier(role_name)
            )
        )

    cur.execute("ALTER SCHEMA public OWNER TO zylar_migration")

    cur.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    for (tbl,) in cur.fetchall():
        cur.execute(
            sql.SQL("ALTER TABLE public.{} OWNER TO zylar_migration").format(sql.Identifier(tbl))
        )

    cur.execute(
        "SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema = 'public'"
    )
    for (seq,) in cur.fetchall():
        cur.execute(
            sql.SQL("ALTER SEQUENCE public.{} OWNER TO zylar_migration").format(sql.Identifier(seq))
        )

    cur.execute("SELECT table_name FROM information_schema.views WHERE table_schema = 'public'")
    for (view_name,) in cur.fetchall():
        cur.execute(
            sql.SQL("ALTER VIEW public.{} OWNER TO zylar_migration").format(
                sql.Identifier(view_name)
            )
        )

    cur.execute("SELECT matviewname FROM pg_matviews WHERE schemaname = 'public'")
    for (mv,) in cur.fetchall():
        cur.execute(
            sql.SQL("ALTER MATERIALIZED VIEW public.{} OWNER TO zylar_migration").format(
                sql.Identifier(mv)
            )
        )

    cur.execute(
        """
        SELECT p.proname, pg_get_function_identity_arguments(p.oid)
        FROM pg_proc p
        JOIN pg_namespace n ON p.pronamespace = n.oid
        WHERE n.nspname = 'public'
        """
    )
    for proname, args_sig in cur.fetchall():
        cur.execute(
            sql.SQL("ALTER ROUTINE public.{}({}) OWNER TO zylar_migration").format(
                sql.Identifier(proname), sql.SQL(args_sig)
            )
        )

    # Revoke broad/inherited grants and default privileges
    for stmt in (
        "REVOKE ALL ON SCHEMA public FROM PUBLIC, zylar_app, zylar_read",
        "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, zylar_app, zylar_read",
        "REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, zylar_app, zylar_read",
        "REVOKE ALL ON ALL ROUTINES IN SCHEMA public FROM PUBLIC, zylar_app, zylar_read",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC, zylar_app, zylar_read",
        "REVOKE TRUNCATE ON ALL TABLES IN SCHEMA public FROM PUBLIC, zylar_app, zylar_read",
        "ALTER DEFAULT PRIVILEGES FOR ROLE zylar_migration IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC, zylar_app, zylar_read",
        "ALTER DEFAULT PRIVILEGES FOR ROLE zylar_migration IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC, zylar_app, zylar_read",
        "ALTER DEFAULT PRIVILEGES FOR ROLE zylar_migration IN SCHEMA public REVOKE ALL ON ROUTINES FROM PUBLIC, zylar_app, zylar_read",
    ):
        cur.execute(stmt)

    # Helper to test table existence
    def table_exists(name: str) -> bool:
        cur.execute(
            "SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = %s", (name,)
        )
        return cur.fetchone() is not None

    # zylar_app grants
    cur.execute("GRANT USAGE ON SCHEMA public TO zylar_app")
    if table_exists("audit_logs"):
        cur.execute("GRANT SELECT, INSERT ON TABLE public.audit_logs TO zylar_app")
    if table_exists("incident_event_refs"):
        cur.execute("GRANT SELECT, INSERT ON TABLE public.incident_event_refs TO zylar_app")
    for tbl in APP_RW_TABLES:
        if table_exists(tbl):
            cur.execute(
                sql.SQL("GRANT SELECT, INSERT, UPDATE ON TABLE public.{} TO zylar_app").format(
                    sql.Identifier(tbl)
                )
            )
    if table_exists("users"):
        cur.execute("GRANT SELECT ON TABLE public.users TO zylar_app")
        cur.execute(
            "GRANT INSERT (id, username, hashed_password, disabled, created_at, updated_at) "
            "ON TABLE public.users TO zylar_app"
        )
        cur.execute("GRANT UPDATE (disabled, updated_at) ON TABLE public.users TO zylar_app")

    cur.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO zylar_app")
    cur.execute(
        "ALTER DEFAULT PRIVILEGES FOR ROLE zylar_migration IN SCHEMA public "
        "GRANT USAGE ON SEQUENCES TO zylar_app"
    )

    # zylar_read grants
    cur.execute("GRANT USAGE ON SCHEMA public TO zylar_read")
    for tbl in READ_TABLES:
        if table_exists(tbl):
            cur.execute(
                sql.SQL("GRANT SELECT ON TABLE public.{} TO zylar_read").format(sql.Identifier(tbl))
            )
    if table_exists("users"):
        cur.execute(
            "CREATE OR REPLACE VIEW public.users_public_view AS "
            "SELECT id, username, role, disabled, created_at, updated_at FROM public.users"
        )
        cur.execute("ALTER VIEW public.users_public_view OWNER TO zylar_migration")
        cur.execute("GRANT SELECT ON TABLE public.users_public_view TO zylar_read")
        cur.execute("REVOKE ALL ON TABLE public.users FROM zylar_read")


def main() -> int:
    args = parse_arguments()
    raw_env = os.environ.get("ZYLAR_ENVIRONMENT", "development").lower().strip()
    if raw_env not in VALID_ENVIRONMENTS:
        logger.error("Invalid ZYLAR_ENVIRONMENT: '%s'.", raw_env)
        return 1

    if args.grants_only:
        admin_url = os.environ.get("ZYLAR_ADMIN_DATABASE_URL") or os.environ.get("ZYLAR_DATABASE_URL")
        if not admin_url:
            logger.error("Missing ZYLAR_ADMIN_DATABASE_URL or ZYLAR_DATABASE_URL.")
            return 1
        mig_pwd = app_pwd = read_pwd = ""
    else:
        admin_url, mig_pwd, app_pwd, read_pwd = get_required_credentials()

    masked_target = mask_db_url(admin_url)
    if args.dry_run:
        logger.info(
            "[DRY RUN] Mode active — validated configuration (env=%s, target=%s, grants_only=%s).",
            raw_env,
            masked_target,
            args.grants_only,
        )
        return 0

    conn_url = admin_url.replace("postgresql+psycopg://", "postgresql://")
    logger.info("Connecting to PostgreSQL target: %s (grants_only=%s)", masked_target, args.grants_only)
    try:
        with psycopg.connect(conn_url, autocommit=False) as conn:
            with conn.cursor() as cur:
                if not args.grants_only:
                    apply_roles_and_passwords(cur, mig_pwd, app_pwd, read_pwd)
                apply_least_privilege_grants(cur)
            conn.commit()
        logger.info("PostgreSQL role/grant setup completed successfully.")
        return 0
    except Exception as exc:
        # Redact exception message to avoid leaking URLs, passwords, or SQL literals
        logger.error("PostgreSQL role setup failed (%s).", type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
