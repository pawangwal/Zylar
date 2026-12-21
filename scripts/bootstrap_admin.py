#!/usr/bin/env python3
"""Zylar Authoritative Administrator Bootstrap Runner.

Idempotently provisions the initial administrative user in PostgreSQL using
administrative credentials (zylar_migration or postgres superuser).
Runs as a dedicated one-shot container/command strictly after Alembic migrations
and least-privilege role grant application.

Guarantees:
  1. Concurrency-safe via PostgreSQL transaction advisory lock (742109).
  2. Idempotent: safe to execute repeatedly across deployments without error or mutation.
  3. Canonical lowercase username normalization.
  4. Fail-closed secret validation in staging/production (no fallback dev credentials).
  5. Credential hygiene: Never logs plain passwords, hashes, or raw DB errors containing URLs.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import uuid

import bcrypt
import psycopg

from zylar.core.settings import KNOWN_PLACEHOLDER_PASSWORDS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zylar.bootstrap_admin")

ADVISORY_LOCK_ID = 742109
MIN_ADMIN_PASSWORD_LEN_PROD = 12
VALID_ENVIRONMENTS = {"development", "test", "testing", "staging", "production"}


def validate_bootstrap_config(
    environment: str,
    conn_url: str | None,
    admin_username: str | None,
    admin_password: str | None,
) -> tuple[str, str, str]:
    """Validates environment-specific bootstrap inputs and forbids defaults in staging/production."""
    env = (environment or "development").strip().lower()
    if env not in VALID_ENVIRONMENTS:
        raise ValueError(f"Invalid ZYLAR_ENVIRONMENT '{env}'.")

    is_restricted = env in {"staging", "production"}
    resolved_url = (conn_url or "").strip()
    if not resolved_url:
        if is_restricted:
            raise ValueError(
                f"In {env}, ZYLAR_ADMIN_DATABASE_URL or ZYLAR_DATABASE_URL must be explicitly set."
            )
        resolved_url = "postgresql://postgres:postgres_dev_password_123@127.0.0.1:5432/zylar_db"

    resolved_user = (admin_username or ("admin" if not is_restricted else "")).strip().lower()
    if not resolved_user:
        raise ValueError("Administrator username cannot be empty or whitespace.")

    resolved_pwd = (
        admin_password
        if admin_password is not None and admin_password != ""
        else ("" if is_restricted else "dev_admin_password_123")
    ).strip()
    if not resolved_pwd:
        raise ValueError(f"In {env}, ZYLAR_BOOTSTRAP_ADMIN_PASSWORD must be explicitly set.")

    if is_restricted:
        if resolved_pwd.lower() in KNOWN_PLACEHOLDER_PASSWORDS:
            raise ValueError(
                f"In {env}, ZYLAR_BOOTSTRAP_ADMIN_PASSWORD must not use a known placeholder value."
            )
        if len(resolved_pwd) < MIN_ADMIN_PASSWORD_LEN_PROD:
            raise ValueError(
                f"In {env}, ZYLAR_BOOTSTRAP_ADMIN_PASSWORD must be at least "
                f"{MIN_ADMIN_PASSWORD_LEN_PROD} characters long."
            )

    return resolved_url, resolved_user, resolved_pwd


def bootstrap_admin(
    conn_url: str,
    admin_username: str = "admin",
    admin_password: str = "change-admin-password-in-production",
    *,
    expected_user: str | None = None,
    require_non_superuser: bool = False,
) -> bool:
    """Idempotently provisions the initial administrator account in PostgreSQL.

    Returns True if newly created, False if already present.
    """
    clean_url = conn_url.replace("postgresql+psycopg://", "postgresql://")
    clean_username = admin_username.strip().lower()
    if not clean_username:
        raise ValueError("Administrator username cannot be empty or whitespace.")

    clean_password = admin_password.strip()
    if not clean_password:
        raise ValueError("Administrator password cannot be empty or whitespace.")

    with psycopg.connect(clean_url, autocommit=False) as conn:
        with conn.cursor() as cur:
            if expected_user is not None or require_non_superuser:
                cur.execute(
                    "SELECT current_user, r.rolsuper FROM pg_roles r WHERE r.rolname = current_user"
                )
                identity = cur.fetchone()
                if not identity:
                    raise PermissionError("Unable to verify effective PostgreSQL role identity.")
                effective_user, is_superuser = str(identity[0]), bool(identity[1])
                if expected_user is not None and effective_user != expected_user.strip():
                    raise PermissionError(
                        f"Bootstrap connected as '{effective_user}', expected '{expected_user.strip()}'."
                    )
                if require_non_superuser and is_superuser:
                    raise PermissionError(f"Bootstrap refused superuser role '{effective_user}'.")

            cur.execute(
                "SELECT 1 FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_name = 'users'"
            )
            if not cur.fetchone():
                raise RuntimeError(
                    "Cannot bootstrap administrator: 'public.users' table does not exist. "
                    "Run Alembic migrations ('alembic upgrade head') before bootstrap."
                )

            cur.execute("SELECT pg_advisory_xact_lock(%s)", (ADVISORY_LOCK_ID,))

            cur.execute(
                "SELECT id, role, disabled FROM public.users WHERE lower(username) = %s",
                (clean_username,),
            )
            existing = cur.fetchone()
            if existing:
                logger.info(
                    "Administrator account '%s' already exists (role=%s, disabled=%s); no-op.",
                    clean_username,
                    existing[1],
                    existing[2],
                )
                conn.rollback()
                return False

            salt = bcrypt.gensalt(rounds=12)
            hashed_pwd = bcrypt.hashpw(clean_password.encode("utf-8"), salt).decode("utf-8")
            admin_id = str(uuid.uuid4())

            cur.execute(
                """
                INSERT INTO public.users (id, username, hashed_password, role, disabled, created_at, updated_at)
                VALUES (%s, %s, %s, 'admin', false, NOW(), NOW())
                """,
                (admin_id, clean_username, hashed_pwd),
            )
            conn.commit()
            logger.info(
                "Bootstrapped initial administrator account '%s' (id=%s).",
                clean_username,
                admin_id,
            )
            return True


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently bootstrap initial Zylar administrator into PostgreSQL."
    )
    parser.add_argument(
        "--db-url",
        default=os.environ.get("ZYLAR_ADMIN_DATABASE_URL") or os.environ.get("ZYLAR_DATABASE_URL"),
        help="Administrative database connection URL (prefer env var over CLI arg)",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("ZYLAR_BOOTSTRAP_ADMIN_USERNAME"),
        help="Administrator username (normalized to lowercase)",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("ZYLAR_BOOTSTRAP_ADMIN_PASSWORD"),
        help="Administrator password (prefer env var/secret injection over CLI arg)",
    )
    parser.add_argument(
        "--expected-user",
        default=None,
        help="Fail closed unless effective PostgreSQL current_user matches this role.",
    )
    parser.add_argument(
        "--require-non-superuser",
        action="store_true",
        help="Fail closed if effective PostgreSQL role has rolsuper=true.",
    )
    args = parser.parse_args()

    try:
        raw_env = os.environ.get("ZYLAR_ENVIRONMENT", "development")
        db_url, username, password = validate_bootstrap_config(
            environment=raw_env,
            conn_url=args.db_url,
            admin_username=args.username,
            admin_password=args.password,
        )
        bootstrap_admin(
            conn_url=db_url,
            admin_username=username,
            admin_password=password,
            expected_user=args.expected_user,
            require_non_superuser=args.require_non_superuser,
        )
        return 0
    except Exception as exc:
        # Log exception type only to avoid leaking credentials or connection URLs
        logger.error("Administrator bootstrap failed (%s).", type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
