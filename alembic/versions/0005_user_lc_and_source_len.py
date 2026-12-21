"""Alembic forward-only migration for lowercase usernames and event_source length alignment.

Addresses Phase 9 Gate 1 findings:
  1. Adds chk_users_username_lowercase (previously present only in SQLAlchemy model drift).
     Runs a collision preflight and normalizes non-colliding mixed-case rows BEFORE applying
     the CHECK constraint so existing data is never silently dropped.
  2. Widens incident_event_refs.event_source from String(64) to String(128) to match
     src/zylar/domain/events.py (metadata-only expand on PostgreSQL 16).

Rollback policy:
  - Application rollback does not require downgrading this expand-only migration.
  - downgrade() fails closed if any incident_event_refs.event_source row exceeds 64 chars
    to prevent silent truncation / data loss.

Revision ID: 0005_user_lc_and_source_len
Revises: 0004_identity_and_heartbeats
Create Date: 2026-12-20 22:20:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_user_lc_and_source_len"
down_revision: str | None = "0004_identity_and_heartbeats"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()

    # 1. Preflight check: abort cleanly if mixed-case usernames collide when lowercased
    collisions = bind.execute(
        sa.text(
            "SELECT lower(username) AS norm_user, count(*) AS cnt "
            "FROM users GROUP BY lower(username) HAVING count(*) > 1"
        )
    ).fetchall()
    if collisions:
        raise RuntimeError(
            "Cannot apply chk_users_username_lowercase: "
            f"{len(collisions)} case-insensitive username collision(s) exist in 'users'. "
            "Resolve colliding rows explicitly before re-running this migration."
        )

    # 2. Normalize non-colliding mixed-case usernames to canonical lowercase
    bind.execute(
        sa.text("UPDATE users SET username = lower(username) WHERE username <> lower(username)")
    )

    # 3. Add DB CHECK constraint matching UserModel
    if bind.dialect.name == "postgresql":
        # Check idempotency in case constraint was manually pre-applied
        exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_constraint c "
                "JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'users' AND c.conname = 'chk_users_username_lowercase'"
            )
        ).fetchone()
        if exists is None:
            op.create_check_constraint(
                "chk_users_username_lowercase",
                "users",
                "username = lower(username)",
            )
        # Metadata-only expand on PostgreSQL 16
        op.alter_column(
            "incident_event_refs",
            "event_source",
            existing_type=sa.String(length=64),
            type_=sa.String(length=128),
            existing_nullable=False,
        )
    else:
        with op.batch_alter_table("users") as batch_op:
            batch_op.create_check_constraint(
                "chk_users_username_lowercase",
                "username = lower(username)",
            )
        with op.batch_alter_table("incident_event_refs") as batch_op:
            batch_op.alter_column(
                "event_source",
                existing_type=sa.String(length=64),
                type_=sa.String(length=128),
                existing_nullable=False,
            )


def downgrade() -> None:
    bind = op.get_bind()

    # Fail closed if shrinking would truncate post-migration data
    oversized = bind.execute(
        sa.text("SELECT count(*) FROM incident_event_refs WHERE length(event_source) > 64")
    ).scalar()
    if oversized and int(oversized) > 0:
        raise RuntimeError(
            f"Refusing downgrade: {oversized} row(s) in incident_event_refs.event_source "
            "exceed 64 characters. Use forward recovery instead of destructive shrink."
        )

    if bind.dialect.name == "postgresql":
        op.alter_column(
            "incident_event_refs",
            "event_source",
            existing_type=sa.String(length=128),
            type_=sa.String(length=64),
            existing_nullable=False,
        )
        op.drop_constraint("chk_users_username_lowercase", "users", type_="check")
    else:
        with op.batch_alter_table("incident_event_refs") as batch_op:
            batch_op.alter_column(
                "event_source",
                existing_type=sa.String(length=128),
                type_=sa.String(length=64),
                existing_nullable=False,
            )
        with op.batch_alter_table("users") as batch_op:
            batch_op.drop_constraint("chk_users_username_lowercase", type_="check")
