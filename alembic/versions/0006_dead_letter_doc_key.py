"""Alembic forward migration scoping dead_letter_events uniqueness by document ID.

M10.4 CONTROLLED AMENDMENT GOVERNANCE NOTE:
  Original Phase 9 `0006_dead_letter_doc_key` (baseline `80853d6`) backfilled
  `COALESCE(NULLIF(trim(event_id), ''), 'hash:' || raw_event_hash)`, which:
    1. Collided with future live Elasticsearch documents whose `_id` equaled a legacy `event_id`.
    2. Raised `RuntimeError` on populated `0005` DBs containing duplicate NULL/whitespace/trimmed
       `event_id` rows sharing a `raw_event_hash` — rolling back inside Alembic's single DDL
       transaction (`alembic/env.py`) and trapping any forward-only `0007` migration.

  This controlled amendment preserves every legacy row and leaves original `event_id` values
  (including NULL, empty, and whitespace variants) completely untouched, backfilling every
  historical row into the guaranteed-unique, disjoint `'legacy-pk:' || id` namespace.
  Companion migration `0007_dlq_namespace_hardening` reconciles any database already stamped
  at the original unamended `0006`.

Rollback policy:
  - Conditionally reversible: `downgrade()` fails closed with `RuntimeError` if any
    `(stream_id, event_id)` duplicates exist, preventing silent data loss.

Revision ID: 0006_dead_letter_doc_key
Revises: 0005_user_lc_and_source_len
Create Date: 2026-12-23 12:30:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_dead_letter_doc_key"
down_revision: str | None = "0005_user_lc_and_source_len"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ensure_column_present(bind: sa.Connection) -> bool:
    inspector = sa.inspect(bind)
    cols = {c["name"] for c in inspector.get_columns("dead_letter_events")}
    return "source_doc_id" in cols


def upgrade() -> None:
    bind = op.get_bind()

    # 1. Add nullable source_doc_id column (expand phase)
    if not _ensure_column_present(bind):
        op.add_column(
            "dead_letter_events",
            sa.Column("source_doc_id", sa.String(length=256), nullable=True),
        )

    # 2. Collision-proof backfill into disjoint `legacy-pk:<id>` namespace.
    #    Preserves original `event_id` (NULL/whitespace/trimmed) completely verbatim.
    if bind.dialect.name == "postgresql":
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET source_doc_id = 'legacy-pk:' || id::text "
                "WHERE source_doc_id IS NULL OR length(trim(source_doc_id)) = 0"
            )
        )
    else:
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET source_doc_id = 'legacy-pk:' || CAST(id AS TEXT) "
                "WHERE source_doc_id IS NULL OR length(trim(source_doc_id)) = 0"
            )
        )

    # 3. Verify no blank identifiers remain
    blank_count = bind.execute(
        sa.text(
            "SELECT count(*) FROM dead_letter_events "
            "WHERE source_doc_id IS NULL OR length(trim(source_doc_id)) = 0"
        )
    ).scalar()
    if blank_count and int(blank_count) > 0:
        raise RuntimeError(
            f"Cannot enforce source_doc_id NOT NULL: {blank_count} blank row(s) remain in dead_letter_events."
        )

    # 4. Enforce no duplicate (stream_id, source_doc_id) groups before uniqueness constraint
    dupes = bind.execute(
        sa.text(
            "SELECT stream_id, source_doc_id, count(*) AS cnt "
            "FROM dead_letter_events "
            "GROUP BY stream_id, source_doc_id HAVING count(*) > 1"
        )
    ).fetchall()
    if dupes:
        raise RuntimeError(
            f"Cannot enforce uq_dead_letter_stream_doc: {len(dupes)} duplicate "
            "(stream_id, source_doc_id) group(s) exist in dead_letter_events."
        )

    # 5. Enforce NOT NULL, non-blank check constraint, and replace unique constraint
    if bind.dialect.name == "postgresql":
        op.alter_column(
            "dead_letter_events",
            "source_doc_id",
            existing_type=sa.String(length=256),
            nullable=False,
        )
        ck_exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_constraint c "
                "JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'dead_letter_events' "
                "AND c.conname = 'chk_dead_letter_source_doc_not_blank'"
            )
        ).fetchone()
        if ck_exists is None:
            op.create_check_constraint(
                "chk_dead_letter_source_doc_not_blank",
                "dead_letter_events",
                "length(trim(source_doc_id)) > 0",
            )
        uq_old_exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_constraint c "
                "JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'dead_letter_events' "
                "AND c.conname = 'uq_dead_letter_stream_event'"
            )
        ).fetchone()
        if uq_old_exists is not None:
            op.drop_constraint("uq_dead_letter_stream_event", "dead_letter_events", type_="unique")
        uq_new_exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_constraint c "
                "JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'dead_letter_events' "
                "AND c.conname = 'uq_dead_letter_stream_doc'"
            )
        ).fetchone()
        if uq_new_exists is None:
            op.create_unique_constraint(
                "uq_dead_letter_stream_doc",
                "dead_letter_events",
                ["stream_id", "source_doc_id"],
            )
    else:
        with op.batch_alter_table("dead_letter_events") as batch_op:
            batch_op.alter_column(
                "source_doc_id",
                existing_type=sa.String(length=256),
                nullable=False,
            )
            batch_op.create_check_constraint(
                "chk_dead_letter_source_doc_not_blank",
                "length(trim(source_doc_id)) > 0",
            )
            batch_op.drop_constraint("uq_dead_letter_stream_event", type_="unique")
            batch_op.create_unique_constraint(
                "uq_dead_letter_stream_doc",
                ["stream_id", "source_doc_id"],
            )


def downgrade() -> None:
    bind = op.get_bind()

    # Conditional data-integrity guard: fail closed if restoring legacy constraint would collide
    collisions = bind.execute(
        sa.text(
            "SELECT stream_id, event_id, count(*) AS cnt "
            "FROM dead_letter_events "
            "WHERE event_id IS NOT NULL "
            "GROUP BY stream_id, event_id HAVING count(*) > 1"
        )
    ).fetchall()
    if collisions:
        raise RuntimeError(
            f"Refusing downgrade: {len(collisions)} duplicate (stream_id, event_id) group(s) "
            "exist in dead_letter_events. Resolve duplicates explicitly before downgrading."
        )

    if bind.dialect.name == "postgresql":
        op.drop_constraint("uq_dead_letter_stream_doc", "dead_letter_events", type_="unique")
        op.create_unique_constraint(
            "uq_dead_letter_stream_event",
            "dead_letter_events",
            ["stream_id", "event_id"],
        )
        op.drop_constraint(
            "chk_dead_letter_source_doc_not_blank", "dead_letter_events", type_="check"
        )
        op.drop_column("dead_letter_events", "source_doc_id")
    else:
        with op.batch_alter_table("dead_letter_events") as batch_op:
            batch_op.drop_constraint("uq_dead_letter_stream_doc", type_="unique")
            batch_op.create_unique_constraint(
                "uq_dead_letter_stream_event",
                ["stream_id", "event_id"],
            )
            batch_op.drop_constraint("chk_dead_letter_source_doc_not_blank", type_="check")
            batch_op.drop_column("source_doc_id")
