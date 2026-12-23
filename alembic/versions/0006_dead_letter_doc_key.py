"""Alembic forward migration scoping dead_letter_events uniqueness by document ID.

Addresses CodeRabbit Finding #19 (Phase 9 ingestion robustness):
  - Preserves original telemetry `event_id` (nullable, indexed) independently of
    Elasticsearch document identity.
  - Adds `source_doc_id` (String(256), NOT NULL) representing the authoritative
    document identity within a stream (ES `_id`, or deterministic `hash:<sha256>`
    fallback when `_id` is absent).
  - Replaces `uq_dead_letter_stream_event (stream_id, event_id)` with
    `uq_dead_letter_stream_doc (stream_id, source_doc_id)` so distinct malformed
    documents sharing raw `_source.event_id` no longer stall the ingestion batch.

Rollback policy:
  - This migration is **conditionally reversible**, not universally reversible.
  - `downgrade()` fails closed with `RuntimeError` if any `(stream_id, event_id)`
    duplicates exist, preventing silent data loss when restoring the legacy constraint.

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

    # 2. Deterministic backfill for existing rows preserving original event_id
    bind.execute(
        sa.text(
            "UPDATE dead_letter_events "
            "SET source_doc_id = COALESCE(NULLIF(trim(event_id), ''), 'hash:' || raw_event_hash) "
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

    # 4. Disambiguate any pre-existing (stream_id, source_doc_id) collisions deterministically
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
