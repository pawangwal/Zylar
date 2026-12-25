"""Reconcile legacy dead_letter_events identity provenance without prefix guessing (M10.4 / P10-EXIT-07).

Revisions within unreleased Phase 10:
- Eliminates SQL LIKE underscore wildcard matching (`es_hash:` / `payload_hash:`).
- Stops inferring provenance from untrusted/spoofable `source_doc_id` prefixes on historical rows.
- Adds explicit `id_provenance` and `legacy_source_doc_id` columns so every recoverable original
  `source_doc_id` and `event_id` value is preserved verbatim and ambiguity is recorded honestly.
- Any pre-existing row whose `source_doc_id` is NOT literally `'legacy-pk:' || id` (i.e. came
  from original unamended `0006` — even if its legacy `event_id` happened to start with `es:`,
  `es_hash:`, or `payload_hash:`) is copied verbatim into `legacy_source_doc_id`, rewritten to
  the unique disjoint key `'legacy-pk:' || id`, and marked `id_provenance = 'legacy_ambiguous'`.
- Rows already matching `'legacy-pk:' || id` (from amended `0006`) retain their key and are
  marked `id_provenance = 'legacy_pk'`. Zero rows are deleted and `event_id` is untouched.

Revision ID: 0007_dlq_namespace_hardening
Revises: 0006_dead_letter_doc_key
Create Date: 2026-12-24 11:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_dlq_namespace_hardening"
down_revision: str | None = "0006_dead_letter_doc_key"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _get_columns(bind: sa.Connection) -> set[str]:
    return {c["name"] for c in sa.inspect(bind).get_columns("dead_letter_events")}


def upgrade() -> None:
    bind = op.get_bind()
    cols = _get_columns(bind)

    if "id_provenance" not in cols:
        op.add_column(
            "dead_letter_events",
            sa.Column(
                "id_provenance",
                sa.String(length=32),
                nullable=False,
                server_default=sa.text("'legacy_pk'"),
            ),
        )
    if "legacy_source_doc_id" not in cols:
        op.add_column(
            "dead_letter_events",
            sa.Column("legacy_source_doc_id", sa.String(length=256), nullable=True),
        )

    # Exact string equality against amended 0006's deterministic `'legacy-pk:' || id` key.
    # No SQL LIKE wildcards and no prefix-based provenance guessing!
    # Temporarily drop `uq_dead_letter_stream_doc` around the rewrite so valid swapped keys
    # (e.g. id=1 'legacy-pk:2' and id=2 'legacy-pk:1') do not collide mid-UPDATE.
    if bind.dialect.name == "postgresql":
        uq_exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_constraint c "
                "JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'dead_letter_events' "
                "AND c.conname = 'uq_dead_letter_stream_doc'"
            )
        ).fetchone()
        if uq_exists is not None:
            op.drop_constraint("uq_dead_letter_stream_doc", "dead_letter_events", type_="unique")
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET legacy_source_doc_id = COALESCE(legacy_source_doc_id, source_doc_id), "
                "    source_doc_id = 'legacy-pk:' || id::text, "
                "    id_provenance = 'legacy_ambiguous' "
                "WHERE source_doc_id <> ('legacy-pk:' || id::text)"
            )
        )
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET id_provenance = 'legacy_pk' "
                "WHERE source_doc_id = ('legacy-pk:' || id::text) "
                "  AND id_provenance NOT IN ('legacy_pk', 'legacy_ambiguous')"
            )
        )
        if uq_exists is not None:
            op.create_unique_constraint(
                "uq_dead_letter_stream_doc",
                "dead_letter_events",
                ["stream_id", "source_doc_id"],
            )
        ck_exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_constraint c "
                "JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'dead_letter_events' "
                "AND c.conname = 'chk_dead_letter_id_provenance'"
            )
        ).fetchone()
        if ck_exists is None:
            op.create_check_constraint(
                "chk_dead_letter_id_provenance",
                "dead_letter_events",
                "id_provenance IN ('es_doc_id', 'es_doc_id_hash', 'payload_hash', 'legacy_pk', 'legacy_ambiguous')",
            )
    else:
        uq_names = {
            uq.get("name")
            for uq in sa.inspect(bind).get_unique_constraints("dead_letter_events")
        }
        has_uq_doc = "uq_dead_letter_stream_doc" in uq_names
        if has_uq_doc:
            with op.batch_alter_table("dead_letter_events") as batch_op:
                batch_op.drop_constraint("uq_dead_letter_stream_doc", type_="unique")
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET legacy_source_doc_id = COALESCE(legacy_source_doc_id, source_doc_id), "
                "    source_doc_id = 'legacy-pk:' || CAST(id AS TEXT), "
                "    id_provenance = 'legacy_ambiguous' "
                "WHERE source_doc_id <> ('legacy-pk:' || CAST(id AS TEXT))"
            )
        )
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET id_provenance = 'legacy_pk' "
                "WHERE source_doc_id = ('legacy-pk:' || CAST(id AS TEXT)) "
                "  AND id_provenance NOT IN ('legacy_pk', 'legacy_ambiguous')"
            )
        )
        with op.batch_alter_table("dead_letter_events") as batch_op:
            if has_uq_doc:
                batch_op.create_unique_constraint(
                    "uq_dead_letter_stream_doc",
                    ["stream_id", "source_doc_id"],
                )
            batch_op.create_check_constraint(
                "chk_dead_letter_id_provenance",
                "id_provenance IN ('es_doc_id', 'es_doc_id_hash', 'payload_hash', 'legacy_pk', 'legacy_ambiguous')",
            )


def downgrade() -> None:
    # Intentionally preserves separated `source_doc_id` keys: original unprefixed values
    # cannot be safely restored without losing collision isolation. Drops only the added
    # metadata columns if explicitly downgraded from an unreleased revision.
    bind = op.get_bind()
    cols = _get_columns(bind)
    if bind.dialect.name == "postgresql":
        ck_exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_constraint c "
                "JOIN pg_class t ON c.conrelid = t.oid "
                "WHERE t.relname = 'dead_letter_events' "
                "AND c.conname = 'chk_dead_letter_id_provenance'"
            )
        ).fetchone()
        if ck_exists is not None:
            op.drop_constraint("chk_dead_letter_id_provenance", "dead_letter_events", type_="check")
        if "legacy_source_doc_id" in cols:
            op.drop_column("dead_letter_events", "legacy_source_doc_id")
        if "id_provenance" in cols:
            op.drop_column("dead_letter_events", "id_provenance")
    else:
        with op.batch_alter_table("dead_letter_events") as batch_op:
            if "chk_dead_letter_id_provenance" in {
                ck.get("name")
                for ck in sa.inspect(bind).get_check_constraints("dead_letter_events")
            }:
                batch_op.drop_constraint("chk_dead_letter_id_provenance", type_="check")
            if "legacy_source_doc_id" in cols:
                batch_op.drop_column("legacy_source_doc_id")
            if "id_provenance" in cols:
                batch_op.drop_column("id_provenance")
