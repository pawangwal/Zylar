"""Reconcile legacy unnamespaced dead_letter_events.source_doc_id values (M10.4).

No-op on fresh databases or databases upgraded through amended `0006_dead_letter_doc_key`.
On databases already stamped at the original unamended `0006`, re-namespaces any row whose
`source_doc_id` lacks one of the disjoint typed prefixes (`es:`, `es_hash:`, `legacy-pk:`,
`payload_hash:`) into `legacy-pk:<id>` while preserving `event_id` verbatim and deleting zero rows.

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


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET source_doc_id = 'legacy-pk:' || id::text "
                "WHERE source_doc_id NOT LIKE 'es:%' "
                "  AND source_doc_id NOT LIKE 'es_hash:%' "
                "  AND source_doc_id NOT LIKE 'legacy-pk:%' "
                "  AND source_doc_id NOT LIKE 'payload_hash:%'"
            )
        )
    else:
        bind.execute(
            sa.text(
                "UPDATE dead_letter_events "
                "SET source_doc_id = 'legacy-pk:' || CAST(id AS TEXT) "
                "WHERE source_doc_id NOT LIKE 'es:%' "
                "  AND source_doc_id NOT LIKE 'es_hash:%' "
                "  AND source_doc_id NOT LIKE 'legacy-pk:%' "
                "  AND source_doc_id NOT LIKE 'payload_hash:%'"
            )
        )


def downgrade() -> None:
    # Intentionally irreversible without losing provenance separation: original unprefixed
    # values cannot be distinguished safely from live Elasticsearch document IDs.
    pass
