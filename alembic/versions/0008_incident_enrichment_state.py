"""Add minimal PostgreSQL-backed recoverable post-commit enrichment state to incidents (M10.6).

Expand-only migration: adds `enrichment_status`, `enrichment_attempts`,
`enrichment_next_retry_at`, `enrichment_owner`, `enrichment_lease_expires_at`,
and `enrichment_last_error` columns to `incidents` so advisory LLM enrichment runs
strictly after deterministic incident commit with zero external broker dependencies.

Revision ID: 0008_incident_enrichment_state
Revises: 0007_dlq_namespace_hardening
Create Date: 2026-12-24 11:30:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_incident_enrichment_state"
down_revision: str | None = "0007_dlq_namespace_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "incidents",
        sa.Column(
            "enrichment_status",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'PENDING'"),
        ),
    )
    op.add_column(
        "incidents",
        sa.Column(
            "enrichment_attempts",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column(
        "incidents",
        sa.Column("enrichment_next_retry_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("enrichment_owner", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("enrichment_lease_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("enrichment_last_error", sa.String(length=256), nullable=True),
    )
    op.create_check_constraint(
        "chk_incidents_enrichment_status",
        "incidents",
        "enrichment_status IN ('PENDING', 'IN_PROGRESS', 'COMPLETE', 'FAILED', 'SKIPPED')",
    )
    op.create_check_constraint(
        "chk_incidents_enrichment_attempts_nonneg",
        "incidents",
        "enrichment_attempts >= 0",
    )
    op.create_index(
        "ix_incidents_enrichment_pending",
        "incidents",
        ["enrichment_status", "enrichment_next_retry_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_incidents_enrichment_pending", table_name="incidents")
    op.drop_constraint("chk_incidents_enrichment_attempts_nonneg", "incidents", type_="check")
    op.drop_constraint("chk_incidents_enrichment_status", "incidents", type_="check")
    op.drop_column("incidents", "enrichment_last_error")
    op.drop_column("incidents", "enrichment_lease_expires_at")
    op.drop_column("incidents", "enrichment_owner")
    op.drop_column("incidents", "enrichment_next_retry_at")
    op.drop_column("incidents", "enrichment_attempts")
    op.drop_column("incidents", "enrichment_status")
