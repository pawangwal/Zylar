"""Add minimal PostgreSQL-backed recoverable post-commit enrichment state to incidents (M10.6 / P10-EXIT-02/03).

Expand-only migration: adds `enrichment_status`, `enrichment_attempts`,
`enrichment_generation` (monotonically increasing claim fence token preventing ABA /
same-owner stale writeback), `enrichment_next_retry_at`, `enrichment_owner`,
`enrichment_lease_expires_at`, `enrichment_last_error`, and `report_content_version`
to `incidents` so advisory LLM enrichment runs strictly after deterministic incident commit
with zero external broker dependencies.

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
        sa.Column(
            "enrichment_generation",
            sa.BigInteger(),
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
    op.add_column(
        "incidents",
        sa.Column(
            "report_content_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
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
    op.create_check_constraint(
        "chk_incidents_enrichment_generation_nonneg",
        "incidents",
        "enrichment_generation >= 0",
    )
    op.create_check_constraint(
        "chk_incidents_report_content_version_pos",
        "incidents",
        "report_content_version >= 1",
    )
    op.create_index(
        "ix_incidents_enrichment_pending",
        "incidents",
        ["enrichment_status", "enrichment_next_retry_at"],
    )
    # Historical incidents existing prior to migration 0008 are intentionally marked
    # 'SKIPPED' so upgrading a populated database does NOT automatically re-enrich
    # all historical rows. New incidents created after upgrade use default 'PENDING'.
    op.execute(sa.text("UPDATE incidents SET enrichment_status = 'SKIPPED'"))


def downgrade() -> None:
    op.drop_index("ix_incidents_enrichment_pending", table_name="incidents")
    op.drop_constraint("chk_incidents_report_content_version_pos", "incidents", type_="check")
    op.drop_constraint("chk_incidents_enrichment_generation_nonneg", "incidents", type_="check")
    op.drop_constraint("chk_incidents_enrichment_attempts_nonneg", "incidents", type_="check")
    op.drop_constraint("chk_incidents_enrichment_status", "incidents", type_="check")
    op.drop_column("incidents", "report_content_version")
    op.drop_column("incidents", "enrichment_last_error")
    op.drop_column("incidents", "enrichment_lease_expires_at")
    op.drop_column("incidents", "enrichment_owner")
    op.drop_column("incidents", "enrichment_next_retry_at")
    op.drop_column("incidents", "enrichment_generation")
    op.drop_column("incidents", "enrichment_attempts")
    op.drop_column("incidents", "enrichment_status")
