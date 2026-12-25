"""Create report_artifacts table for immutable report publication pointers (M10.7).

Supports independent per-format (`json`, `pdf`) availability (`PENDING`, `AVAILABLE`, `FAILED`),
monotonic `content_version`, digest-addressed immutable relative paths, SHA-256 integrity
verification, and atomic compare-and-swap publication preventing stale overwrites.

Revision ID: 0009_report_artifacts
Revises: 0008_incident_enrichment_state
Create Date: 2026-12-24 12:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_report_artifacts"
down_revision: str | None = "0008_incident_enrichment_state"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "report_artifacts",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("incident_id", sa.String(length=64), nullable=False),
        sa.Column("format", sa.String(length=16), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'PENDING'"),
        ),
        sa.Column(
            "current_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("artifact_relpath", sa.String(length=256), nullable=True),
        sa.Column("content_sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "artifact_schema_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint("incident_id", "format", name="uq_report_artifacts_incident_format"),
        sa.CheckConstraint("format IN ('json', 'pdf')", name="chk_report_artifacts_format"),
        sa.CheckConstraint(
            "status IN ('PENDING', 'AVAILABLE', 'FAILED')",
            name="chk_report_artifacts_status",
        ),
        sa.CheckConstraint("current_version >= 0", name="chk_report_artifacts_version_nonneg"),
        sa.CheckConstraint(
            "length(trim(incident_id)) > 0",
            name="chk_report_artifacts_incident_not_blank",
        ),
    )
    op.create_index("ix_report_artifacts_incident_id", "report_artifacts", ["incident_id"])
    op.create_index("ix_report_artifacts_status", "report_artifacts", ["status"])


def downgrade() -> None:
    op.drop_index("ix_report_artifacts_status", table_name="report_artifacts")
    op.drop_index("ix_report_artifacts_incident_id", table_name="report_artifacts")
    op.drop_table("report_artifacts")
