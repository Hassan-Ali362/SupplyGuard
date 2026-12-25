"""container scanning

Revision ID: e7a3c5d90b12
Revises: d4e8b2c61f07
Create Date: 2026-12-25 04:50:10.976215
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e7a3c5d90b12"
down_revision: str | None = "d4e8b2c61f07"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "container_findings",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("path", sa.String(length=1024), nullable=False),
        sa.Column("line", sa.Integer(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_container_findings_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_container_findings_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_container_findings")),
    )
    op.create_index(
        "ix_container_findings_scan", "container_findings", ["scan_id", "severity"], unique=False
    )
    _source_types("zip", "github", "image")


def _source_types(*values: str) -> None:
    op.drop_constraint(op.f("ck_repositories_sourcetype"), "repositories", type_="check")
    listed = ", ".join(f"'{v}'" for v in values)
    op.create_check_constraint(
        op.f("ck_repositories_sourcetype"), "repositories", f"source_type IN ({listed})"
    )


def downgrade() -> None:
    op.execute("DELETE FROM repositories WHERE source_type = 'image'")
    _source_types("zip", "github")
    op.drop_index("ix_container_findings_scan", table_name="container_findings")
    op.drop_table("container_findings")
