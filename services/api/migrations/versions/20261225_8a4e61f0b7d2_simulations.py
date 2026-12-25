"""simulations

Revision ID: 8a4e61f0b7d2
Revises: 5d0b7c21e9a4
Create Date: 2026-12-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "8a4e61f0b7d2"
down_revision: str | Sequence[str] | None = "5d0b7c21e9a4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "dependencies",
        sa.Column("first_party", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    # Earlier scans did not store this. Roots are certain; a local package is the project's
    # own if everything it declares was counted as a direct dependency.
    op.execute("UPDATE dependencies SET first_party = true WHERE is_root")
    op.execute(
        """
        UPDATE dependencies d SET first_party = true
        FROM (
            SELECT e.parent_id
            FROM dependency_edges e
            JOIN dependencies c ON c.id = e.child_id AND NOT c.is_local
            WHERE e.kind NOT IN ('indirect', 'indirect-dev')
            GROUP BY e.parent_id
            HAVING bool_and(c.is_direct)
        ) own
        WHERE d.id = own.parent_id AND d.is_local AND NOT d.is_root
        """
    )
    op.create_table(
        "simulations",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("changes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_simulations_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_simulations_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_simulations_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_simulations")),
    )
    op.create_index(op.f("ix_simulations_organization_id"), "simulations", ["organization_id"])
    op.create_index("ix_simulations_scan_created", "simulations", ["scan_id", "created_at"])


def downgrade() -> None:
    op.drop_table("simulations")
    op.drop_column("dependencies", "first_party")
