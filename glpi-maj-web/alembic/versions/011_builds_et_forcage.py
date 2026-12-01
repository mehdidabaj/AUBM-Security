"""Historique des builds MSRC et journal des remplacements forcés.

Revision ID: 011
Revises: 010
Create Date: 2026-12-01

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "011"
down_revision: Union[str, None] = "010"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "msrc_builds",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("branch", sa.String(length=40), nullable=False),
        sa.Column("version", sa.String(length=40), nullable=False),
        sa.Column("release_date", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("recorded_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("branch", "version", name="uq_msrc_build"),
    )
    op.create_table(
        "bulletin_forces",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source", sa.String(length=40), nullable=False),
        sa.Column("account", sa.String(length=120), nullable=False),
        sa.Column("forced_at", sa.DateTime(), nullable=False),
        sa.Column("count_before", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("count_after", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("bulletin_forces")
    op.drop_table("msrc_builds")
