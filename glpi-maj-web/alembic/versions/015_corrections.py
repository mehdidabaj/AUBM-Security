"""Documents générés, pour signaler un plan devenu obsolète.

Revision ID: 015
Revises: 014
Create Date: 2026-12-01

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "015"
down_revision: Union[str, None] = "014"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "documents_generes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("cible", sa.String(length=200), nullable=False),
        sa.Column("genre", sa.String(length=20), nullable=False),
        sa.Column("run_id", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("empreinte", sa.Text(), nullable=False, server_default=""),
        sa.Column("generated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("cible", "genre", name="uq_documents_cible_genre"),
    )


def downgrade() -> None:
    op.drop_table("documents_generes")
