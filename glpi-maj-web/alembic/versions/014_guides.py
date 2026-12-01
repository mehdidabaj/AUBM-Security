"""Guides modifiables et vérification d'un suivi après inventaire.

Revision ID: 014
Revises: 013
Create Date: 2026-12-01

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "014"
down_revision: Union[str, None] = "013"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("action_follow_ups", sa.Column("marque_run_id", sa.Integer(), nullable=True))
    op.create_table(
        "guides",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("methode", sa.String(length=40), nullable=False),
        sa.Column("logiciel", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("etapes", sa.Text(), nullable=False, server_default=""),
        sa.Column("commande", sa.Text(), nullable=False, server_default=""),
        sa.Column("redemarrage", sa.String(length=10), nullable=False, server_default="non"),
        sa.Column("duree", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("lien", sa.Text(), nullable=False, server_default=""),
        sa.Column("verification", sa.Text(), nullable=False, server_default=""),
        sa.Column("acteur", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("methode", "logiciel", name="uq_guides_methode_logiciel"),
    )


def downgrade() -> None:
    op.drop_table("guides")
    op.drop_column("action_follow_ups", "marque_run_id")
