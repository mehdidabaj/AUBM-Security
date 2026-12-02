"""Échéance des exceptions et agrégats journaliers.

Revision ID: 019
Revises: 018
Create Date: 2026-12-02

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "019"
down_revision: Union[str, None] = "018"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("alert_dispositions", sa.Column("expires_at", sa.DateTime(), nullable=True))
    op.add_column(
        "alert_dispositions",
        sa.Column("responsable", sa.String(length=120), nullable=False, server_default=""),
    )
    op.add_column(
        "software_changes",
        sa.Column("severity", sa.String(length=20), nullable=False, server_default=""),
    )
    op.create_table(
        "indicateurs_jours",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("jour", sa.String(length=10), nullable=False),
        sa.Column("analyses", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("conformes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("conformite", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("couverture", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("age_moyen", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("retards", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("corrections", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("mttr_critique", sa.Integer(), nullable=True),
        sa.Column("mttr_important", sa.Integer(), nullable=True),
        sa.Column("mttr_faible", sa.Integer(), nullable=True),
        sa.UniqueConstraint("jour", name="uq_indicateurs_jour"),
    )


def downgrade() -> None:
    op.drop_table("indicateurs_jours")
    op.drop_column("software_changes", "severity")
    op.drop_column("alert_dispositions", "responsable")
    op.drop_column("alert_dispositions", "expires_at")
