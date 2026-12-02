"""Criticité, score, échéances, assignations et campagnes.

Revision ID: 016
Revises: 015
Create Date: 2026-12-02

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "016"
down_revision: Union[str, None] = "015"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "portees",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("genre", sa.String(length=20), nullable=False),
        sa.Column("cle", sa.String(length=255), nullable=False),
        sa.Column("criticite", sa.String(length=20), nullable=False, server_default=""),
        sa.Column("exposition", sa.String(length=20), nullable=False, server_default=""),
        sa.Column("responsable", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("genre", "cle", name="uq_portees_genre_cle"),
    )
    op.create_table(
        "ouvertures",
        sa.Column("action_key", sa.String(length=200), primary_key=True),
        sa.Column("opened_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "assignations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("genre", sa.String(length=20), nullable=False),
        sa.Column("cle", sa.String(length=200), nullable=False),
        sa.Column("assignee", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("genre", "cle", name="uq_assignations_genre_cle"),
    )
    op.create_table(
        "campagnes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("titre", sa.String(length=255), nullable=False),
        sa.Column("origine", sa.String(length=20), nullable=False, server_default="manuelle"),
        sa.Column("reference", sa.String(length=160), nullable=False),
        sa.Column("responsable", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("date_cible", sa.DateTime(), nullable=True),
        sa.Column("cles_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("cloturee", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("reference", name="uq_campagnes_reference"),
    )
    op.create_table(
        "scores_postes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("check_run_id", sa.Integer(), nullable=False),
        sa.Column("glpi_id", sa.Integer(), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("priorite", sa.String(length=20), nullable=False, server_default="a_jour"),
        sa.Column("explication", sa.Text(), nullable=False, server_default=""),
        sa.UniqueConstraint("glpi_id", name="uq_scores_glpi"),
    )
    op.create_index("ix_scores_postes_run", "scores_postes", ["check_run_id"])
    op.create_table(
        "echeances",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("check_run_id", sa.Integer(), nullable=False),
        sa.Column("glpi_id", sa.Integer(), nullable=False),
        sa.Column("computer_name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("action_key", sa.String(length=200), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("opened_at", sa.DateTime(), nullable=False),
        sa.Column("delai_jours", sa.Integer(), nullable=False),
    )
    op.create_index("ix_echeances_run", "echeances", ["check_run_id"])


def downgrade() -> None:
    op.drop_table("echeances")
    op.drop_table("scores_postes")
    op.drop_table("campagnes")
    op.drop_table("assignations")
    op.drop_table("ouvertures")
    op.drop_table("portees")
