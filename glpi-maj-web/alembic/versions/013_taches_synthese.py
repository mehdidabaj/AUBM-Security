"""File de tâches, synthèse du tableau de bord, battement et index.

Revision ID: 013
Revises: 012
Create Date: 2026-12-01

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "013"
down_revision: Union[str, None] = "012"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("check_runs", sa.Column("heartbeat_at", sa.DateTime(), nullable=True))
    op.create_index("ix_check_runs_status", "check_runs", ["status"])
    op.create_index("ix_computer_records_name", "computer_records", ["name"])
    op.create_index("ix_software_installs_name", "software_installs", ["name"])
    op.create_table(
        "taches",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("genre", sa.String(length=40), nullable=False),
        sa.Column("etat", sa.String(length=20), nullable=False, server_default="en_attente"),
        sa.Column("charge", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("acteur", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("message", sa.Text(), nullable=False, server_default=""),
        sa.Column("creee_at", sa.DateTime(), nullable=False),
        sa.Column("demarree_at", sa.DateTime(), nullable=True),
        sa.Column("battement_at", sa.DateTime(), nullable=True),
        sa.Column("terminee_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_taches_etat", "taches", ["etat", "id"])
    op.create_table(
        "syntheses",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("check_run_id", sa.Integer(), nullable=False),
        sa.Column("empreinte", sa.String(length=240), nullable=False, server_default=""),
        sa.Column("corps", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("calcule_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_syntheses_run", "syntheses", ["check_run_id"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_syntheses_run", table_name="syntheses")
    op.drop_table("syntheses")
    op.drop_index("ix_taches_etat", table_name="taches")
    op.drop_table("taches")
    op.drop_index("ix_software_installs_name", table_name="software_installs")
    op.drop_index("ix_computer_records_name", table_name="computer_records")
    op.drop_index("ix_check_runs_status", table_name="check_runs")
    op.drop_column("check_runs", "heartbeat_at")
