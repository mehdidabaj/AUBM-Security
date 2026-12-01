"""Date de mise à jour de l'inventaire, distincte de la modification GLPI.

Revision ID: 009
Revises: 008
Create Date: 2026-12-01

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "009"
down_revision: Union[str, None] = "008"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("computer_records", sa.Column("inventory_updated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("computer_records", "inventory_updated_at")
