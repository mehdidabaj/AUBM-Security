"""Confiance des correspondances, explication du classement et décisions sur les CVE.

Revision ID: 010
Revises: 009
Create Date: 2026-12-01

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "010"
down_revision: Union[str, None] = "009"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("software_mappings", sa.Column("confidence", sa.Integer(), nullable=False, server_default="100"))
    op.add_column("software_mappings", sa.Column("method", sa.String(length=40), nullable=False, server_default="alias"))
    op.add_column(
        "software_mappings",
        sa.Column("review_status", sa.String(length=20), nullable=False, server_default="valide"),
    )
    op.add_column(
        "software_mappings",
        sa.Column("original_name", sa.String(length=255), nullable=False, server_default=""),
    )
    op.add_column("computed_actions", sa.Column("explanation", sa.Text(), nullable=False, server_default=""))
    op.create_table(
        "alert_dispositions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("fingerprint", sa.String(length=220), nullable=False),
        sa.Column("product_slug", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("installed_version", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("cve_id", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="nouveau"),
        sa.Column("comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("technician", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("fingerprint", name="uq_alert_disposition"),
    )


def downgrade() -> None:
    op.drop_table("alert_dispositions")
    op.drop_column("computed_actions", "explanation")
    op.drop_column("software_mappings", "original_name")
    op.drop_column("software_mappings", "review_status")
    op.drop_column("software_mappings", "method")
    op.drop_column("software_mappings", "confidence")
