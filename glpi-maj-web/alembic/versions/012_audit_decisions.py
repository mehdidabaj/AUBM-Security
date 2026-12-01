"""Historique des décisions sur les failles et journal d'audit.

Revision ID: 012
Revises: 011
Create Date: 2026-12-01

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "012"
down_revision: Union[str, None] = "011"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "alert_decisions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("fingerprint", sa.String(length=220), nullable=False),
        sa.Column("product_slug", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("installed_version", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("cve_id", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("old_status", sa.String(length=20), nullable=False, server_default=""),
        sa.Column("new_status", sa.String(length=20), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("account", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("decided_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_alert_decisions_fingerprint", "alert_decisions", ["fingerprint"])
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("category", sa.String(length=40), nullable=False),
        sa.Column("account", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("happened_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_audit_events_category", "audit_events", ["category"])


def downgrade() -> None:
    op.drop_index("ix_audit_events_category", table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_index("ix_alert_decisions_fingerprint", table_name="alert_decisions")
    op.drop_table("alert_decisions")
