"""Centre de notifications et mode crise.

Revision ID: 017
Revises: 016
Create Date: 2026-12-02

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "017"
down_revision: Union[str, None] = "016"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "notifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("empreinte", sa.String(length=300), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("kind", sa.String(length=30), nullable=False),
        sa.Column("cible_role", sa.String(length=20), nullable=False, server_default="lecture"),
        sa.Column("cible_service", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("cible_compte", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("titre", sa.String(length=255), nullable=False),
        sa.Column("message", sa.Text(), nullable=False, server_default=""),
        sa.Column("lien", sa.String(length=255), nullable=False, server_default="/"),
        sa.UniqueConstraint("empreinte", name="uq_notifications_empreinte"),
    )
    op.create_index("ix_notifications_created", "notifications", ["created_at"])
    op.create_table(
        "lectures_notifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("notification_id", sa.Integer(), sa.ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("username", sa.String(length=80), nullable=False),
        sa.Column("read_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("notification_id", "username", name="uq_lecture_compte"),
    )
    op.create_table(
        "crises",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("reference", sa.String(length=160), nullable=False),
        sa.Column("titre", sa.String(length=255), nullable=False),
        sa.Column("cve", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("resume", sa.Text(), nullable=False, server_default=""),
        sa.Column("origine", sa.String(length=20), nullable=False, server_default="auto"),
        sa.Column("cles_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("opened_at", sa.DateTime(), nullable=False),
        sa.Column("closed_at", sa.DateTime(), nullable=True),
        sa.Column("closed_by", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("cloturee", sa.Integer(), nullable=False, server_default="0"),
        sa.UniqueConstraint("reference", name="uq_crises_reference"),
    )
    op.create_table(
        "preferences_courriel",
        sa.Column("username", sa.String(length=80), primary_key=True),
        sa.Column("email", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("immediat", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("synthese", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("rapport", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_table(
        "courriels_envoyes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("empreinte", sa.String(length=300), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False, server_default="immediat"),
        sa.Column("statut", sa.String(length=20), nullable=False, server_default="envoye"),
        sa.Column("sent_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("empreinte", name="uq_courriels_empreinte"),
    )


def downgrade() -> None:
    op.drop_table("courriels_envoyes")
    op.drop_table("preferences_courriel")
    op.drop_table("crises")
    op.drop_table("lectures_notifications")
    op.drop_table("notifications")
