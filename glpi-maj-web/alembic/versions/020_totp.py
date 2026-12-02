"""Double authentification, codes de secours et inactivité de session.

Revision ID: 020
Revises: 019
Create Date: 2026-12-02

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "020"
down_revision: Union[str, None] = "019"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_secret", sa.String(length=64), nullable=False, server_default=""))
    op.add_column("users", sa.Column("totp_confirmed", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("users", sa.Column("totp_codes_vue", sa.Text(), nullable=False, server_default=""))
    op.add_column("sessions", sa.Column("pending", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("sessions", sa.Column("last_seen", sa.DateTime(), nullable=True))
    op.create_table(
        "backup_codes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("backup_codes")
    op.drop_column("sessions", "last_seen")
    op.drop_column("sessions", "pending")
    op.drop_column("users", "totp_codes_vue")
    op.drop_column("users", "totp_confirmed")
    op.drop_column("users", "totp_secret")
