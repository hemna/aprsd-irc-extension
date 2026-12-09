"""add joined_at to channel_users and created to user_seen

Revision ID: 9d1c4f2ab7e3
Revises: 1baeea54eae3
Create Date: 2026-12-08 19:30:00.000000

"""
from collections.abc import Sequence
from typing import Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '9d1c4f2ab7e3'
down_revision: Union[str, None] = '1baeea54eae3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Nullable, then backfilled: SQLite refuses ADD COLUMN with a
    # non-constant default such as CURRENT_TIMESTAMP.
    op.add_column('channel_users', sa.Column('joined_at', sa.DateTime(), nullable=True))
    op.add_column('user_seen', sa.Column('created', sa.DateTime(), nullable=True))
    op.execute("UPDATE channel_users SET joined_at = CURRENT_TIMESTAMP WHERE joined_at IS NULL")
    op.execute("UPDATE user_seen SET created = CURRENT_TIMESTAMP WHERE created IS NULL")


def downgrade() -> None:
    op.drop_column('channel_users', 'joined_at')
    op.drop_column('user_seen', 'created')
