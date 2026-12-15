"""add topic to channels

Revision ID: 3c9e7a1f5b2d
Revises: 9d1c4f2ab7e3
Create Date: 2026-12-15 21:00:00.000000

"""
from collections.abc import Sequence
from typing import Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '3c9e7a1f5b2d'
down_revision: Union[str, None] = '9d1c4f2ab7e3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('channels', sa.Column('topic', sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column('channels', 'topic')
