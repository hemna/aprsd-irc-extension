"""add parsed sender, text, and kind to channel messages

Revision ID: c4a8f1d2e3b4
Revises: 9d1c4f2ab7e3
Create Date: 2026-12-09 03:40:00.000000

"""

import re
from collections.abc import Sequence
from typing import Union

import aprslib
import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c4a8f1d2e3b4"
down_revision: Union[str, None] = "9d1c4f2ab7e3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

INDEX_NAME = "ix_channel_messages_channel_id_id"


def _clean_text(text: str, channel_name: str) -> str:
    """Keep this migration's parser independent of future model changes."""
    text = text.split("\x00", 1)[0].rstrip("\u00c0").strip()
    text = re.sub(
        r"\{[A-Za-z0-9]{1,5}(?:}[A-Za-z0-9]{2})?\s*$",
        "",
        text,
    ).rstrip()
    parts = text.split(maxsplit=1)
    if channel_name and parts and parts[0].lower() == channel_name.lower():
        return parts[1] if len(parts) > 1 else ""
    return text


def _backfill_messages(bind) -> None:
    channel_names = dict(
        bind.execute(sa.text("SELECT id, name FROM channels")).all()
    )
    rows = bind.execute(
        sa.text(
            "SELECT id, channel_id, message FROM channel_messages "
            "WHERE from_call IS NULL AND text IS NULL AND kind IS NULL"
        )
    ).mappings()
    for row in rows:
        from_call = None
        text = None
        try:
            parsed = aprslib.parse(row["message"])
            from_call = parsed.get("from")
            if parsed.get("message_text") is not None:
                text = _clean_text(
                    parsed["message_text"],
                    channel_names.get(row["channel_id"], ""),
                )
        except Exception:
            pass
        bind.execute(
            sa.text(
                "UPDATE channel_messages "
                "SET from_call = :from_call, text = :text, kind = :kind "
                "WHERE id = :id"
            ),
            {
                "from_call": from_call,
                "text": text,
                "kind": "message",
                "id": row["id"],
            },
        )


def upgrade() -> None:
    bind = op.get_bind()
    columns = {
        column["name"]
        for column in sa.inspect(bind).get_columns("channel_messages")
    }
    if "from_call" not in columns:
        op.add_column(
            "channel_messages",
            sa.Column("from_call", sa.Text(), nullable=True),
        )
    if "text" not in columns:
        op.add_column(
            "channel_messages",
            sa.Column("text", sa.Text(), nullable=True),
        )
    if "kind" not in columns:
        op.add_column(
            "channel_messages",
            sa.Column("kind", sa.Text(), nullable=True),
        )

    _backfill_messages(bind)

    indexes = {
        index["name"]
        for index in sa.inspect(bind).get_indexes("channel_messages")
    }
    if INDEX_NAME not in indexes:
        op.create_index(
            INDEX_NAME,
            "channel_messages",
            ["channel_id", "id"],
            unique=False,
        )


def downgrade() -> None:
    op.drop_index(INDEX_NAME, table_name="channel_messages")
    op.drop_column("channel_messages", "kind")
    op.drop_column("channel_messages", "text")
    op.drop_column("channel_messages", "from_call")
