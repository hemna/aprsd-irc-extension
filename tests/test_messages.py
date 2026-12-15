"""Tests for parsed channel-message persistence and serializers (issue 25)."""

import datetime
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import aprslib
import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from aprsd.packets import factory

from aprsd_irc_extension.cmds.server import ChannelService
from aprsd_irc_extension.db import models
from aprsd_irc_extension.db import session as db_session

MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "aprsd_irc_extension"
    / "db"
    / "versions"
    / "c4a8f1d2e3b4_add_parsed_message_fields.py"
)


@pytest.fixture
def db(monkeypatch):
    engine = sa.create_engine("sqlite://")
    models.Base.metadata.create_all(engine)
    session = sa.orm.scoped_session(sa.orm.sessionmaker(bind=engine))
    monkeypatch.setattr(db_session, "get_session", lambda: session)
    yield session
    session.remove()


def make_packet(raw):
    return factory(aprslib.parse(raw))


def add_message(raw, channel_name="#lounge"):
    channel = models.Channel(name=channel_name)
    session = db_session.get_session()
    session.add(channel)
    session.commit()
    ChannelService.add_message(channel_name, make_packet(raw))
    return session.query(models.ChannelMessages).one()


def load_migration():
    assert MIGRATION_PATH.exists(), f"missing migration {MIGRATION_PATH.name}"
    spec = importlib.util.spec_from_file_location("message_migration", MIGRATION_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_add_message_persists_sender_clean_text_and_kind(db):
    row = add_message("K1SMP>APRS::IRC      :#Lounge hello world{123")

    assert row.from_call == "K1SMP"
    assert row.text == "hello world"
    assert row.kind == "message"
    assert row.message == "K1SMP>APRS::IRC      :#Lounge hello world{123"


def test_add_message_leaves_text_without_channel_prefix_for_implicit_message(db):
    row = add_message("K1SMP>APRS::IRC      :hello there")

    assert row.from_call == "K1SMP"
    assert row.text == "hello there"


def test_new_message_falls_back_to_packet_when_raw_does_not_parse(db):
    packet = SimpleNamespace(
        raw="not a packet",
        from_call="K1SMP",
        message_text="#Lounge hello from the packet",
    )

    row = models.ChannelMessages.new_message(packet, channel_name="#lounge")

    assert row.from_call == "K1SMP"
    assert row.text == "hello from the packet"
    assert row.message == "not a packet"


def test_channel_messages_to_json_uses_contract_shape(db):
    row = models.ChannelMessages(
        channel_id=1,
        message="raw",
        timestamp=datetime.datetime(2026, 12, 8, 14, 44, 10),
        from_call="K1SMP",
        text="Good morning from Maine!",
        kind="message",
    )
    db.add(row)
    db.commit()

    assert row.to_json() == {
        "id": row.id,
        "ts": "2026-12-08T14:44:10Z",
        "from": "K1SMP",
        "text": "Good morning from Maine!",
        "kind": "message",
    }


def test_channel_lookup_ignores_case_and_optional_hash(db):
    channel = models.Channel(name="#lounge")
    db.add(channel)
    db.commit()

    assert models.Channel.get_channel_by_name("lounge") is channel
    assert models.Channel.get_channel_by_name("#LOUNGE") is channel
    assert models.Channel.get_channel_by_name("missing") is None

    # create-channel can leave "#Lounge" next to "#lounge"; lookup must not raise
    db.add(models.Channel(name="#Lounge"))
    db.commit()

    assert models.Channel.get_channel_by_name("lounge").name.lower() == "#lounge"


def test_channel_id_and_id_are_indexed_together(db):
    indexes = sa.inspect(db.get_bind()).get_indexes("channel_messages")

    assert any(
        index["column_names"] == ["channel_id", "id"] for index in indexes
    )


def test_existing_rows_still_parse_through_packet_property(db):
    raw = "K1SMP>APRS::IRC      :#lounge hello{123"
    row = models.ChannelMessages(channel_id=1, message=raw)
    db.add(row)
    db.commit()

    assert row.packet.from_call == "K1SMP"
    assert row.packet.message_text == "#lounge hello"


def test_migration_backfills_old_rows_and_can_run_twice(db):
    migration = load_migration()
    engine = db.get_bind()
    metadata = sa.MetaData()
    channels = sa.Table(
        "channels",
        metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.Text, nullable=False),
    )
    messages = sa.Table(
        "channel_messages",
        metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("channel_id", sa.Integer, nullable=False),
        sa.Column("message", sa.Text, nullable=False),
        sa.Column("timestamp", sa.DateTime, nullable=False),
    )
    metadata.drop_all(engine)
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(channels.insert().values(id=1, name="#lounge"))
        conn.execute(
            messages.insert().values(
                id=1,
                channel_id=1,
                message="K1SMP>APRS::IRC      :#lounge old message{42",
                timestamp=datetime.datetime(2026, 12, 8, 14, 44, 10),
            )
        )

    with engine.connect() as conn:
        with Operations.context(MigrationContext.configure(conn)):
            migration.upgrade()
        with Operations.context(MigrationContext.configure(conn)):
            migration.upgrade()
        columns = {
            column["name"] for column in sa.inspect(conn).get_columns("channel_messages")
        }
        row = conn.execute(
            sa.text(
                "SELECT from_call, text, kind FROM channel_messages WHERE id = 1"
            )
        ).one()
        indexes = sa.inspect(conn).get_indexes("channel_messages")

    assert {"from_call", "text", "kind"}.issubset(columns)
    assert row == ("K1SMP", "old message", "message")
    assert any(
        index["column_names"] == ["channel_id", "id"] for index in indexes
    )
