"""Tests for channel topics (issue 32, E6)."""

import importlib.util
import pathlib
import queue

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from oslo_config import cfg

from aprsd_irc_extension.cmds import server
from aprsd_irc_extension.db import models
from aprsd_irc_extension.db import session as db_session

CONF = cfg.CONF


class FakePacket:
    def __init__(self, from_call, message_text):
        self.from_call = from_call
        self._message_text = message_text
        self.raw = message_text

    def get(self, name, default=None):
        if name == "message_text":
            return self._message_text
        return default


@pytest.fixture
def db(monkeypatch):
    engine = sa.create_engine("sqlite://")
    models.Base.metadata.create_all(engine)
    session = sa.orm.scoped_session(sa.orm.sessionmaker(bind=engine))
    monkeypatch.setattr(db_session, "get_session", lambda: session)
    yield session
    session.remove()


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(server.tx, "send", out.append)
    server.IRChannels._instance = None
    yield out
    server.IRChannels._instance = None


def add_member(session, channel_name, user):
    ch = models.Channel.find_by_name(session, channel_name)
    if not ch:
        ch = models.Channel(name=channel_name)
        session.add(ch)
        session.commit()
    session.add(models.ChannelUsers(user=user, channel=ch))
    session.commit()


def process(message, from_call="CALL1"):
    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket(from_call, message))


def test_member_sets_and_reads_topic(db, sent):
    add_member(db, "#lounge", "CALL1")

    process("/topic #lounge Morning net at 8am")
    process("/topic #lounge")

    assert models.Channel.find_by_name(db, "#lounge").topic == "Morning net at 8am"
    assert [p.message_text for p in sent] == ["#lounge topic: Morning net at 8am"]


def test_channel_without_topic_says_so(db, sent):
    add_member(db, "#lounge", "CALL1")

    process("/topic #lounge")

    assert [p.message_text for p in sent] == ["#lounge has no topic"]


def test_non_member_can_read_topic(db, sent):
    add_member(db, "#lounge", "CALL1")
    models.Channel.find_by_name(db, "#lounge").topic = "Morning net at 8am"
    db.commit()

    process("/topic #lounge", from_call="CALL2")

    assert [p.message_text for p in sent] == ["#lounge topic: Morning net at 8am"]


def test_non_member_cannot_set_topic(db, sent):
    add_member(db, "#lounge", "CALL1")
    ch = models.Channel.find_by_name(db, "#lounge")
    ch.topic = "Existing topic"
    db.commit()

    process("/topic #lounge New topic", from_call="CALL2")

    assert [p.message_text for p in sent] == ["CALL2 not in channel #lounge"]
    assert models.Channel.find_by_name(db, "#lounge").topic == "Existing topic"


def test_topic_persists_across_restart(db, sent):
    add_member(db, "#lounge", "CALL1")
    process("/topic #lounge Morning net at 8am")

    db.remove()
    server.IRChannels._instance = None
    sent.clear()
    process("/topic #lounge")

    assert [p.message_text for p in sent] == ["#lounge topic: Morning net at 8am"]


def test_channel_json_exposes_topic(db):
    add_member(db, "#lounge", "CALL1")
    ch = models.Channel.find_by_name(db, "#lounge")
    assert ch.to_json(include_messages=False)["topic"] is None

    ch.topic = "Morning net at 8am"
    db.commit()

    assert ch.to_json(include_messages=False)["topic"] == "Morning net at 8am"


def test_read_reply_stays_within_67_bytes_for_max_topic(db, sent):
    add_member(db, "#aaaaaaaaaaaa", "CALL1")
    topic = "x" * 40

    process(f"/topic #aaaaaaaaaaaa {topic}")
    process("/topic #aaaaaaaaaaaa")

    assert sent[-1].message_text == f"#aaaaaaaaaaaa topic: {topic}"
    assert len(sent[-1].message_text.encode()) <= 67


def test_read_reply_stays_within_67_bytes_for_legacy_multibyte_channel_name(db, sent):
    name = "#" + "é" * 12
    assert len(name.encode()) == 25
    add_member(db, name, "CALL1")
    models.Channel.find_by_name(db, name).topic = "x" * 40
    db.commit()

    process(f"/topic {name}")

    reply = sent[-1].message_text
    assert reply == f"{name} topic: {'x' * 34}"
    assert len(reply.encode()) <= 67


def test_not_found_reply_stays_within_67_bytes_for_long_unknown_channel_name(
    db,
    sent,
):
    process(f"/topic #{'a' * 55}")

    reply = sent[-1].message_text
    assert len(reply.encode()) <= 67


def test_non_member_reply_stays_within_67_bytes_for_legacy_multibyte_channel_name(
    db,
    sent,
):
    name = "#" + "\U0001f600" * 12
    assert len(name) == 13
    add_member(db, name, "CALL1")

    process(f"/topic {name} new topic", from_call="CALL2")

    reply = sent[-1].message_text
    assert len(reply.encode()) <= 67
    assert models.Channel.find_by_name(db, name).topic is None


def test_multibyte_channel_name_over_13_bytes_is_rejected(db, sent):
    name = "#" + "é" * 12

    process(f"/join {name}")

    assert [p.message_text for p in sent] == [
        "Channel name must be lowercase letters and digits only",
    ]
    assert models.Channel.find_by_name(db, name) is None
    assert name not in server.IRChannels().data


def test_multibyte_channel_name_reply_stays_within_67_bytes(db, sent):
    name = "#" + "é" * 6
    assert len(name.encode()) == 13
    add_member(db, name, "CALL1")
    topic = "x" * 40

    process(f"/topic {name} {topic}")
    process(f"/topic {name}")

    assert sent[-1].message_text == f"{name} topic: {topic}"
    assert len(sent[-1].message_text.encode()) <= 67


def test_topic_prefix_commands_do_not_dispatch_as_topic(db, sent):
    add_member(db, "#lounge", "CALL1")

    process("/topics #lounge hello", from_call="CALL2")
    process("/topical #lounge hello", from_call="CALL2")

    assert models.Channel.find_by_name(db, "#lounge").topic is None
    assert "#topics" not in server.IRChannels().data
    assert "#topical" not in server.IRChannels().data


def test_topic_prefix_command_does_not_create_channel(db, sent):
    process("/topical #lounge hello")

    assert models.Channel.find_by_name(db, "#lounge") is None
    assert "#lounge" not in server.IRChannels().data


def test_topic_over_40_bytes_is_rejected(db, sent):
    add_member(db, "#lounge", "CALL1")

    process("/topic #lounge " + "x" * 41)

    assert [p.message_text for p in sent] == ["Topic must be 40 bytes or less"]
    assert models.Channel.find_by_name(db, "#lounge").topic is None


def test_topic_requires_hash_and_creates_nothing(db, sent):
    add_member(db, "#lounge", "CALL1")

    process("/topic lounge Morning net")

    assert [p.message_text for p in sent] == ["Channel name must start with #"]
    assert "lounge" not in server.IRChannels().data
    assert models.Channel.find_by_name(db, "#lounge").topic is None


def test_unknown_channel_is_not_created(db, sent):
    process("/topic #typo Morning net")

    assert [p.message_text for p in sent] == ["Channel #typo not found"]
    assert models.Channel.find_by_name(db, "#typo") is None
    assert "#typo" not in server.IRChannels().data


def test_list_output_does_not_include_topic(db, sent):
    add_member(db, "#lounge", "CALL1")
    process("/topic #lounge Morning net at 8am")
    sent.clear()

    process("/list")

    assert [p.message_text for p in sent] == ["Channel #lounge Users(1)"]

    sent.clear()
    process("/list active")

    assert [p.message_text for p in sent] == ["1/1 lounge:1"]


def test_help_lists_topic_command(db, sent):
    process("/help")

    assert any("/topic #channel" in p.message_text for p in sent)


def test_migration_adds_nullable_topic_column():
    versions = pathlib.Path(server.__file__).resolve().parents[1] / "db" / "versions"
    script = ScriptDirectory(str(versions.parent))
    assert script.get_heads() == ["3c9e7a1f5b2d"]
    assert script.get_revision("3c9e7a1f5b2d").down_revision == "c4a8f1d2e3b4"

    path = versions / "3c9e7a1f5b2d_add_topic_to_channels.py"
    spec = importlib.util.spec_from_file_location("topic_migration", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    engine = sa.create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(sa.text("CREATE TABLE channels (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"))
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            migration.upgrade()
            migration.downgrade()
            migration.upgrade()
        columns = {c["name"]: c for c in sa.inspect(conn).get_columns("channels")}
    assert "topic" in columns
    assert columns["topic"]["nullable"] is True
