"""Tests for channel relay formatting and length handling (issue 23)."""

import queue

import pytest
import sqlalchemy as sa

from aprsd_irc_extension.cmds import server
from aprsd_irc_extension.db import models
from aprsd_irc_extension.db import session as db_session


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


def relay(from_call, message_text):
    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket(from_call, message_text))


def test_relay_uses_canonical_channel_and_adds_sender_once(db, sent):
    add_member(db, "#lounge", "K1SMP")
    add_member(db, "#lounge", "N0SAM")

    relay("K1SMP", "#Lounge hi")

    assert [p.message_text for p in sent] == ["#lounge K1SMP hi"]


def test_relay_removes_only_the_channel_token(db, sent):
    add_member(db, "#lounge", "K1SMP")
    add_member(db, "#lounge", "N0SAM")

    relay("K1SMP", "#lounge see #lounge")

    assert [p.message_text for p in sent] == ["#lounge K1SMP see #lounge"]


def test_relay_splits_long_text_at_word_boundary_with_continuation_marker(db, sent):
    add_member(db, "#lounge", "WB4BOR-2")
    add_member(db, "#lounge", "N0SAM")
    text = "the quick brown fox jumps over the lazy dog near the river!"
    assert len(text.encode("utf-8")) == 59

    relay("WB4BOR-2", f"#lounge {text}")

    lines = [p.message_text for p in sent]
    assert lines == [
        "#lounge WB4BOR-2+ the quick brown fox jumps over the lazy dog near",
        "#lounge WB4BOR-2 the river!",
    ]
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)
    assert " ".join(line.split(" ", 2)[2] for line in lines) == text


def test_relay_uses_full_line_when_it_ends_on_a_word_boundary(db, sent):
    add_member(db, "#lounge", "WB4BOR-2")
    add_member(db, "#lounge", "N0SAM")
    text = "hello " + "a" * 43 + " bbbb"

    relay("WB4BOR-2", f"#lounge {text}")

    lines = [p.message_text for p in sent]
    assert lines == [
        "#lounge WB4BOR-2+ hello " + "a" * 43,
        "#lounge WB4BOR-2 bbbb",
    ]
    assert len(lines[0].encode("utf-8")) == 67


def test_relay_never_exceeds_67_bytes_for_67_byte_input(db, sent):
    add_member(db, "#lounge", "WB4BOR-2")
    add_member(db, "#lounge", "N0SAM")
    text = "x" * 67

    relay("WB4BOR-2", f"#lounge {text}")

    lines = [p.message_text for p in sent]
    assert [len(line.encode("utf-8")) for line in lines] == [67, 35]
    assert "".join(line.split(" ", 2)[2] for line in lines) == text


def test_relay_never_splits_multibyte_utf8_characters(db, sent):
    add_member(db, "#lounge", "WB4BOR-2")
    add_member(db, "#lounge", "N0SAM")
    text = "😀" * 16 + "abc"
    assert len(text.encode("utf-8")) == 67

    relay("WB4BOR-2", f"#lounge {text}")

    lines = [p.message_text for p in sent]
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)
    chunks = [line.split(" ", 2)[2] for line in lines]
    assert "".join(chunks) == text
    assert all("�" not in chunk for chunk in chunks)


def test_relay_strips_message_number_and_reserved_characters(db, sent):
    add_member(db, "#lounge", "K1SMP")
    add_member(db, "#lounge", "N0SAM")

    relay("K1SMP", "#lounge hello {123")
    relay("K1SMP", "#lounge a{b|c~d")

    assert [p.message_text for p in sent] == [
        "#lounge K1SMP hello",
        "#lounge K1SMP abcd",
    ]


def test_relay_does_not_echo_to_sender(db, sent):
    add_member(db, "#lounge", "K1SMP")
    add_member(db, "#lounge", "N0SAM")

    relay("K1SMP", "#lounge hello")

    assert [p.to_call for p in sent] == ["N0SAM"]


def test_relay_max_len_is_configurable(db, sent):
    from oslo_config import cfg

    conf = cfg.CONF
    conf.set_override("relay_max_len", 30, group="aprsd_irc_extension")
    try:
        add_member(db, "#lounge", "WB4BOR-2")
        add_member(db, "#lounge", "N0SAM")

        relay("WB4BOR-2", "#lounge one two three four five six")

        lines = [p.message_text for p in sent]
        assert len(lines) > 1
        assert all(len(line.encode("utf-8")) <= 30 for line in lines)
    finally:
        conf.clear_override("relay_max_len", group="aprsd_irc_extension")


def test_undersized_relay_max_len_does_not_abort_packet_processing(db, sent):
    from oslo_config import cfg

    conf = cfg.CONF
    conf.set_override("relay_max_len", 1, group="aprsd_irc_extension")
    try:
        add_member(db, "#lounge", "WB4BOR-2")
        add_member(db, "#lounge", "N0SAM")

        relay("WB4BOR-2", "#lounge hello")

        assert [(p.to_call, p.message_text) for p in sent] == [
            ("WB4BOR-2", "Relay failed: relay_max_len is too small"),
        ]
    finally:
        conf.clear_override("relay_max_len", group="aprsd_irc_extension")
