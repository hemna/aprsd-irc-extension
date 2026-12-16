"""Tests for channel commands, keep-alive and purge behaviour (issue 22, GlitchTip APRSD-IRC-2B)."""

import datetime
import logging
import queue

import pytest
import sqlalchemy as sa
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
    """Collect packets the server would transmit."""
    out = []
    monkeypatch.setattr(server.tx, "send", out.append)
    server.IRChannels._instance = None
    yield out
    server.IRChannels._instance = None


@pytest.fixture
def implicit_channel_off():
    CONF.set_override("implicit_channel", False, group="aprsd_irc_extension")
    yield
    CONF.clear_override("implicit_channel", group="aprsd_irc_extension")


def hours_ago(hours):
    return models.utcnow() - datetime.timedelta(hours=hours)


def add_member(session, channel_name, user, joined_at=None):
    ch = models.Channel.find_by_name(session, channel_name)
    if not ch:
        ch = models.Channel(name=channel_name)
        session.add(ch)
        session.commit()
    membership = models.ChannelUsers(user=user, channel=ch)
    if joined_at:
        membership.joined_at = joined_at
    session.add(membership)
    session.commit()
    return membership


def seen(session, callsign, last=None, created=None):
    row = models.UserSeen(callsign=callsign, last=last, created=created)
    session.add(row)
    session.commit()
    return row


def test_delete_user_removes_row(db):
    seen(db, "CALL1")
    models.UserSeen.delete_user("CALL1")
    assert models.UserSeen.find_by_callsign("CALL1") is None


def test_stale_member_is_purged(db):
    add_member(db, "#a", "CALL1")
    seen(db, "CALL1", last=hours_ago(25))

    server.ChannelPurgeThread().purge_inactive()

    assert models.ChannelUsers.find_by_name("CALL1") == []


def test_recent_member_is_kept(db):
    add_member(db, "#a", "CALL1")
    seen(db, "CALL1", last=hours_ago(23))

    server.ChannelPurgeThread().purge_inactive()

    assert len(models.ChannelUsers.find_by_name("CALL1")) == 1


def test_ping_refreshes_last_seen_and_survives_purge(db):
    add_member(db, "#a", "CALL1")
    seen(db, "CALL1", last=hours_ago(23))
    models.UserSeen.update_seen("CALL1")

    last = models.UserSeen.find_by_callsign("CALL1").last
    assert models.utcnow() - last < datetime.timedelta(minutes=1)

    server.ChannelPurgeThread().purge_inactive()
    assert len(models.ChannelUsers.find_by_name("CALL1")) == 1


def test_member_without_seen_row_is_purged_after_max_age(db):
    add_member(db, "#a", "OLD", joined_at=hours_ago(25))
    add_member(db, "#a", "NEW", joined_at=hours_ago(1))

    server.ChannelPurgeThread().purge_inactive()

    assert models.ChannelUsers.find_by_name("OLD") == []
    assert len(models.ChannelUsers.find_by_name("NEW")) == 1


def test_new_member_gets_joined_at(db):
    membership = add_member(db, "#a", "CALL1")
    assert membership.joined_at is not None


def test_channel_json_exposes_joined_and_last_seen(db):
    add_member(db, "#a", "CALL1")
    add_member(db, "#a", "CALL2")
    seen(db, "CALL1", last=hours_ago(1))

    details = models.Channel.find_by_name(db, "#a").to_json(
        include_messages=False,
    )["user_details"]

    by_user = {d["user"]: d for d in details}
    assert by_user["CALL1"]["joined_at"]
    assert by_user["CALL1"]["last_seen"]
    assert by_user["CALL2"]["last_seen"] is None


def test_null_last_falls_back_to_created(db):
    add_member(db, "#a", "CALL1")
    seen(db, "CALL1", last=None, created=hours_ago(25))

    server.ChannelPurgeThread().purge_inactive()

    assert models.ChannelUsers.find_by_name("CALL1") == []


def test_plain_ping_replies_pong_and_never_relays(db, sent):
    add_member(db, "#a", "CALL1")
    add_member(db, "#a", "CALL2")

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "ping"))

    assert [p.message_text for p in sent] == ["Pong"]


def test_plain_ping_is_not_relayed_without_channels(db, sent):
    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "ping"))

    assert [p.message_text for p in sent] == ["Pong"]


def test_slash_ping_replies_pong(db, sent):
    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "/ping"))

    assert [p.message_text for p in sent] == ["Pong"]


def test_implicit_channel_disabled_refuses_bare_message(db, sent, implicit_channel_off, caplog):
    caplog.set_level(logging.INFO)
    add_member(db, "#a", "CALL1")
    add_member(db, "#a", "CALL2")

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "hello there"))

    assert [p.message_text for p in sent] == ["Channel name must start with #"]
    assert "Failed to get channel: Channel name must start with #" in info_messages(caplog)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_implicit_channel_enabled_relays_bare_message(db, sent):
    add_member(db, "#a", "CALL1")
    add_member(db, "#a", "CALL2")

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "hello there"))

    assert [p.message_text for p in sent] == ["#a CALL1 hello there"]


def test_me_includes_expiry_and_fits_67(db, sent):
    add_member(db, "#a", "CALL1")
    seen(db, "CALL1", last=hours_ago(1))

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "/me"))

    assert [p.message_text for p in sent] == [
        "You are in 1 channels: #a. Idle drop in 23h",
    ]
    assert len(sent[0].message_text) <= 67


def test_me_without_seen_row_omits_expiry(db, sent):
    add_member(db, "#a", "CALL1")

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "/me"))

    assert [p.message_text for p in sent] == ["You are in 1 channels: #a"]


def test_me_drops_expiry_when_it_would_exceed_67(db, sent):
    for name in ("#aaaaaaaaa", "#bbbbbbbbb", "#ccccccccc"):
        add_member(db, name, "CALL1")
    seen(db, "CALL1", last=hours_ago(1))

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "/me"))

    assert len(sent[0].message_text) <= 67
    assert "Idle drop" not in sent[0].message_text


def test_me_shortens_when_channel_names_do_not_fit(db, sent):
    for name in ("#aaaaaaaaaaaa", "#bbbbbbbbbbbb", "#cccccccccccc", "#dddddddddddd"):
        add_member(db, name, "CALL1")
    seen(db, "CALL1", last=hours_ago(1))

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "/me"))

    assert [p.message_text for p in sent] == [
        "You are in 4 channels. /me #chan",
    ]
    assert len(sent[0].message_text) <= 67


def info_messages(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]


def test_join_without_hash_joins_the_channel(db, sent, caplog):
    caplog.set_level(logging.INFO)

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("KQ4ZDQ", "/join lounge"))

    assert [p.message_text for p in sent] == [
        "Welcome to channel #lounge",
        "Use /leave #lounge to leave",
    ]
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_join_with_hash_still_joins_the_channel(db, sent, caplog):
    caplog.set_level(logging.INFO)

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("KQ4ZDQ", "/join #lounge"))

    assert [p.message_text for p in sent] == [
        "Welcome to channel #lounge",
        "Use /leave #lounge to leave",
    ]
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_leave_without_hash_is_refused_and_creates_nothing(db, sent, caplog):
    caplog.set_level(logging.INFO)
    add_member(db, "#lounge", "CALL1")

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "/leave lounge"))

    assert [p.message_text for p in sent] == ["Channel name must start with #"]
    assert not [c for c in server.IRChannels() if c == "lounge"]
    assert "CALL1" in [u.user for u in models.Channel.find_by_name(db, "#lounge").users]
    assert "Failed to add channel: Channel name must start with #" in info_messages(caplog)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_join_with_too_long_name_is_not_logged_as_error(db, sent, caplog):
    caplog.set_level(logging.INFO)

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("KQ4ZDQ", "/join #waytoolongname"))

    assert [p.message_text for p in sent] == [
        "Channel name must be 13 characters or less",
    ]
    assert "Failed to add channel: Channel name must be 13 characters or less" in info_messages(caplog)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_message_to_channel_user_has_not_joined_is_not_logged_as_error(db, sent, caplog):
    caplog.set_level(logging.INFO)
    add_member(db, "#a", "CALL2")

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "#a hello"))

    assert [p.message_text for p in sent] == [
        "CALL1 not in channel #a",
        "Send /join #a to join channel",
    ]
    assert "CALL1 not in channel #a" in info_messages(caplog)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_message_to_missing_channel_is_not_logged_as_error(db, sent, caplog):
    caplog.set_level(logging.INFO)

    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket("CALL1", "#nope hello"))

    assert [p.message_text for p in sent] == [
        "Channel #nope not found",
        "Use /join #nope to create it",
    ]
    assert "Channel #nope not found" in info_messages(caplog)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
