"""Tests for compact channel listings and /who rosters (issue 24)."""

import datetime
import queue
import re

import pytest
import sqlalchemy as sa

from aprsd_irc_extension.cmds import server
from aprsd_irc_extension.db import models
from aprsd_irc_extension.db import session as db_session

PAGING_RE = re.compile(r"(\d+)/(\d+) ((?:[a-z0-9]{1,12}:\d+ ?)+)")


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


def add_channel(session, name):
    channel = models.Channel(name=name)
    session.add(channel)
    session.commit()
    return channel


def add_member(session, channel_name, user):
    channel = models.Channel.find_by_name(session, channel_name)
    if not channel:
        channel = add_channel(session, channel_name)
    session.add(models.ChannelUsers(user=user, channel=channel))
    session.commit()
    return channel


def add_message(session, channel, timestamp):
    session.add(
        models.ChannelMessages(
            channel_id=channel.id,
            message="K1SMP>APRS::IRC      :#lounge hello",
            timestamp=timestamp,
        )
    )
    session.commit()


def send(text, from_call="N0CALL"):
    server.APRSDIRCProcessPacketThread(
        packet_queue=queue.Queue(),
    ).process_our_message_packet(FakePacket(from_call, text))


def compact_entries(lines):
    entries = {}
    total_pages = len(lines)
    for page_number, line in enumerate(lines, start=1):
        match = PAGING_RE.fullmatch(line)
        assert match, line
        assert int(match.group(1)) == page_number
        assert int(match.group(2)) == total_pages
        for entry in match.group(3).split():
            name, count = entry.split(":")
            entries[name] = int(count)
    return entries


def test_plain_list_keeps_legacy_output(db, sent):
    add_member(db, "#b", "CALL2")
    add_member(db, "#a", "CALL1")
    add_member(db, "#b", "CALL3")

    send("/list")

    assert [packet.message_text for packet in sent] == [
        "Channel #b Users(2)",
        "Channel #a Users(1)",
    ]


def test_compact_pages_cover_all_27_channels_within_budget(db, sent, monkeypatch):
    expected = {}
    for number in range(27):
        name = f"#c{number:02d}"
        count = number % 4
        add_channel(db, name)
        for user_number in range(count):
            add_member(db, name, f"U{number}X{user_number}")
        expected[name[1:]] = count

    sleeps = []
    monkeypatch.setattr(server.time, "sleep", sleeps.append)

    send("/list compact")

    lines = [packet.message_text for packet in sent]
    assert len(lines) <= 5
    assert compact_entries(lines) == expected
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)
    assert sleeps == [1] * (len(lines) - 1)


def test_short_compact_alias_uses_packed_format(db, sent):
    add_member(db, "#lounge", "CALL1")

    send("/ls c")

    assert [packet.message_text for packet in sent] == ["1/1 lounge:1"]


def test_list_active_includes_members_and_recent_messages_only(db, sent):
    add_member(db, "#member", "CALL1")
    recent = add_channel(db, "#recent")
    old = add_channel(db, "#old")
    add_channel(db, "#empty")
    add_message(db, recent, models.utcnow() - datetime.timedelta(days=6))
    add_message(db, old, models.utcnow() - datetime.timedelta(days=8))

    send("/list active")

    lines = [packet.message_text for packet in sent]
    assert compact_entries(lines) == {"member": 1, "recent": 0}
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)


def test_list_active_says_so_when_nothing_is_active(db, sent):
    add_channel(db, "#empty")

    send("/list active")

    assert [packet.message_text for packet in sent] == [
        "No channels active in the last 7 days",
    ]


def test_join_refuses_a_name_the_compact_list_cannot_show(db, sent):
    send("/join #café")

    assert [packet.message_text for packet in sent] == [
        "Channel name must be lowercase letters and digits only",
    ]
    assert models.Channel.get_all_channels() == []


def test_join_refuses_a_stored_legacy_channel_name(db, sent):
    add_member(db, "#café", "CALL1")

    send("/join #café")

    assert [packet.message_text for packet in sent] == [
        "Channel name must be lowercase letters and digits only",
    ]
    channel = models.Channel.find_by_name(db, "#café")
    assert [user.user for user in channel.users] == ["CALL1"]


def test_uppercase_channel_name_is_lowered_and_listed(db, sent):
    server.IRChannels().add_channel("#Lounge")

    send("/list compact")

    assert [packet.message_text for packet in sent] == ["1/1 lounge:0"]


def test_create_channel_refuses_a_name_outside_the_compact_grammar(db):
    with pytest.raises(ValueError):
        models.Channel.create_channel("#café")
    assert models.Channel.get_all_channels() == []

    assert models.Channel.create_channel("#Lounge").name == "#lounge"


def test_legacy_channel_name_is_not_dropped_from_compact_lists(db, sent):
    add_member(db, "#café", "CALL1")

    send("/list compact")
    lines = [packet.message_text for packet in sent]
    assert len(lines) == 1
    assert list(compact_entries(lines).values()) == [1]

    sent.clear()
    send("/list active")
    lines = [packet.message_text for packet in sent]
    assert len(lines) == 1
    assert list(compact_entries(lines).values()) == [1]


def test_compact_list_keeps_case_variant_channels_distinct(db, sent):
    add_member(db, "#Lounge", "CALL1")
    add_member(db, "#lounge", "CALL2")

    send("/list compact")

    lines = [packet.message_text for packet in sent]
    entries = compact_entries(lines)
    assert len(entries) == 2
    assert sorted(entries.values()) == [1, 1]
    assert "lounge" in entries
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)


def test_oversized_legacy_channel_name_stays_within_page_budget(db, sent):
    add_channel(db, "#good")
    add_member(db, "#" + "a" * 70, "CALL1")

    send("/list compact")

    lines = [packet.message_text for packet in sent]
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)
    entries = compact_entries(lines)
    assert len(entries) == 2
    assert entries["good"] == 0
    assert sorted(entries.values()) == [0, 1]


def test_oversized_legacy_channel_name_alone_does_not_crash(db, sent):
    add_member(db, "#" + "a" * 70, "CALL1")

    send("/list compact")

    lines = [packet.message_text for packet in sent]
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)
    assert list(compact_entries(lines).values()) == [1]


def test_paged_lines_rejects_an_oversized_entry_after_the_first():
    with pytest.raises(ValueError):
        server._paged_lines(
            ["a" * 30, "b" * 70],
            lambda page, total: f"{page}/{total} ",
        )


def test_who_legacy_channel_name_stays_within_page_budget(db, sent):
    add_member(db, "#" + "a" * 70, "CALL1")

    send("/who #" + "a" * 70)

    lines = [packet.message_text for packet in sent]
    assert lines
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)
    assert lines[0].endswith(": CALL1")


def test_who_is_public_and_case_insensitive(db, sent):
    expected = {"K1SMP", "N0SAM-7", "W2TST-9", "KC9DMO", "WB4BOR-2"}
    for callsign in expected:
        add_member(db, "#lounge", callsign)

    send("/who #LOUNGE")

    lines = [packet.message_text for packet in sent]
    assert len(lines) == 1
    assert lines[0].startswith("1/1 #lounge 5: ")
    assert set(lines[0].split(": ", 1)[1].split()) == expected
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)


def test_who_finds_a_stored_legacy_uppercase_channel(db, sent):
    add_member(db, "#CAFÉ", "CALL1")

    send("/who #CAFÉ")

    lines = [packet.message_text for packet in sent]
    assert len(lines) == 1
    assert lines[0].startswith("1/1 #l")
    assert lines[0].endswith(" 1: CALL1")


def test_who_handles_stored_case_variants_without_crashing(db, sent):
    add_member(db, "#Lounge", "CALL1")
    add_member(db, "#lounge", "CALL2")

    send("/who #Lounge")

    assert [packet.message_text for packet in sent] == [
        "1/1 #lounge 1: CALL1",
    ]

    sent.clear()
    send("/who #LOUNGE")

    lines = [packet.message_text for packet in sent]
    assert len(lines) == 1
    assert lines[0].startswith("1/1 #lounge 1: ")


def test_who_alias_returns_the_same_roster(db, sent):
    add_member(db, "#lounge", "K1SMP")

    send("/w #lounge")

    assert [packet.message_text for packet in sent] == [
        "1/1 #lounge 1: K1SMP",
    ]


def test_who_pages_repeat_the_channel_and_total_count(db, sent):
    expected = {f"W{number:08d}" for number in range(20)}
    for callsign in expected:
        add_member(db, "#lounge", callsign)

    send("/who #lounge")

    lines = [packet.message_text for packet in sent]
    assert len(lines) > 1
    seen = set()
    for page_number, line in enumerate(lines, start=1):
        match = re.fullmatch(
            rf"(\d+)/(\d+) #lounge {len(expected)}: ([A-Z0-9]+(?: [A-Z0-9]+)*)",
            line,
        )
        assert match, line
        assert int(match.group(1)) == page_number
        assert int(match.group(2)) == len(lines)
        seen.update(match.group(3).split())
        assert len(line.encode("utf-8")) <= 67
    assert seen == expected


def test_who_unknown_channel_does_not_create_it(db, sent):
    send("/who #missing")

    assert [packet.message_text for packet in sent] == [
        "Channel #missing not found",
    ]
    assert models.Channel.get_all_channels() == []


def test_who_without_a_channel_shows_usage(db, sent):
    send("/who")

    assert [packet.message_text for packet in sent] == [
        "Usage: /who #channel",
    ]


def test_new_server_commands_use_exact_first_token_matching(db):
    processor = server.APRSDIRCProcessPacketThread(packet_queue=queue.Queue())

    assert processor.is_server_command("/list compact") is True
    assert processor.is_server_command("/who #lounge") is True
    assert processor.is_server_command("/weather") is False
    assert processor.is_server_command("/whoever") is False


def test_help_lists_new_forms_within_67_bytes(db, sent):
    send("/help")

    lines = [packet.message_text for packet in sent]
    assert any("/list compact" in line for line in lines)
    assert any("/ls c" in line for line in lines)
    assert any("/list active" in line for line in lines)
    assert any("/who #channel" in line for line in lines)
    assert any("/w #channel" in line for line in lines)
    assert all(len(line.encode("utf-8")) <= 67 for line in lines)
