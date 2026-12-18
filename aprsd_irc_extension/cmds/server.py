import datetime
import hashlib
import logging
import os
import re
import signal
import sys
import threading
import time

import aprsd
import click
from aprsd import cli_helper, packets
from aprsd import threads as aprsd_threads
from aprsd.client.client import APRSDClient
from aprsd.packets import collector as packet_collector

#from aprsd.threads import log_monitor
from aprsd.packets import core
from aprsd.threads import keepalive, registry, tx
from aprsd.utils import singleton
from oslo_config import cfg

import aprsd_irc_extension
from aprsd_irc_extension import (
    cmds,
    conf,  # noqa
    utils,
)
from aprsd_irc_extension.channel import (
    channel_usage_message,
    no_channel_membership_message,
    normalize_channel_name,
)
from aprsd_irc_extension.db import models
from aprsd_irc_extension.db import session as db_session
from aprsd_irc_extension.statsstore import (
    AtomicStatsStoreThread,
    recover_statsstore,
)

CONF = cfg.CONF
LOG = logging.getLogger("APRSD")


SERVER_COMMANDS = {
    "/list": {"cmd": "list",
              "desc": "/list, /ls, /list compact, /ls c, /list active"},
    "/who": {"cmd": "who",
             "desc": "/who #channel or /w #channel - channel members"},
    "/ping": {"cmd": "ping",
              "desc": "/ping - ping the server"},
    "/me": {"cmd": "me",
            "desc": "/me - What channels am I in?"},
    "/help": {"cmd": "help",
              "desc": "/help - list all commands"},
}

SERVER_SHORT_COMMANDS = {
    "/ls": {"cmd": "list",
            "desc": "/list, /ls, /list compact, /ls c, /list active"},
    "/w": {"cmd": "who",
           "desc": "/who #channel or /w #channel - channel members"},
}

CHANNEL_COMMANDS =  {
    "/join": {"cmd": "join",
              "desc": "/join #channel or /j #channel - Join a channel"},
    "/leave": {"cmd": "leave",
               "desc": "/leave #channel or /l #channel - Leave a channel"},
    "/topic": {"cmd": "topic",
               "desc": "/topic #channel [text] - Show or set the channel topic"},
}

CHANNEL_SHORT_COMMANDS = {
    "/j": {"cmd": "join",
           "desc": "/join #channel or /j #channel - Join a channel"},
    "/l": {"cmd": "leave",
           "desc": "/leave #channel or /l #channel - Leave a channel"},
}

MAX_CHANNEL_NAME_SIZE = 13
TOPIC_MAX_BYTES = 40
MAX_MESSAGE_BYTES = 67


def bounded_message_text(text: str) -> str:
    while len(text.encode()) > MAX_MESSAGE_BYTES:
        text = text[:-1]
    return text


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _paged_lines(entries: list[str], prefix) -> list[str]:
    """Pack entries into 67-byte pages using a page/total prefix."""
    total = 1
    while True:
        pages = []
        current = ""
        for entry in entries:
            page_number = len(pages) + 1
            page_prefix = prefix(page_number, total)
            candidate = f"{current} {entry}" if current else entry
            if _utf8_len(page_prefix + candidate) <= 67:
                current = candidate
                continue
            if not current:
                raise ValueError("entry is too large for a 67-byte page")
            pages.append(current)
            current = entry
        pages.append(current)
        lines = [
            f"{prefix(number, total)}{body}".rstrip()
            for number, body in enumerate(pages, start=1)
        ]
        if len(pages) == total:
            if any(_utf8_len(line) > 67 for line in lines):
                raise ValueError("entry is too large for a 67-byte page")
            return lines
        total = len(pages)


COMPACT_NAME_RE = re.compile(r"^[a-z0-9]{1,12}$")


def _compact_bare_name(name: str) -> str:
    lowered = name.lower()
    return lowered[1:] if lowered.startswith("#") else lowered


def _compact_token(name: str, salt: int = 0) -> str:
    """Return a grammar-safe compact-list token for any stored channel name."""
    bare = _compact_bare_name(name)
    if salt == 0 and COMPACT_NAME_RE.fullmatch(bare):
        return bare
    seed = name.lower() if not salt else f"{name.lower()}:{salt}"
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:11]
    return f"l{digest}"


def _compact_entries(channels) -> list[str]:
    """Build the machine-parsable name:count entries for compact lists."""
    channels = list(channels)
    used = set()
    entries = []
    for channel in channels:
        salt = 0
        token = _compact_token(channel.name, salt)
        while token in used:
            salt += 1
            token = _compact_token(channel.name, salt)
        used.add(token)
        entries.append(f"{token}:{len(channel.users)}")
    return entries
def _sanitize_relay_text(text: str) -> str:
    """Remove APRS message numbers, reserved characters, and framing."""
    text = models.sanitize_message_text(text)
    text = re.sub(r"\{[A-Za-z0-9]{1,5}(?:}[A-Za-z0-9]{2})?\s*$", "", text)
    return re.sub(r"[{|~}]", "", text).strip()


def _split_utf8_at_word(text: str, max_bytes: int) -> tuple[str, str]:
    """Split text to at most max_bytes, preferring a word boundary."""
    if _utf8_len(text) <= max_bytes:
        return text, ""

    used = 0
    end = 0
    for index, char in enumerate(text):
        char_len = _utf8_len(char)
        if used + char_len > max_bytes:
            break
        used += char_len
        end = index + 1

    if end == 0:
        raise ValueError("relay_max_len is too small for one UTF-8 character")

    candidate = text[:end]
    if end < len(text) and text[end].isspace():
        # The line already ends exactly at a word boundary.
        return candidate, text[end:].lstrip()

    boundary = re.search(r"\s+\S*$", candidate)
    if boundary and boundary.start() > 0:
        return candidate[:boundary.start()], text[boundary.start():].lstrip()
    return candidate, text[end:]


def _relay_lines(channel_name: str, fromcall: str, text: str, max_len: int) -> list[str]:
    """Build relay lines, marking every line except the last with '+'."""
    base = f"{channel_name} {fromcall}"
    if not text:
        if _utf8_len(base) <= max_len:
            return [base]
        raise ValueError("relay_max_len is too small for the relay prefix")

    final_prefix = f"{base} "
    continuation_prefix = f"{base}+ "
    lines = []
    remaining = text
    while _utf8_len(final_prefix) + _utf8_len(remaining) > max_len:
        capacity = max_len - _utf8_len(continuation_prefix)
        chunk, remaining = _split_utf8_at_word(remaining, capacity)
        if not chunk:
            raise ValueError("relay_max_len is too small for the relay prefix")
        lines.append(f"{continuation_prefix}{chunk}")
    lines.append(f"{final_prefix}{remaining}")
    return lines


def signal_handler(sig, frame):
    click.echo("signal_handler: called")
    aprsd_threads.APRSDThreadList().stop_all()
    if "subprocess" not in str(frame):
        LOG.info(
            f"Ctrl+C, Sending all threads exit! Can take up to 10 seconds {datetime.datetime.now()}",
        )
        time.sleep(1.5)
        packets.PacketTrack().save()
        packets.WatchList().save()
        packets.SeenList().save()
        # signal.signal(signal.SIGTERM, sys.exit(0))
        # sys.exit(0)


class InvalidChannelNameError(Exception):
    pass


def _validated_channel_name(name: str) -> str:
    name = normalize_channel_name(name)
    if not name:
        raise InvalidChannelNameError(
            "Channel name must not be empty.")
    if not name.startswith("#"):
        raise InvalidChannelNameError(
            "Channel name must start with #")
    name = name.lower()
    if len(name) > MAX_CHANNEL_NAME_SIZE:
        raise InvalidChannelNameError(
            f"Channel name must be {MAX_CHANNEL_NAME_SIZE} characters or less")
    if not re.fullmatch(r"[a-z0-9]{1,12}", name[1:]):
        raise InvalidChannelNameError(
            "Channel name must be lowercase letters and digits only")
    return name


class ChannelService:
    """Class for handling channel related commands."""

    @staticmethod
    def join(channel: str, user: str) -> models.Channel:
        """User wants to join a channel."""
        LOG.info(f"{user} has joined {channel}")
        session = db_session.get_session()
        user_obj = models.ChannelUsers(user=user)
        ch = models.Channel.find_by_name(session, channel)
        users = ch.users
        found = False
        for u in users:
            if u.user == user:
                found = True
        LOG.warning(f"Users: {users}")
        if not found:
            ch.users.append(user_obj)
            ch.save(session)
            session.remove()
            pkt = packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=user,
                message_text=f"Welcome to channel {channel}",
            )
            tx.send(pkt)
        else:
            pkt = packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=user,
                message_text=f"Already in channel {channel}",
            )
            tx.send(pkt)
        time.sleep(1)
        tx.send(packets.MessagePacket(
            from_call=CONF.callsign,
            to_call=user,
            message_text=f"Use /leave {channel} to leave",
        ))
        return ch

    @staticmethod
    def leave(channel: str, user: str) -> None:
        """User wants to leave a channel."""
        LOG.info(f"{user} wants to leave channel {channel}")
        user_objs = models.ChannelUsers.find_by_name(user)
        if user_objs:
            for u in user_objs:
                if u.channel.name == channel:
                    LOG.info(repr(u.channel))
                    u.remove_from_channel()
                    pkt = packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=user,
                        message_text=f"Left channel {channel}",
                    )
                    tx.send(pkt)
        else:
            LOG.warning(f"{user} not in channel {channel}")
            pkt = packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=user,
                message_text=f"not in channel {channel}",
            )
            tx.send(pkt)

    @staticmethod
    def topic(channel: str, user: str, text: str = None) -> None:
        """Show or set a channel's topic."""
        session = db_session.get_session()
        try:
            ch = models.Channel.find_by_name(session, channel)
            if text is None:
                message_text = (
                    f"{channel} topic: {ch.topic}"
                    if ch.topic
                    else f"{channel} has no topic"
                )
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=user,
                    message_text=bounded_message_text(message_text),
                ))
                return
            if not any(u.user == user for u in ch.users):
                LOG.info(f"{user} not in channel {channel}")
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=user,
                    message_text=bounded_message_text(
                        f"{user} not in channel {channel}",
                    ),
                ))
                return
            if len(text.encode()) > TOPIC_MAX_BYTES:
                LOG.info(f"Topic for {channel} from {user} is too long")
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=user,
                    message_text=f"Topic must be {TOPIC_MAX_BYTES} bytes or less",
                ))
                return
            ch.topic = text
            ch.save(session)
        finally:
            session.remove()

    @staticmethod
    def add_message(channel: str, pkt: packets.MessagePacket) -> models.Channel:
        """Add a message to the channel."""
        LOG.info(f"Adding message to channel {channel}")
        session = db_session.get_session()
        ch = models.Channel.find_by_name(session, channel)
        ch.messages.append(models.ChannelMessages.new_message(pkt, channel_name=ch.name))
        ch.save(session)
        session.remove()
        return channel


class IRChannels:
    """List of IRC Channels."""
    _instance = None
    lock = threading.Lock()
    data: dict = {}
    db_session = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance.data = {}
            cls._instance._load()
        return cls._instance

    def __len__(self):
        return len(self.data)

    def __iter__(self):
        return iter(self.data)

    def _load(self):
        LOG.info("IRChannels: Loading channels from DB")
        session = db_session.get_session()
        channels = session.query(models.Channel).all()
        for ch in channels:
            LOG.info(f"IRChannels: Loading channel {ch}")
            users = []
            for user in ch.users:
                users.append(user.user)
            self.data[ch.name] = users

        LOG.info(f"IRChannels: Loaded {len(self.data)} channels from DB")
        session.remove()

    def get(self, id):
        with self.lock:
            return self.data[id]

    def _send_pages(self, user: str, lines: list[str]) -> None:
        """Send pages with the same one-second spacing as channel joins."""
        for index, line in enumerate(lines):
            if index:
                time.sleep(1)
            tx.send(packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=user,
                message_text=line,
            ))

    def list(self, packet) -> None:
        """Send a channel list, optionally packed for RF efficiency."""
        message = packet.get("message_text") or ""
        parts = message.split()
        mode = parts[1].lower() if len(parts) > 1 else None
        if mode not in ("compact", "c", "active"):
            channels = models.Channel.get_all_channels()
            user = packet.from_call
            for ch in channels:
                pkt = packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=user,
                    message_text=f"Channel {ch.name} Users({len(ch.users)})",
                )
                tx.send(pkt)
            return

        session = db_session.get_session()
        try:
            if mode == "active":
                cutoff = models.utcnow() - datetime.timedelta(days=7)
                channels = session.query(models.Channel).filter(
                    models.Channel.users.any()
                    | models.Channel.messages.any(
                        models.ChannelMessages.timestamp >= cutoff,
                    ),
                ).all()
            else:
                channels = session.query(models.Channel).all()
            entries = _compact_entries(channels)
        finally:
            session.remove()
        if not entries:
            if mode == "active":
                self._send_pages(
                    packet.from_call,
                    ["No channels active in the last 7 days"],
                )
            return
        lines = _paged_lines(entries, lambda page, total: f"{page}/{total} ")
        self._send_pages(packet.from_call, lines)

    def who(self, packet) -> None:
        """Send a channel roster to any station."""
        message = packet.get("message_text") or ""
        parts = message.split()
        if len(parts) < 2:
            self._send_pages(packet.from_call, ["Usage: /who #channel"])
            return

        channel_name = parts[1]
        if not channel_name.startswith("#"):
            channel_name = f"#{channel_name}"
        session = db_session.get_session()
        try:
            channels = session.query(models.Channel).order_by(
                models.Channel.name,
            ).all()
            matches = [
                channel for channel in channels
                if channel.name.lower() == channel_name.lower()
            ]
            channel = next(
                (match for match in matches if match.name == channel_name),
                matches[0] if matches else None,
            )
            if channel:
                members = [user.user for user in channel.users]
                name = f"#{_compact_token(channel.name)}"
        finally:
            session.remove()

        if not channel:
            self._send_pages(
                packet.from_call,
                [f"Channel {channel_name} not found"],
            )
            return

        lines = _paged_lines(
            members,
            lambda page, total: f"{page}/{total} {name} {len(members)}: ",
        )
        self._send_pages(packet.from_call, lines)

    def ping(self, packet) -> None:
        """Ping the server."""
        LOG.debug(f"Ping from {packet.from_call}")
        user = packet.from_call
        pkt = packets.MessagePacket(
            from_call=CONF.callsign,
            to_call=user,
            message_text="Pong",
        )
        tx.send(pkt)

    def _expiry_message(self, username: str) -> str:
        """How long until this user is dropped for idling."""
        seen = models.UserSeen.find_by_callsign(username)
        if not seen:
            return ""
        seen_at = seen.last or seen.created
        if not seen_at:
            return ""
        idle = datetime.timedelta(
            seconds=CONF.aprsd_irc_extension.user_last_seen_max_age)
        left = (seen_at + idle - models.utcnow()).total_seconds()
        return f". Idle drop in {max(0, round(left / 3600))}h"

    def me(self, packet) -> None:
        """What channels am I in?"""
        username = packet.from_call
        user_objs = None
        try:
            user_objs = models.ChannelUsers.find_by_name(username)
        except Exception as e:
            LOG.error(f"Failed to get user {username}")
            LOG.error(e)

        if user_objs:
            LOG.warning(user_objs)
            channel_names = []
            for user in user_objs:
                channel_names.append(user.channel.name)

            message_text = (
                f"You are in {len(channel_names)} channels: {', '.join(channel_names)}"
            )
            expiry = self._expiry_message(username)
            if len(message_text) + len(expiry) <= 67:
                message_text += expiry
            elif len(message_text) > 67:
                # Too many channels to name in one APRS message.
                message_text = f"You are in {len(channel_names)} channels. /me #chan"

            pkt = packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=username,
                message_text=message_text,
            )
            tx.send(pkt)
        else:
            pkt = packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=username,
                message_text="You are not in a channel",
            )
            tx.send(pkt)


    def help(self, packet) -> None:
        fromcall = packet.from_call
        LOG.info(f"Send help message to {fromcall}")
        for command in CHANNEL_COMMANDS:
            cmd = CHANNEL_COMMANDS.get(command)
            tx.send(packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=fromcall,
                message_text=f"{cmd['desc']}",
            ))
        for command in SERVER_COMMANDS:
            cmd = SERVER_COMMANDS.get(command)
            tx.send(packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=fromcall,
                message_text=f"{cmd['desc']}",
            ))

    def add_channel(self, name: str):
        name = _validated_channel_name(name)
        if name not in self.data:
            models.Channel.create_channel(name)
            # initialize w/o users
            self.data[name] = []

    def remove_channel(self, name: str) -> None:
        if not name.startswith("#"):
            raise InvalidChannelNameError(
                "Channel name must start with #")
        if name in self.data:
            del self.data[name]

    def get_channel(self, name: str) -> models.Channel:
        if not name.startswith("#"):
            raise InvalidChannelNameError(
                "Channel name must start with #")
        session = db_session.get_session()
        return models.Channel.find_by_name(session, name)

    def channel_exists(self, name: str) -> bool:
        if not name.startswith("#"):
            raise InvalidChannelNameError(
                "Channel name must start with #")
        return name in self.data


class APRSDIRCProcessPacketThread(aprsd_threads.APRSDProcessPacketThread):

    def is_channel_command(self, message):
        msg_parts = message.split()
        if not msg_parts:
            return False
        return (
            msg_parts[0] in CHANNEL_COMMANDS
            or msg_parts[0] in CHANNEL_SHORT_COMMANDS
        )

    def get_channel_command(self, message):
        msg_parts = message.split()
        if not msg_parts:
            return None
        return (
            CHANNEL_COMMANDS.get(msg_parts[0])
            or CHANNEL_SHORT_COMMANDS.get(msg_parts[0])
        )

    def is_server_command(self, message):
        msg_parts = message.split()
        if not msg_parts:
            return False
        command_name = msg_parts[0]
        if command_name in SERVER_COMMANDS:
            return True
        return command_name in SERVER_SHORT_COMMANDS

    def get_server_command(self, message):
        msg_parts = message.split()
        if not msg_parts:
            return None
        command_name = msg_parts[0]
        if command_name in SERVER_COMMANDS:
            return SERVER_COMMANDS[command_name]
        return SERVER_SHORT_COMMANDS.get(command_name)

    def _user_channel_count(self, user):
        """How many channels is a user in?"""
        LOG.info(f"Checking how many channels {user} is in")
        LOG.info(f"IRChannels().data: {IRChannels().data}")
        count = 0
        found = {}
        session = db_session.get_session()
        for name in IRChannels():
            ch = models.Channel.find_by_name(session, name)
            LOG.info(f"Checking channel {ch.name} : {ch.users}")
            for user_ojb in ch.users:
                if user_ojb.user == user:
                    count += 1
                    found[ch.name] = ch.name
                    continue
        session.remove()

        LOG.info(f"User {user} is in {count} channels")
        return count, found

    def process_channel_command(self, packet, command_name, channel_name, topic_text=None):
        fromcall = packet.from_call
        message = packet.get("message_text")
        ch = None
        if not channel_name:
            # They didn't specify a channel name
            # If this is leave
            # find how many channels the user is in
            if command_name == "/leave" or command_name == "/l":
                count, found = self._user_channel_count(fromcall)
                if count == 1:
                    channel_name = found.popitem()[1]
                else:
                    channel_names = ", ".join(found.keys())
                    LOG.info(f"User {fromcall} is in {count} channels ({channel_names}). "
                             "Need to specify channel when leaving.")
                    tx.send(packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=fromcall,
                        message_text="Need to specify channel when leaving. /leave #channel",
                    ))
                    return
            else:
                # not sure what they are trying to do here.
                LOG.info(f"Channel command without channel_name '{message}'")
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=channel_usage_message(command_name),
                ))
                return

        # Only /join takes a bare name; /leave keeps refusing one.
        if command_name in ("/join", "/j"):
            channel_name = normalize_channel_name(channel_name)
        session = None
        try:
            if command_name in ("/join", "/j"):
                channel_name = _validated_channel_name(channel_name)
            if IRChannels().channel_exists(channel_name):
                session = db_session.get_session()
                ch = models.Channel.find_by_name(session, channel_name)
        except InvalidChannelNameError as e:
            LOG.info(f"Failed to add channel: {e}")
            tx.send(packets.MessagePacket(
                from_call=CONF.callsign,
                to_call=fromcall,
                message_text=str(e),
            ))
            return
        finally:
            if session:
                session.remove()

        if not ch:
            if command_name == "/topic":
                LOG.info(f"Channel {channel_name} not found")
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=bounded_message_text(
                        f"Channel {channel_name} not found",
                    ),
                ))
                return
            try:
                ch = IRChannels().add_channel(channel_name)
            except InvalidChannelNameError as e:
                LOG.info(f"Failed to add channel: {e}")
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=str(e),
                ))
                return
            except Exception as e:
                LOG.error(f"Failed to add channel: {e}")
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=f"Failed to add channel {channel_name}",
                ))
                return


        cmd_dict = self.get_channel_command(message)
        LOG.warning(f"cmd_dict: {cmd_dict}")
        if not cmd_dict:
            LOG.info(f"Unknown command: {command_name}")
            tx.send(
                packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=f"Unknown command: {command_name}",
                )
            )
            return

        svc = ChannelService
        cmd = getattr(svc, cmd_dict["cmd"])
        if cmd_dict["cmd"] == "topic":
            cmd(channel_name, fromcall, topic_text)
        else:
            cmd(channel_name, fromcall)
        return

    def process_irc_command(self, packet):
        message = packet.get("message_text")
        msg_parts = message.split(None, 2)
        command_name = msg_parts[0]
        try:
            channel_name = msg_parts[1].lower()
        except IndexError:
            channel_name = None
        topic_text = msg_parts[2] if len(msg_parts) > 2 else None
        self.process_channel_command(packet, command_name, channel_name, topic_text)

    def process_server_command(self, packet):
        fromcall = packet.from_call
        message = packet.get("message_text")
        msg_parts = message.split()
        command_name = msg_parts[0]
        cmd_dict = self.get_server_command(message)
        LOG.warning(f"cmd_dict: {cmd_dict}")
        if not cmd_dict:
            LOG.info(f"Unknown command: {command_name}")
            tx.send(
                packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=f"Unknown command: {command_name}",
                )
            )
            return
        cmd = getattr(IRChannels(), cmd_dict["cmd"])
        cmd(packet)
        return

    def process_our_message_packet(self, packet):
        irc_channels = IRChannels()
        fromcall = packet.from_call
        message = packet.get("message_text")

        # check to see if there are channel commands
        if self.is_channel_command(message):
            LOG.info(f"Processing channel command: {message}")
            self.process_irc_command(packet)
            return
        elif self.is_server_command(message):
            LOG.info(f"Processing server command: {message}")
            self.process_server_command(packet)
            return
        else:
            if message.lower().startswith("help"):
                # They want a list of commands
                LOG.info("Sending help")
                IRChannels().help(packet)
                return

            if message.strip().lower() == "ping":
                # Keep-alive without the slash. Never relay it as a message.
                LOG.info(f"Processing plain ping from {fromcall}")
                irc_channels.ping(packet)
                return

            # If not a channel command, then it's a message
            # to a channel or user
            channel_name = message.split()[0].lower()
            LOG.info(f"Send message to channel {channel_name}")
            ch = None
            session = db_session.get_session()
            try:
                ch = irc_channels.get_channel(channel_name)
            except InvalidChannelNameError as e:
                count, found = self._user_channel_count(fromcall)
                if count == 1 and CONF.aprsd_irc_extension.implicit_channel:
                    channel_name = found.popitem()[1]
                    message = f"{channel_name} {message}"
                    ch = models.Channel.find_by_name(session, channel_name)
                elif count > 1:
                    LOG.info("Failed to get channel from a user message. User in more than 1 channel")
                    tx.send(packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=fromcall,
                        message_text="Need to specify channel when sending a message. '#channel msg'",
                    ))
                    session.remove()
                    return
                elif count == 0:
                    LOG.info(f"User {fromcall} is not in any channels")
                    tx.send(packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=fromcall,
                        message_text=no_channel_membership_message(),
                    ))
                    session.remove()
                    return
                else:
                    LOG.info(f"Failed to get channel: {e}")
                    tx.send(packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=fromcall,
                        message_text="Channel name must start with #",
                    ))
                    session.remove()
                    return

            if ch:
                LOG.info(f"Channel {channel_name} found")
                LOG.info(repr(ch))
                found = False
                for user_obj in ch.users:
                    if user_obj.user == fromcall:
                        found = True

                if not found:
                    LOG.info(f"{fromcall} not in channel {channel_name}")
                    tx.send(packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=fromcall,
                        message_text=f"{fromcall} not in channel {channel_name}",
                    ))
                    tx.send(packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=fromcall,
                        message_text=f"Send /join {channel_name} to join channel",
                    ))
                    session.remove()
                    return

                msg_parts = message.split(maxsplit=1)
                text = msg_parts[1] if len(msg_parts) > 1 else ""
                text = _sanitize_relay_text(text)
                try:
                    relay_lines = _relay_lines(
                        ch.name,
                        fromcall,
                        text,
                        CONF.aprsd_irc_extension.relay_max_len,
                    )
                except ValueError as e:
                    LOG.warning(
                        f"Dropping relay from {fromcall} on {ch.name}: {e}",
                    )
                    tx.send(packets.MessagePacket(
                        from_call=CONF.callsign,
                        to_call=fromcall,
                        message_text=(
                            "Relay failed: relay_max_len is too small"
                        ),
                    ))
                    session.remove()
                    return
                for user_obj in ch.users:
                    if user_obj.user != fromcall:
                        for relay_line in relay_lines:
                            tx.send(packets.MessagePacket(
                                from_call=CONF.callsign,
                                to_call=user_obj.user,
                                message_text=relay_line,
                            ))
                session.remove()
                ChannelService.add_message(ch.name, packet)
            else:
                LOG.info(f"Channel {channel_name} not found")
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=f"Channel {channel_name} not found",
                ))
                time.sleep(1)
                tx.send(packets.MessagePacket(
                    from_call=CONF.callsign,
                    to_call=fromcall,
                    message_text=f"Use /join {channel_name} to create it",
                ))


class ChannelInfoThread(aprsd_threads.APRSDThread):

    def __init__(self):
        super().__init__("ChannelInfo")

    def loop(self):
        # Only dump out the stats every 60 seconds
        if self.loop_count % 60 == 0:
            session = db_session.get_session()
            irc_channels = session.query(models.Channel).all()
            for ch in irc_channels:
                LOG.info(repr(ch))
        time.sleep(1)
        return True


class ChannelPurgeThread(aprsd_threads.APRSDThread):

    def __init__(self):
        super().__init__("ChannelPurge")

    def is_stale(self, seen_at):
        """True when seen_at is older than the configured max age."""
        if seen_at is None:
            return False
        max_timeout = datetime.timedelta(
            seconds=CONF.aprsd_irc_extension.user_last_seen_max_age)
        return models.utcnow() - seen_at > max_timeout

    def purge_inactive(self):
        LOG.info("Checking for inactive users")
        for ch in models.Channel.get_all_channels():
            for user in ch.users:
                LOG.debug(f"Checking user {user.user}")
                seen_user = models.UserSeen.find_by_callsign(user.user)
                # A member with no seen row falls back to when they joined.
                if seen_user:
                    seen_at = seen_user.last or seen_user.created
                else:
                    seen_at = user.joined_at
                if self.is_stale(seen_at):
                    LOG.info(f"User {user.user} is inactive. Removing from channel {ch.name}")
                    user.remove_from_channel()

    def loop(self):
        # Check once an hour
        if self.loop_count % 3600 == 0:
            self.purge_inactive()

        time.sleep(1)
        return True


@singleton
class UserSeenMonitor:

    def is_enabled(self) -> bool:
        """Only track seen users while the IRC extension is enabled."""
        return CONF.aprsd_irc_extension.enabled

    def rx(self, packet: type[core.Packet]) -> None:
        """We saw a packet from the net."""
        LOG.warning(f"User {packet.from_call} seen")
        try:
            models.UserSeen.update_seen(packet.from_call)
        except Exception as ex:
            LOG.error(ex)

    def tx(self, packet: type[core.Packet]) -> None:
        """This monitor doesn't care about TX packets"""
        pass

    def flush(self) -> None:
        """Flush out any data."""
        pass

    def load(self) -> None:
        """Load any data."""
        pass


# Now register our UserSeenMonitor with the packet collector
# so we can track users seen in the DB!
packet_collector.PacketCollector().register(UserSeenMonitor)

@cmds.irc.command()
@cli_helper.add_options(cli_helper.common_options)
@click.option(
    "-f",
    "--flush",
    "flush",
    is_flag=True,
    show_default=True,
    default=False,
    help="Flush out all old aged messages on disk.",
)
@click.pass_context
@cli_helper.process_standard_options
def server(ctx, flush):
    """Run an APRS IRC server."""
    if not CONF.aprsd_irc_extension.enabled:
        LOG.error(
            "The IRC extension is disabled; set enabled = true in "
            "[aprsd_irc_extension] to run it.",
        )
        sys.exit(-1)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    level, msg = utils._check_version()
    if level:
        LOG.warning(msg)
    else:
        LOG.info(msg)
    LOG.info(f"APRSD IRC Started version: {aprsd_irc_extension.__version__}")
    LOG.info(f"APRSD version: {aprsd.__version__}")

    # Dump all the config options now.
    CONF.log_opt_values(LOG, logging.DEBUG)

    # Make sure we have 1 client transport enabled
    if not APRSDClient().is_enabled:
        LOG.error("No Clients are enabled in config.")
        sys.exit(-1)

    if not APRSDClient().is_configured:
        LOG.error("APRS client is not properly configured in config file.")
        sys.exit(-1)

    # Now load the msgTrack from disk if any
    packets.PacketList().flush()
    if flush:
        LOG.debug("Deleting saved objects.")
        packets.PacketTrack().flush()
        packets.WatchList().flush()
        packets.SeenList().flush()
    else:
        # Try and load saved MsgTrack list
        LOG.debug("Loading saved objects.")
        packets.PacketTrack().load()
        packets.WatchList().load()
        packets.SeenList().load()

    # Make sure the #lounge channel exists
    IRChannels().add_channel("#lounge")

    recover_statsstore(os.path.join(CONF.save_location, "statsstore.json"))

    stats_store_thread = AtomicStatsStoreThread()
    stats_store_thread.start()

    keepalive_thread = keepalive.KeepAliveThread()
    keepalive_thread.start()

    rx_thread = aprsd_threads.APRSDRXThread(
        packet_queue=aprsd_threads.packet_queue,
    )
    process_thread = APRSDIRCProcessPacketThread(
        packet_queue=aprsd_threads.packet_queue,
    )
    channel_info_thread = ChannelInfoThread()
    purge_thread = ChannelPurgeThread()
    purge_thread.start()

    if CONF.aprs_registry.enabled:
        LOG.info("Registry Enabled.  Starting Registry thread.")
        registry_thread = registry.APRSRegistryThread()
        registry_thread.start()

    if CONF.enable_beacon:
        LOG.info("Beacon Enabled.  Starting Beacon thread.")
        bcn_thread = tx.BeaconSendThread()
        bcn_thread.start()

    # if CONF.admin.web_enabled:
    #     log_monitor_thread = log_monitor.LogMonitorThread()
    #     log_monitor_thread.start()

    rx_thread.start()
    process_thread.start()
    channel_info_thread.start()
    packets.PacketTrack()

    rx_thread.join()
    keepalive_thread.join()
