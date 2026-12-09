import datetime
import logging
import re

import aprslib
import sqlalchemy as sa
import sqlalchemy.ext.declarative as dec
from aprsd.packets import core as aprsd_packets
from sqlalchemy.orm import Mapped, registry, relationship
from sqlalchemy.orm.decl_api import DeclarativeMeta
from sqlalchemy.sql.schema import ForeignKey, UniqueConstraint

from aprsd_irc_extension.db import session as db_session

mapper_registry = registry()
ModelBase = dec.declarative_base()

LOG = logging.getLogger("APRSD")


def sanitize_message_text(text: str) -> str:
    """Remove KISS framing and raw frame data from message text."""
    return text.split("\x00", 1)[0].rstrip("\u00c0").strip()


def utcnow() -> datetime.datetime:
    """Naive UTC now, matching the UTC timestamps SQLite stores."""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def _iso(value):
    return value.isoformat() if value else None


def _iso_utc(value):
    """Serialize a database timestamp as UTC ISO-8601 with a Z suffix."""
    if not value:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return f"{value.isoformat()}Z"


def _without_channel_prefix(text: str, channel_name: str) -> str:
    """Remove a leading channel token and trailing APRS message number."""
    text = re.sub(
        r"\{[A-Za-z0-9]{1,5}(?:}[A-Za-z0-9]{2})?\s*$",
        "",
        text,
    ).rstrip()
    parts = text.split(maxsplit=1)
    if channel_name and parts and parts[0].lower() == channel_name.lower():
        return parts[1] if len(parts) > 1 else ""
    return text


def _parsed_message_fields(packet, channel_name: str) -> tuple[str, str]:
    """Extract the sender and clean message text from a packet."""
    raw = sanitize_message_text(packet.raw)
    parsed = {}
    try:
        parsed = aprslib.parse(raw)
    except Exception:
        pass

    from_call = parsed.get("from")
    if not from_call:
        from_call = getattr(packet, "from_call", None)
        if not from_call and hasattr(packet, "get"):
            from_call = packet.get("from_call")

    text = parsed.get("message_text")
    if text is None:
        text = getattr(packet, "message_text", None)
        if text is None and hasattr(packet, "get"):
            text = packet.get("message_text")

    if text is not None:
        text = _without_channel_prefix(text, channel_name)
    return from_call, text


class Base(metaclass=DeclarativeMeta):
    __abstract__ = True

    registry = mapper_registry
    metadata = mapper_registry.metadata

    __init__ = mapper_registry.constructor


class Channel(Base):
    __tablename__ = "channels"
    __allow_unmapped__ = True

    id = sa.Column(sa.Integer, sa.Sequence('channel_id_seq'), primary_key=True)
    name = sa.Column(sa.Text, nullable=False)
    messages: Mapped[list["ChannelMessages"]] = relationship(
        order_by="desc(ChannelMessages.timestamp)",
        back_populates="channel",
        lazy="dynamic"
    )  # type: ignore
    users: Mapped[list["ChannelUsers"]] = relationship(
        order_by="desc(ChannelUsers.user)",
        back_populates="channel",
        cascade="all, delete"
    )  # type: ignore

    def __repr__(self):
        users = [u.user for u in self.users]
        return (f"<Channel(name='{self.name}', users({len(self.users)})='{users}'), "
                f"messages({len(self.messages.all())})>")

    def to_json(self, include_messages=True):
        session = sa.orm.object_session(self) or db_session.get_session()
        names = [u.user for u in self.users]
        seen = {
            row.callsign: row.last
            for row in session.query(UserSeen).filter(UserSeen.callsign.in_(names))
        }
        our_json = {
            "name": self.name,
            "users": names,
            "user_details": [
                {
                    "user": user.user,
                    "joined_at": _iso(user.joined_at),
                    "last_seen": _iso(seen.get(user.user)),
                }
                for user in self.users
            ],
            # "messages": [m.message for m in self.messages]
        }
        if include_messages:
            our_json["messages"] = [m.packet.to_json() for m in self.messages]

        return our_json

    @staticmethod
    def find_by_name(session, name: str) -> "Channel":
        try:
            channel = session.query(
                Channel
            ).filter(
                Channel.name == name
            ).one()
            return channel
        except sa.orm.exc.NoResultFound:
            return None

    @staticmethod
    def get_channel_by_name(name: str) -> "Channel":
        """Find a channel case-insensitively, with an optional leading '#'."""
        if not name:
            return None
        if not name.startswith("#"):
            name = f"#{name}"
        session = db_session.get_session()
        try:
            return session.query(Channel).filter(
                sa.func.lower(Channel.name) == name.lower()
            ).one()
        except sa.orm.exc.NoResultFound:
            return None

    @staticmethod
    def create_channel(name: str) -> "Channel":
        session = db_session.get_session()
        channel = Channel(name=name)
        session.add(channel)
        session.commit()
        return channel

    @staticmethod
    def get_all_channels() -> list["Channel"]:
        session = db_session.get_session()
        channels = session.query(Channel).all()
        return channels

    def save(self, session) -> None:
        LOG.debug(f"Saving {self} to DB")
        session.add(self)
        session.commit()

    @staticmethod
    def delete_channel(name: str) -> None:
        session = db_session.get_session()
        channel = Channel.find_by_name(session, name)
        if channel:
            session.delete(channel)
            session.commit()
        else:
            LOG.warning(f"Channel '{name}' not found")


class ChannelUsers(Base):
    __tablename__ = "channel_users"
    __allow_unmapped__ = True
    # A user can only be in the channel once
    __table_args__ = (UniqueConstraint("user", "channel_id", name="chan_users"),)

    id = sa.Column(sa.Integer, sa.Sequence('users_id_seq'), primary_key=True)
    user = sa.Column(sa.Text, nullable=False)
    channel_id = sa.Column(ForeignKey("channels.id"), nullable=False)
    channel: Mapped[Channel] = relationship(back_populates="users")
    joined_at = sa.Column(sa.DateTime, default=utcnow, server_default=sa.func.now())

    @staticmethod
    def new_user(user: str) -> "ChannelUsers":
        obj = ChannelUsers(user=user)
        return obj

    @staticmethod
    def find_by_name(name: str) -> "ChannelUsers":
        session = db_session.get_session()
        try:
            user = session.query(
                ChannelUsers
            ).filter(
                ChannelUsers.user == name
            ).all()
            return user
        except sa.orm.exc.NoResultFound:
            return None

    def remove_from_channel(self) -> None:
        """Remove move the ChannelUser from it's channel."""
        session = db_session.get_session()
        session.delete(self)
        session.commit()


    def __repr__(self):
        return f"<ChannelUser(user='{self.user}', channel='{self.channel}')>"


class ChannelMessages(Base):
    __tablename__ = "channel_messages"
    __allow_unmapped__ = True
    __table_args__ = (
        sa.Index("ix_channel_messages_channel_id_id", "channel_id", "id"),
    )

    id = sa.Column(sa.Integer, sa.Sequence('message_id_seq'), primary_key=True)
    channel_id = sa.Column(ForeignKey("channels.id"), nullable=False)
    channel: Mapped[Channel] = relationship(back_populates="messages")
    message = sa.Column(sa.Text, nullable=False)
    timestamp = sa.Column(sa.DateTime, server_default=sa.func.now(), nullable=False)
    from_call = sa.Column(sa.Text, nullable=True)
    text = sa.Column(sa.Text, nullable=True)
    kind = sa.Column(sa.Text, nullable=True)

    def __repr__(self):
        return (f"<ChannelMessages(channel='{self.channel.name}', message='{self.message}', "
                f"time='{self.timestamp}')>")

    @staticmethod
    def new_message(
        packet: aprsd_packets.Packet,
        channel_name: str = None,
    ) -> "ChannelMessages":
        from_call, text = _parsed_message_fields(packet, channel_name)
        obj = ChannelMessages(
            message=sanitize_message_text(packet.raw),
            from_call=from_call,
            text=text,
            kind="message",
        )
        return obj

    def to_json(self):
        return {
            "id": self.id,
            "ts": _iso_utc(self.timestamp),
            "from": self.from_call,
            "text": self.text,
            "kind": self.kind,
        }

    @property
    def packet(self):
        pkt = aprsd_packets.factory(aprslib.parse(self.message))
        pkt.timestamp = self.timestamp
        return pkt


class UserSeen(Base):
    __tablename__ = "user_seen"
    __allow_unmapped__ = True

    id = sa.Column(sa.Integer, sa.Sequence('user_seen_id_seq'), primary_key=True)
    callsign = sa.Column(sa.Text, nullable=False)
    last = sa.Column(sa.DateTime, nullable=True)
    created = sa.Column(sa.DateTime, default=utcnow, server_default=sa.func.now())


    @staticmethod
    def find_by_callsign(callsign: str) -> "UserSeen":
        session = db_session.get_session()
        try:
            user = session.query(
                UserSeen
            ).filter(
                UserSeen.callsign == callsign
            ).one()
            return user
        except sa.orm.exc.NoResultFound:
            return None

    @staticmethod
    def delete_user(callsign: str) -> None:
        session = db_session.get_session()
        user = UserSeen.find_by_callsign(callsign)
        if user:
            session.delete(user)
            session.commit()
        else:
            LOG.warning(f"User '{callsign}' not found")

    @staticmethod
    def update_seen(callsign: str) -> None:
        session = db_session.get_session()
        user = UserSeen.find_by_callsign(callsign)
        if user:
            LOG.warning(f"Updating last seen for {callsign} last {user.last}")
            user.last = utcnow()
        else:
            user = UserSeen(callsign=callsign, last=utcnow())
        session.add(user)
        session.commit()
