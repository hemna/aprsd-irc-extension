"""Basic tests for aprsd_irc_extension package."""

import importlib.metadata
import json
import types

from aprsd_irc_extension import statsstore
from aprsd_irc_extension.channel import (
    channel_usage_message,
    no_channel_membership_message,
    normalize_channel_name,
)
from aprsd_irc_extension.db.models import sanitize_message_text
from aprsd_irc_extension.statsstore import (
    atomic_write_json,
    recover_statsstore,
)


def test_sanitize_message_text_removes_nul_and_trailing_kiss_delimiters():
    assert sanitize_message_text("ack6056\u00c0\u00c0\x00raw frame") == "ack6056"


def test_sanitize_message_text_preserves_normal_message():
    assert sanitize_message_text("Hello world") == "Hello world"


def test_channel_usage_message_includes_channel_syntax():
    assert channel_usage_message("/join") == "Usage: /join #channel"


def test_user_without_channel_membership_gets_no_channel_message():
    assert no_channel_membership_message() == "Must join a channel to send a message. try /list"


def test_channel_name_without_hash_is_normalized():
    assert normalize_channel_name("lounge") == "#lounge"


def test_channel_name_with_hash_is_preserved():
    assert normalize_channel_name("#lounge") == "#lounge"


def test_atomic_write_json_replaces_target_with_valid_json(tmp_path):
    stats_path = tmp_path / "statsstore.json"

    atomic_write_json(str(stats_path), {"count": 1})

    assert json.loads(stats_path.read_text()) == {"count": 1}
    assert list(tmp_path.glob("*.tmp")) == []


def test_stats_store_thread_writes_file_on_save_interval(tmp_path, monkeypatch):
    class _Collector:
        def collect(self):
            return {"PacketList": {"rx": 1}}

    monkeypatch.setattr(
        statsstore,
        "CONF",
        types.SimpleNamespace(
            enable_save=True,
            save_location=str(tmp_path),
            stats_store_interval=10,
        ),
    )
    monkeypatch.setattr(statsstore.collector, "Collector", _Collector)
    monkeypatch.setattr(statsstore.time, "sleep", lambda *_: None)
    thread = statsstore.AtomicStatsStoreThread()

    thread.loop_count = 5
    thread.loop()
    assert not (tmp_path / "statsstore.json").exists()

    thread.loop_count = 10
    thread.loop()
    assert json.loads((tmp_path / "statsstore.json").read_text()) == {
        "PacketList": {"rx": 1}
    }


def test_recover_statsstore_moves_invalid_json(tmp_path):
    stats_path = tmp_path / "statsstore.json"
    stats_path.write_text('{"broken"')

    assert recover_statsstore(str(stats_path)) is True
    assert not stats_path.exists()
    assert (tmp_path / "statsstore.json.corrupt").read_text() == '{"broken"'


def test_recover_statsstore_ignores_valid_json(tmp_path):
    stats_path = tmp_path / "statsstore.json"
    stats_path.write_text('{}')

    assert recover_statsstore(str(stats_path)) is False
    assert stats_path.exists()


class TestVersion:
    """Tests for package version metadata."""

    def test_version_is_importable(self):
        """Package must be importable."""
        import aprsd_irc_extension  # noqa: F401

    def test_version_metadata(self):
        """Package must have version metadata when installed."""
        version = importlib.metadata.version("aprsd-irc-extension")
        assert isinstance(version, str)
        assert len(version) > 0

    def test_version_not_unknown(self):
        """Version must be set (not the sentinel 'unknown')."""
        version = importlib.metadata.version("aprsd-irc-extension")
        assert version != "unknown"


class TestEntryPoints:
    """Tests for registered entry points."""

    def test_aprsd_extension_entry_point_registered(self):
        """The aprsd.extension entry point must be registered."""
        eps = importlib.metadata.entry_points(group="aprsd.extension")
        names = [ep.name for ep in eps]
        assert "irc" in names

    def test_oslo_config_opts_entry_point_registered(self):
        """The oslo.config.opts entry point must be registered."""
        eps = importlib.metadata.entry_points(group="oslo.config.opts")
        names = [ep.name for ep in eps]
        assert "aprsd_irc_extension.conf" in names


class TestUserSeenMonitor:
    """The monitor is registered at import, so it must match aprsd's protocol."""

    def test_satisfies_packet_monitor_protocol(self):
        """aprsd refuses to register a monitor without is_enabled()."""
        from aprsd.packets.collector import PacketMonitor

        from aprsd_irc_extension.cmds import server

        assert isinstance(server.UserSeenMonitor(), PacketMonitor)

    def test_follows_enabled_option(self):
        """Turning the extension off stops recording seen users."""
        from oslo_config import cfg

        from aprsd_irc_extension.cmds import server

        monitor = server.UserSeenMonitor()
        cfg.CONF.set_override(
            "enabled",
            False,
            group="aprsd_irc_extension",
        )
        try:
            assert monitor.is_enabled() is False
        finally:
            cfg.CONF.clear_override("enabled", group="aprsd_irc_extension")
        assert monitor.is_enabled() is True


class TestServerCommand:
    """The server command must refuse to run while the extension is disabled."""

    def test_refuses_to_run_when_disabled(self, tmp_path):
        from click.testing import CliRunner

        from aprsd_irc_extension.cmds.server import server

        conf = tmp_path / "aprsd.conf"
        conf.write_text(
            "[DEFAULT]\n"
            "owner_callsign = N0CALL\n"
            "callsign = N0CALL\n"
            "[aprsd_irc_extension]\n"
            "enabled = false\n",
        )

        result = CliRunner().invoke(server, ["-c", str(conf)])

        assert result.exit_code != 0
        assert "disabled" in result.output
