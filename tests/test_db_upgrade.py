import sqlalchemy as sa

from aprsd_irc_extension.db import session as db_session


def test_upgrade_db_schema_migrates_passed_engine_without_aprsd_conf(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert not (tmp_path / ".config/aprsd/aprsd.conf").exists()
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'test.db'}")

    db_session.upgrade_db_schema(engine)

    assert db_session.get_revision(engine) == "3c9e7a1f5b2d"
    inspector = sa.inspect(engine)
    assert "topic" in {c["name"] for c in inspector.get_columns("channels")}
