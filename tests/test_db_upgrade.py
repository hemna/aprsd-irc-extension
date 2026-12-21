import os

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

import aprsd_irc_extension
from aprsd_irc_extension.db import session as db_session

REVISIONS = [
    "030cab1951e1",
    "1baeea54eae3",
    "9d1c4f2ab7e3",
    "c4a8f1d2e3b4",
    "3c9e7a1f5b2d",
]


def _alembic_config(engine):
    ini_path = os.path.dirname(aprsd_irc_extension.__file__) + "/alembic.ini"
    alembic_cfg = Config(ini_path)
    alembic_cfg.set_main_option(
        "script_location",
        os.path.join(os.path.dirname(ini_path), "db"),
    )
    alembic_cfg.attributes["connection"] = engine
    return alembic_cfg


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


@pytest.mark.parametrize("baseline", REVISIONS)
def test_upgrade_db_schema_handles_schema_without_alembic_version(
    tmp_path, baseline
):
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    command.upgrade(_alembic_config(engine), baseline)
    with engine.begin() as conn:
        conn.execute(sa.text("DROP TABLE alembic_version"))
    assert db_session.get_revision(engine) is None

    db_session.upgrade_db_schema(engine)

    assert db_session.get_revision(engine) == "3c9e7a1f5b2d"
    inspector = sa.inspect(engine)
    assert "topic" in {c["name"] for c in inspector.get_columns("channels")}
