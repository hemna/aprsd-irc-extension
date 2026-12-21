import logging
import os
from functools import lru_cache

from oslo_config import cfg
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import scoped_session, sessionmaker

import aprsd_irc_extension
from aprsd_irc_extension import conf  # noqa

CONF = cfg.CONF
LOG = logging.getLogger("APRSD")


@lru_cache
def get_engine():
    LOG.info(f"Using DB URL {CONF.aprsd_irc_extension.db_dsn}")
    engine = create_engine(CONF.aprsd_irc_extension.db_dsn, pool_pre_ping=True)
    return engine


@lru_cache
def create_session() -> scoped_session:
    engine = get_engine()
    LOG.info(f"Engine {engine}")
    session = scoped_session(
        sessionmaker(autoflush=True, bind=engine)
    )
    return session


class MySession:
    _session = None
    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._session = create_session()
        return cls._instance

    @property
    def session(self):
        if not self._session:
            self._session = create_session()
        return self._session

    def close(self):
        self._session.remove()
        self._session = None


def get_session():
    return MySession().session


def close_session():
    MySession().close()
    LOG.debug("session closed")


def init_db_schema(engine):
    from aprsd_irc_extension.db import models
    models.Base.metadata.create_all(engine)
    LOG.info("DB schema initialized")

def get_revision(engine):
    from alembic.migration import MigrationContext
    context = MigrationContext.configure(engine.connect())
    return context.get_current_revision()

def revision_check(engine):
    from alembic import command
    from alembic.config import Config
    ini_path = os.path.dirname(aprsd_irc_extension.__file__) + "/alembic.ini"
    LOG.info(f"Using alembic.ini {ini_path}")
    alembic_cfg = Config(ini_path)
    try:
        result = command.check(alembic_cfg)
    except Exception as e:
        LOG.error(f"DB schema check failed {e}")
        return
    LOG.info(f"DB schema check {result}")

def _existing_schema_baseline(engine):
    """Revision matching a schema created before Alembic version tracking."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    if "channels" not in tables:
        return None

    def columns(table):
        return {c["name"] for c in inspector.get_columns(table)}

    if "topic" in columns("channels"):
        return "3c9e7a1f5b2d"
    if {"from_call", "text", "kind"} <= columns("channel_messages"):
        return "c4a8f1d2e3b4"
    if "joined_at" in columns("channel_users"):
        return "9d1c4f2ab7e3"
    if "user_seen" in tables:
        return "1baeea54eae3"
    return "030cab1951e1"


def upgrade_db_schema(engine):
    from alembic import command
    from alembic.config import Config
    ini_path = os.path.dirname(aprsd_irc_extension.__file__) + "/alembic.ini"
    LOG.info(f"Using alembic.ini {ini_path}")
    alembic_cfg = Config(ini_path)
    alembic_cfg.set_main_option(
        "script_location",
        os.path.join(os.path.dirname(ini_path), "db"),
    )
    alembic_cfg.attributes["connection"] = engine
    if get_revision(engine) is None:
        baseline = _existing_schema_baseline(engine)
        if baseline:
            LOG.info(f"Stamping existing DB schema at revision {baseline}")
            command.stamp(alembic_cfg, baseline)
    command.upgrade(alembic_cfg, "head")
    LOG.info("DB schema upgraded")

def generate_revision(engine):
    from alembic import command
    from alembic.config import Config
    ini_path = os.path.dirname(aprsd_irc_extension.__file__) + "/alembic.ini"
    LOG.info(f"Using alembic.ini {ini_path}")
    alembic_cfg = Config(ini_path)
    result = command.revision(alembic_cfg, autogenerate=True)
    LOG.info(f"Generated revision {result}")


def wipe_and_init_db_schema(engine):
    from aprsd_irc_extension.db import models
    models.Base.metadata.drop_all(engine)
    models.Base.metadata.create_all(engine)
    LOG.info("DB schema initialized")
