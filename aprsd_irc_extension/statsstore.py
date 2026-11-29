"""Atomic APRSD stats-store persistence."""

import json
import os
import tempfile
import time
from pathlib import Path

from aprsd import threads as aprsd_threads
from aprsd.stats import collector
from aprsd.utils.json import SimpleJSONEncoder
from oslo_config import cfg

CONF = cfg.CONF


def atomic_write_json(path: str, data: object) -> None:
    """Write JSON to a temporary file and atomically replace the target.

    aprsd 4.x writes straight to the target file. Drop this and use
    APRSDStatsStoreThread once the host runs aprsd >= 5.1.1, which does the
    same write.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w") as stats_file:
            json.dump(data, stats_file, cls=SimpleJSONEncoder, indent=2)
            stats_file.flush()
            os.fsync(stats_file.fileno())
        os.replace(temporary, target)
    except Exception:
        os.unlink(temporary)
        raise


def recover_statsstore(path: str) -> bool:
    """Move an invalid stats store aside and return whether it was recovered."""
    stats_path = Path(path)
    if not stats_path.exists():
        return False

    try:
        with stats_path.open() as stats_file:
            json.load(stats_file)
    except (OSError, json.JSONDecodeError):
        backup_path = stats_path.with_name(f"{stats_path.name}.corrupt")
        suffix = 1
        while backup_path.exists():
            backup_path = stats_path.with_name(
                f"{stats_path.name}.corrupt.{suffix}"
            )
            suffix += 1
        stats_path.rename(backup_path)
        return True

    return False


class AtomicStatsStoreThread(aprsd_threads.APRSDThread):
    """Persist APRSD statistics using atomic file replacement."""

    # A non-daemon thread is joined at exit, so the last save is written.
    daemon = False

    def __init__(self):
        super().__init__("StatsStore")
        # aprsd 4.x has neither this option nor self.wait(): the interval
        # comes from config when the host provides it, and the loop sleeps.
        self.save_interval = getattr(CONF, "stats_store_interval", 10)

    def loop(self):
        if self.loop_count % self.save_interval == 0 and CONF.enable_save:
            stats_path = Path(CONF.save_location) / "statsstore.json"
            atomic_write_json(str(stats_path), collector.Collector().collect())
        time.sleep(1)
        return True
