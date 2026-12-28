"""
The configuration in use: the listeners and the settings, read from PostgreSQL
by one thread and handed to the watcher from memory, so a slow or unreachable
database never holds up the monitoring.

The last configuration read is kept in a file (STATE_DIR/config.json, owner
only: it holds Kuma tokens). After a restart with the database down, the
watcher, syslog and Uptime Kuma start from that.

    live.refresh()    after changing listeners or settings: read them again,
                      open the firewall, then tell the watcher
    live.current()    (enabled listeners, settings), listeners None = not known yet
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time

from app import db
from app.services import access, netclient, settings, vlans, watcher

logger = logging.getLogger("ptpwatchdog.live")
audit = logging.getLogger("ptpwatchdog.audit")

POLL_S = 30.0
_lock = threading.Lock()
_path = ""
_listeners: list[dict] | None = None
_stored: dict = {}                       # settings as stored, {key: text}
_started = False


def current() -> tuple[list[dict] | None, dict]:
    return _listeners, settings.load()


def _use(listeners: list[dict], stored: dict) -> bool:
    """Returns whether anything changed."""
    global _listeners, _stored
    changed = (listeners, stored) != (_listeners, _stored)
    settings.use(stored)
    _listeners, _stored = listeners, stored
    return changed


def _read() -> bool:
    with _lock:
        with db.get_db() as cur:
            cur.execute("SELECT * FROM listeners WHERE enabled ORDER BY id")
            listeners = [dict(r) for r in cur.fetchall()]
            cur.execute("SELECT key, value FROM settings")
            stored = {r["key"]: r["value"] for r in cur.fetchall()}
        changed = _use(listeners, stored)
        if changed:
            _save()
        return changed


def _save() -> None:
    tmp = _path + ".tmp"
    try:
        with open(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            json.dump({"listeners": _listeners, "settings": _stored}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, _path)
    except OSError as exc:
        logger.error("can't keep a copy of the configuration in %s: %s", _path, exc)


def _from_file() -> bool:
    try:
        with open(_path, encoding="utf-8") as fh:
            kept = json.load(fh)
        for row in kept["listeners"]:         # a file from another version, or damaged
            row["id"], row["label"], row["interface"], row["kuma_url"]
            [row[s.key] for s in settings.PER_LISTENER]
        _use(list(kept["listeners"]), dict(kept["settings"]))
        return True
    except FileNotFoundError:
        return False
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        logger.error("can't use %s: %s", _path, exc)
        return False


def refresh(force: bool = False) -> str:
    """Returns why the firewall could not be updated, or ''. Never raises for an
    unreachable database: the thread below picks the change up later."""
    try:
        _read()
    except db.DatabaseUnavailable as exc:
        logger.error("the change is saved, but can't be read back yet: %s", exc)
        return ""
    return _apply(force)


def _apply(force: bool = False) -> str:
    """The helper opens or closes UFW first, then the watcher picks the change
    up: the other way round, a new listener's startup grace runs while PTP
    can't get in."""
    problem = _sync_firewall(force)
    watcher.reload()
    return problem


def load_at_start(state_dir: str) -> None:
    global _path, _listeners, _stored
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    _path, _listeners, _stored = os.path.join(state_dir, "config.json"), None, {}
    try:
        _read()
    except db.DatabaseUnavailable as exc:
        if _from_file():
            logger.error("DATABASE_LOST %s: watching with the configuration of the last time", exc)
        else:
            settings.use({})
            logger.error("DATABASE_LOST %s: no listeners are known until it answers", exc)


def _run() -> None:
    lost = False
    while True:
        try:
            changed = _read()
            if lost:
                audit.warning("DATABASE_BACK")
            lost = False
            vlans.copy_if_due()
            access.keep_registered()
            if changed:                        # by hand in the database, or it was down at start
                logger.info("the configuration changed")
                _apply()
        except db.DatabaseUnavailable as exc:
            if not lost:
                audit.error("DATABASE_LOST %s (still watching; sign-in and changes don't work)", exc)
            lost = True
        except Exception:                      # noqa: BLE001 - never stop
            logger.exception("can't read the configuration")
        problem = _sync_firewall()             # nothing to do unless the last one failed
        if problem:
            logger.warning("firewall rules for the listeners not confirmed: %s", problem)
        time.sleep(POLL_S)


def _sync_firewall(force: bool = False) -> str:
    try:
        if _listeners is not None:
            netclient.sync_listen(lambda: [r["interface"] for r in _listeners], force)
        return ""
    except netclient.HelperError as exc:
        return str(exc)


def start() -> None:
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_run, daemon=True, name="live").start()
