"""
The event log in SQLite: every line on the event loggers (syslog_service.py)
is queued and written by one thread, in batches, so neither packet handling
nor a request waits for the disk.
"""
from __future__ import annotations

import logging
import queue
import re
import threading
import time

from app import db
from app.services import settings
from app.services.syslog_service import EVENT_LOGGERS

logger = logging.getLogger("ptpwatchdog.events")

_queue: queue.Queue = queue.Queue(20000)
_INSERT = ("INSERT INTO events (ts, listener_id, label, level, event, message)"
           " VALUES (?, (SELECT id FROM listeners WHERE id = ?), ?, ?, ?, ?)")


class _QueueToDb(logging.Handler):
    def emit(self, record):
        label = getattr(record, "label", None)     # shown in its own column
        text = getattr(record, "bare", None) or record.getMessage()
        # Only at the start: further on it can be something a visitor typed.
        m = re.match(r"event=(\w+)", text)
        event = m.group(1) if m else text.split(" ", 1)[0]
        text = re.sub(r"^event=\w+ ?", "", text) if m else text.partition(" ")[2]
        level = "error" if record.levelno >= logging.ERROR else record.levelname.lower()
        try:
            _queue.put_nowait((record.created, getattr(record, "listener_id", None), label,
                               level, event[:60], text[:1000]))
        except queue.Full:
            pass


def _write(rows) -> None:
    with db.get_db() as conn:
        conn.executemany(_INSERT, rows)


def _run() -> None:
    next_prune, failing = 0.0, False
    while True:
        rows = []
        try:
            rows.append(_queue.get(timeout=30))
            while len(rows) < 500:
                rows.append(_queue.get_nowait())
        except queue.Empty:
            pass
        while rows:
            try:
                _write(rows)
                rows, failing = [], False
            except Exception as exc:           # noqa: BLE001 - disk full, locked, ...
                if not failing:
                    logger.error("can't write the event log: %s (retrying)", exc)
                    failing = True
                time.sleep(5)
        if time.monotonic() >= next_prune:
            next_prune = time.monotonic() + 3600
            try:
                db.execute("DELETE FROM events WHERE ts < ?",
                           (time.time() - settings.get("retention_days") * 86400,))
            except Exception as exc:           # noqa: BLE001
                logger.error("can't prune the event log: %s", exc)


_started = False


def start() -> None:
    global _started
    if _started:
        return
    _started = True
    for name in EVENT_LOGGERS:
        logging.getLogger(name).addHandler(_QueueToDb())
    threading.Thread(target=_run, daemon=True, name="events").start()


def flush(timeout: float = 3.0) -> None:
    """Wait until what is queued now has been picked up (tests, shutdown)."""
    end = time.monotonic() + timeout
    while not _queue.empty() and time.monotonic() < end:
        time.sleep(0.02)
    time.sleep(0.05)


# ---- reading ---------------------------------------------------------------------

INCIDENTS = ("sync_missed", "sequence_reset", "leader_change", "grandmaster_change",
             "sync_lost", "multiple_leaders")


def search(listener_id=None, level="", text="", before=None, limit=100) -> list[dict]:
    where, params = ["1=1"], []
    if listener_id is not None:
        where.append("listener_id = ?")
        params.append(listener_id)
    if level == "problems":
        where.append("level IN ('warning', 'error')")
    elif level == "changes":
        where.append("label IS NULL")
    if text:
        like = "%" + re.sub(r"([\\%_])", r"\\\1", text) + "%"
        where.append("(event LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\' OR label LIKE ? ESCAPE '\\')")
        params += [like] * 3
    if before is not None:
        where.append("id < ?")
        params.append(before)
    return db.query("SELECT * FROM events WHERE %s ORDER BY id DESC LIMIT ?" % " AND ".join(where),
                    (*params, limit))


def hourly_incidents() -> dict:
    """{listener_id: [24 counts, oldest first]}: incidents logged per hour."""
    now = time.time()
    out: dict = {}
    rows = db.query("SELECT listener_id AS id, CAST((? - ts) / 3600 AS INTEGER) AS ago, COUNT(*) AS n"
                    " FROM events WHERE ts > ? AND listener_id IS NOT NULL AND event IN (%s)"
                    " GROUP BY 1, 2" % ",".join("?" * len(INCIDENTS)),
                    (now, now - 86400, *INCIDENTS))
    for r in rows:
        if 0 <= r["ago"] < 24:
            out.setdefault(r["id"], [0] * 24)[23 - r["ago"]] = r["n"]
    return out
