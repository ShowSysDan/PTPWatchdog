"""
SQLite access. PTPWatchdog stands alone: one database file (DATABASE_PATH),
no PostgreSQL, so monitoring keeps working whatever happens elsewhere.

    rows = query("SELECT ... WHERE id = ?", (listener_id,))
    with get_db() as conn:                 # one write transaction
        conn.execute(...)

Every call opens its own connection (cheap for SQLite, and safe across
threads). WAL mode: readers never wait for the event writer.

Fail loud: a database that can't be opened, read or written raises
DatabaseUnavailable, which requests turn into a 503 (app/__init__.py). The
watcher keeps watching with the configuration it already has.
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager

_path = ""


class DatabaseUnavailable(RuntimeError):
    """The SQLite file can't be opened, read or written."""


def configure(path: str) -> None:
    global _path
    _path = os.path.abspath(path)


def _connect() -> sqlite3.Connection:
    if not _path:
        raise DatabaseUnavailable("DATABASE_PATH is not set")
    conn = sqlite3.connect(_path, timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def get_db():
    """A connection in one write transaction: commit on success, else roll back."""
    try:
        conn = _connect()
    except sqlite3.Error as exc:
        raise DatabaseUnavailable(str(exc)) from exc
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except (sqlite3.OperationalError, sqlite3.DatabaseError) as exc:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        if isinstance(exc, sqlite3.IntegrityError):
            raise
        raise DatabaseUnavailable(str(exc)) from exc
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def query(sql: str, params=()) -> list[dict]:
    try:
        conn = _connect()
        try:
            return [dict(r) for r in conn.execute(sql, params)]
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise DatabaseUnavailable(str(exc)) from exc


def execute(sql: str, params=()) -> int:
    """Run one write; returns how many rows it touched."""
    with get_db() as conn:
        return conn.execute(sql, params).rowcount


def migrate() -> None:
    """Create the file and its tables. Runs on every start: every statement in
    schema.sql is IF NOT EXISTS."""
    os.makedirs(os.path.dirname(_path), exist_ok=True)
    if not os.path.exists(_path):             # password hashes and Kuma tokens: owner only
        os.close(os.open(_path, os.O_CREAT | os.O_WRONLY, 0o600))
    with open(os.path.join(os.path.dirname(__file__), "schema.sql"), encoding="utf-8") as fh:
        ddl = fh.read()
    try:
        conn = _connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(ddl)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise DatabaseUnavailable("%s: %s" % (_path, exc)) from exc
