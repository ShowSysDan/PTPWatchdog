"""
PostgreSQL access: the family's shared database, with this app's tables in its
own schema (DATABASE_SCHEMA). A small connection pool, psycopg2, no ORM.

    rows = query("SELECT ... WHERE id = %s", (listener_id,))
    with get_db() as cur:                  # one transaction
        cur.execute(...)

The search_path is this app's schema only. The shared sign-in tables are
always written schema-qualified (services/auth_service.py, session_service.py).

Fail loud, never fail long: a database that can't be reached or used raises
DatabaseUnavailable, which requests turn into a 503 (app/__init__.py). Every
wait is limited, and after a failed connection the next ones fail at once for
RETRY_S, so requests don't pile up. The app starts without the database: the
tables are created at the first connection that works. The watcher never comes
here, see services/live.py.
"""
from __future__ import annotations

import logging
import os
import re
import select
import threading
import time
from contextlib import contextmanager

import psycopg2
import psycopg2.extensions
import psycopg2.extras

from app.services import egress

logger = logging.getLogger("ptpwatchdog.db")

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9_./:-]*$")
MAX_IDLE = 6
CHECK_AFTER_S = 5.0          # an idle connection older than this is tried before use
RETRY_S = 3.0
_LIMITS = {"connect_timeout": 5, "keepalives": 1, "keepalives_idle": 30, "keepalives_interval": 5,
           "keepalives_count": 3, "tcp_user_timeout": 5000}


CONNECT_S, ANSWER_S = 5.0, 15.0           # ANSWER_S is longer than the server's own limits
_waiting = threading.local()


def _wait(conn) -> None:
    """psycopg2 calls this to wait for the server. The limits above are the
    server's and TCP's: neither helps when the server is up but stuck."""
    end = time.monotonic() + getattr(_waiting, "limit", ANSWER_S)
    while True:
        state = conn.poll()
        if state == psycopg2.extensions.POLL_OK:
            return
        left = end - time.monotonic()
        want = [conn.fileno()]
        read, write = (want, []) if state == psycopg2.extensions.POLL_READ else ([], want)
        if left <= 0 or not any(select.select(read, write, [], left)):
            raise psycopg2.OperationalError("the database does not answer")


psycopg2.extensions.set_wait_callback(_wait)


class DatabaseUnavailable(RuntimeError):
    """PostgreSQL can't be reached, or this role lacks a right it needs."""


_lock = threading.Lock()
_migrate_lock = threading.Lock()
_idle: list = []                          # (connection, time it was put back)
_dsn = _schema = ""
_ready = False                            # this process has run migrate()
_failed = (0.0, "")                       # when the last connection failed, and why


def ident(name: str) -> str:
    """Quote a schema name from .env. Names can't be bound parameters, so
    anything but a plain one is refused."""
    if not _IDENT_RE.match(name or ""):
        raise RuntimeError("The schema name in .env is not correct: %r" % name)
    return '"%s"' % name


def configure(dsn: str, schema: str) -> None:
    global _dsn, _schema, _ready, _failed
    ident(schema)
    try:                                  # the driver's own message can quote the password
        parts = psycopg2.extensions.parse_dsn(dsn)
    except psycopg2.Error:
        parts = {}
    if (not parts.get("dbname") or not _HOST_RE.match(parts.get("host", ""))
            or not parts.get("port", "5432").isdigit()):
        raise RuntimeError("DATABASE_URL (.env) must be postgresql://USER:PASSWORD@HOST:5432/DATABASE, "
                           "and special characters in the password must be percent-encoded.")
    _drop_idle()
    _dsn, _schema, _ready, _failed = dsn, schema, False, (0.0, "")


def _brief(exc: Exception) -> str:
    return (str(exc).strip().splitlines() or [type(exc).__name__])[0]


def _close(conn) -> None:
    try:
        conn.close()
    except psycopg2.Error:
        pass


def _drop_idle() -> None:
    with _lock:
        old, _idle[:] = list(_idle), []
    for conn, _ in old:
        _close(conn)


def _connect():
    global _failed
    since, why = _failed
    if why and time.monotonic() - since < RETRY_S:
        raise DatabaseUnavailable(why)
    conn, _waiting.limit = None, CONNECT_S
    try:
        conn = psycopg2.connect(
            _dsn, application_name="ptpwatchdog",
            options="-c search_path=%s -c statement_timeout=10000 -c lock_timeout=5000"
                    " -c idle_in_transaction_session_timeout=30000" % ident(_schema), **_LIMITS)
        egress.tie_fd(conn.fileno())
    except (psycopg2.Error, OSError) as exc:
        if conn is not None:
            _close(conn)
        _failed = (time.monotonic(), _brief(exc))
        raise DatabaseUnavailable(_brief(exc)) from None
    finally:
        _waiting.limit = ANSWER_S
    _failed = (0.0, "")
    return conn


def _get():
    while True:
        with _lock:
            if not _idle:
                break
            conn, since = _idle.pop()
        if time.monotonic() - since < CHECK_AFTER_S:
            return conn
        try:                              # the server restarted, or our address changed
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
            conn.rollback()
            return conn
        except psycopg2.Error:
            _close(conn)
            _drop_idle()                  # the others are no better
    return _connect()


def _put(conn, broken: bool) -> None:
    if not broken and not conn.closed:
        with _lock:
            if len(_idle) < MAX_IDLE:
                _idle.append((conn, time.monotonic()))
                return
    _close(conn)


@contextmanager
def _transaction():
    conn, broken = _get(), True
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            yield cur
        conn.commit()
        broken = False
    except (psycopg2.OperationalError, psycopg2.InterfaceError) as exc:
        raise DatabaseUnavailable(_brief(exc)) from exc
    except (psycopg2.errors.InsufficientPrivilege, psycopg2.errors.UndefinedTable,
            psycopg2.errors.UndefinedColumn, psycopg2.errors.InvalidSchemaName,
            psycopg2.errors.ReadOnlySqlTransaction) as exc:
        raise DatabaseUnavailable("%s (to find the cause, do: venv/bin/python manage.py check)"
                                  % _brief(exc)) from exc
    except BaseException:
        try:
            conn.rollback()
            broken = False
        except psycopg2.Error:
            pass
        raise
    finally:
        _put(conn, broken)


@contextmanager
def get_db():
    """A cursor (rows are dicts) in one transaction: commit on success, else roll back."""
    if not _ready:
        migrate()
    with _transaction() as cur:
        yield cur


class _Leased:
    """A pooled connection for code that brings its own SQL: close() gives it back."""

    def __init__(self):
        self._conn = _get()

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            idle = psycopg2.extensions.TRANSACTION_STATUS_IDLE
            _put(conn, broken=bool(conn.closed) or conn.get_transaction_status() != idle)


def lease() -> _Leased:
    """For services/theater_access.py. Everything else uses get_db()."""
    return _Leased()


def query(sql: str, params=()) -> list[dict]:
    with get_db() as cur:
        cur.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]


def execute(sql: str, params=()) -> int:
    """Run one write; returns how many rows it touched."""
    with get_db() as cur:
        cur.execute(sql, params)
        return cur.rowcount


def migrate() -> None:
    """Create this app's schema and tables. Runs once per process, at the first
    use: every statement in schema.sql is IF NOT EXISTS."""
    global _ready
    with _migrate_lock:
        if _ready:
            return
        with open(os.path.join(os.path.dirname(__file__), "schema.sql"), encoding="utf-8") as fh:
            ddl = fh.read()
        with _transaction() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext('ptpwatchdog:migrate'))")
            # Looked up first: CREATE SCHEMA IF NOT EXISTS needs CREATE on the
            # database even when the schema is there.
            cur.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (_schema,))
            if not cur.fetchone():
                cur.execute("CREATE SCHEMA %s" % ident(_schema))
            cur.execute(ddl)
        _ready = True
        logger.info("database ready, schema %s", _schema)


_SIGN_IN = (("users", ("SELECT",)), ("app_sessions", ("SELECT", "INSERT", "UPDATE", "DELETE")))
ACCESS_LIST = (("app_access_check", ("SELECT",)), ("app_registry", ("SELECT", "INSERT", "UPDATE")))


def problems(auth_schema: str, tables=_SIGN_IN) -> list[str]:
    """What is missing for sign-in and for our own tables, as lines with the
    GRANT to run. Changes nothing. Raises DatabaseUnavailable when it can't connect."""
    out = []
    with _transaction() as cur:
        def one(sql, *params):
            cur.execute(sql, params)
            return next(iter(cur.fetchone().values()))
        role, name = one("SELECT current_user"), one("SELECT current_database()")
        own = one("SELECT to_regnamespace(%s)::text", ident(_schema))
        if own is None and not one("SELECT has_database_privilege(current_database(), 'CREATE')"):
            out.append('GRANT CREATE ON DATABASE "%s" TO "%s";' % (name, role))
        elif own is not None and not one("SELECT has_schema_privilege(%s, 'USAGE, CREATE')"
                                         " AND has_schema_privilege(%s, 'CREATE')", _schema, _schema):
            out.append('ALTER SCHEMA %s OWNER TO "%s";' % (ident(_schema), role))
        q = ident(auth_schema)
        if one("SELECT to_regnamespace(%s)::text", q) is None:
            out.append("There is no schema %s (AUTH_DB_SCHEMA). 321Theater makes this schema." % auth_schema)
        elif not one("SELECT has_schema_privilege(%s, 'USAGE')", auth_schema):
            out.append('GRANT USAGE ON SCHEMA %s TO "%s";' % (q, role))
        else:
            for table, rights in tables:
                full = "%s.%s" % (q, table)
                if one("SELECT to_regclass(%s)::text", full) is None:
                    out.append("There is no table %s. 321Theater makes this table." % full)
                elif not all([one("SELECT has_table_privilege(%s, %s)", full, r) for r in rights]):
                    out.append('GRANT %s ON %s TO "%s";' % (", ".join(rights), full, role))
    return out
