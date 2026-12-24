"""
Flask sessions in the family's shared <AUTH_DB_SCHEMA>.app_sessions table:
signing in to one family app signs you in here, and signing out of one signs
you out of all of them. Same contract as PortPatrol's session_service.py:

  * the "session" cookie holds only a random id, the rest is in PostgreSQL;
  * an id the server doesn't know is never adopted, and signing in gives a new one;
  * it lasts 12 h from the last real change. Refreshing our own verdict (every
    5 minutes) is not one, so an open live page can't keep a session alive;
  * a session nobody signed in to (the sign-in form) lasts 1 h;
  * expires_at is naive UTC, as every sister app writes it.

Fail closed: when the table can't be read, routes/auth.py answers 503.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone

from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

from app import db

logger = logging.getLogger("ptpwatchdog.sessions")

_SID_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
ANON_LIFETIME = timedelta(hours=1)
VERDICT_KEY = "ptpwatchdog"
_REFRESH_ONLY = frozenset({VERDICT_KEY, "username", "display_name"})
_table = ""


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class DBSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None, new=False, unavailable="", expires_at=None):
        def changed(s):
            s.modified = True
        super().__init__(initial, changed)
        self.sid = sid or secrets.token_urlsafe(32)
        self.new, self.modified = new, False
        self.unavailable = unavailable       # why the table could not be read
        self.loaded, self.expires_at = dict(initial or {}), expires_at


class DBSessionInterface(SessionInterface):
    def open_session(self, app, request):
        sid = request.cookies.get(app.config["SESSION_COOKIE_NAME"], "")
        if request.path.startswith("/static/") or request.path == "/healthz" or not _SID_RE.match(sid):
            return DBSession(new=True)
        try:
            rows = db.query("SELECT data, expires_at FROM %s WHERE sid = %%s" % _table, (sid,))
        except db.DatabaseUnavailable as exc:
            return DBSession(unavailable=str(exc) or "unavailable")
        if not rows or rows[0]["expires_at"] < utcnow():
            return DBSession(new=True)
        try:
            data = json.loads(rows[0]["data"] or "{}")
        except ValueError:
            data = None
        if not isinstance(data, dict):
            return DBSession(new=True)
        return DBSession(data, sid=sid, expires_at=rows[0]["expires_at"])

    def _expiry(self, app, session):
        if not session.get("user_id"):
            return utcnow() + ANON_LIFETIME
        changed = {k for k in set(session) | set(session.loaded)
                   if session.get(k) != session.loaded.get(k)}
        if not session.new and session.expires_at and changed <= _REFRESH_ONLY:
            return session.expires_at
        return utcnow() + app.permanent_session_lifetime

    def save_session(self, app, session, response):
        if session.unavailable or not session.modified:
            return
        name = app.config["SESSION_COOKIE_NAME"]
        domain, path = self.get_cookie_domain(app), self.get_cookie_path(app)
        try:
            if not session:                            # cleared: signed out everywhere
                delete(session.sid)
                response.delete_cookie(name, domain=domain, path=path)
                return
            expires = self._expiry(app, session)
            values = (session.get("user_id"), json.dumps(dict(session), default=str), expires, session.sid)
            if session.new:
                db.execute("INSERT INTO %s (user_id, data, expires_at, sid, last_seen)"
                           " VALUES (%%s, %%s, %%s, %%s, CURRENT_TIMESTAMP)" % _table, values)
            elif not db.execute("UPDATE %s SET user_id = %%s, data = %%s, expires_at = %%s,"
                                " last_seen = CURRENT_TIMESTAMP WHERE sid = %%s" % _table, values):
                return              # signed out in another app meanwhile: don't bring it back
        except db.DatabaseUnavailable as exc:
            logger.error("session not saved: %s", exc)
            return
        response.set_cookie(name, session.sid, expires=expires.replace(tzinfo=timezone.utc),
                            httponly=self.get_cookie_httponly(app), domain=domain, path=path,
                            secure=self.get_cookie_secure(app), samesite=self.get_cookie_samesite(app))


def delete(sid: str) -> None:
    db.execute("DELETE FROM %s WHERE sid = %%s" % _table, (sid,))


def restart(session) -> None:
    """Empty the session and give it a new id; the old row is deleted now. For
    signing in (the id must change) and out (a message shown next must not
    save the signed-in session again)."""
    old = session.sid
    session.clear()
    delete(old)
    session.sid, session.new, session.modified = secrets.token_urlsafe(32), True, True


def prune_expired() -> None:
    """Hourly: rows past their expiry are dead for every family app."""
    if _table:
        db.execute("DELETE FROM %s WHERE expires_at < %%s" % _table, (utcnow(),))


def init(app) -> None:
    global _table
    _table = "%s.app_sessions" % db.ident(app.config["AUTH_DB_SCHEMA"])
    app.session_interface = DBSessionInterface()
