"""
theater_access.py: connect an app to the 321Theater user manager.

Copy this one file into your app. It uses only the standard library and your
own PostgreSQL driver (psycopg2 or psycopg 3, anything with %s parameters).
The guide is APP_ACCESS_GUIDE.md in the 321Theater repository.

    access = TheaterAccess(connect, 'crew-portal', 'Crew Portal')
    access.register()                    # when the app starts
    answer = access.check(user_id)       # at sign-in AND on each request
    answer.allowed, answer.is_admin, answer.reason

Two rules this file keeps, keep them too if you change it:
  * No answer from the database is never "yes": check() raises
    AccessUnavailable, and the Flask guard answers 503.
  * The rule itself lives in the database view. Don't copy it into your app.
"""
import logging
import re
import threading
import time
from collections import namedtuple

log = logging.getLogger('theater_access')

CLIENT_VERSION = 1
_KEY = re.compile(r'[a-z][a-z0-9_-]{1,39}')
_SCHEMA = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,62}')
_CACHE_MAX = 5000
_REGISTER_RETRY_S = 60

# reason: 'ok' | 'locked' | 'pending' | 'not_app_user' | 'no_access'
#         | 'unknown' (no such user, or this app is not in the list)
#         | 'must_change_password' (only from the Flask guard)
Access = namedtuple('Access', 'allowed is_admin reason must_change_password')
UNKNOWN = Access(False, False, 'unknown', False)


class AccessUnavailable(Exception):
    """The database did not answer. Refuse the request, never let it pass."""


class TheaterAccess:
    def __init__(self, connect, app_key, name, description='', url='', version='',
                 shared_schema='shared', cache_seconds=30):
        """connect: a function without arguments that returns an open database
        connection. It MUST have a connect timeout and a statement timeout of a
        few seconds: a host that does not answer would otherwise stop your app
        instead of giving a 503. It is closed after each use (with a pool,
        return a wrapper whose close() gives the connection back)."""
        if not _KEY.fullmatch(app_key):
            raise ValueError('app_key: 2 to 40 characters, a-z 0-9 _ -, first a letter')
        if not name.strip():
            raise ValueError('name is empty')
        if not _SCHEMA.fullmatch(shared_schema):
            raise ValueError('shared_schema is not a schema name')
        self.app_key = app_key
        self._row = (app_key, name.strip()[:80], description[:300], url[:300], str(version)[:40])
        self._connect = connect
        self._schema = shared_schema
        self._ttl = cache_seconds
        self._cache = {}
        self._lock = threading.Lock()
        self._registered = False
        self._next_try = 0.0

    def _run(self, sql, params, fetch):
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(sql, params)
            row = cur.fetchone() if fetch else None
            conn.commit()
            # Plain, Dict and RealDict cursors all end up as a tuple.
            return tuple(row.values()) if isinstance(row, dict) else tuple(row) if row else None
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def register(self):
        """Put this app in the list, or update its row. Safe to call from each
        worker process. Never raises: with the database down it returns False
        and check() tries again later. Gives nobody access."""
        self._next_try = time.monotonic() + _REGISTER_RETRY_S
        try:
            self._run(
                f'INSERT INTO "{self._schema}".app_registry AS r '
                '(app_key, name, description, url, version) VALUES (%s, %s, %s, %s, %s) '
                'ON CONFLICT (app_key) DO UPDATE SET name = EXCLUDED.name, '
                'description = EXCLUDED.description, url = EXCLUDED.url, '
                'version = EXCLUDED.version, last_seen_at = CURRENT_TIMESTAMP',
                self._row, False)
        except Exception as e:
            log.error('app %s not registered: %s', self.app_key, type(e).__name__)
            return False
        self._registered = True
        return True

    def check(self, user_id, fresh=False):
        """May this user (shared users.id) use this app? Pass fresh=True at
        sign-in: other answers can be up to cache_seconds old."""
        if not isinstance(user_id, int) or isinstance(user_id, bool):
            return UNKNOWN
        now = time.monotonic()
        if not self._registered and now >= self._next_try:
            self.register()
        if not fresh:
            with self._lock:
                hit = self._cache.get(user_id)
            if hit and now - hit[0] < self._ttl:
                return hit[1]
        try:
            row = self._run(
                'SELECT can_access, is_admin, reason, must_change_password '
                f'FROM "{self._schema}".app_access_check WHERE app_key = %s AND user_id = %s',
                (self.app_key, user_id), True)
        except Exception as e:
            raise AccessUnavailable(type(e).__name__) from e
        answer = Access(row[0] == 1, row[1] == 1, row[2], row[3] == 1) if row else UNKNOWN
        with self._lock:
            if len(self._cache) >= _CACHE_MAX:
                self._cache.clear()
            self._cache[user_id] = (now, answer)
        return answer

    def init_flask(self, app, public_endpoints=(), enforce=True):
        """Check each request of a signed-in user (session['user_id']).
        public_endpoints: endpoint names that skip the check, such as the
        sign-in, the sign-out and a health check. A signed-out visitor is not
        stopped here: your own login_required does that. A user with a
        temporary password is refused too (reason 'must_change_password').
        enforce=False only writes to the log who would be refused."""
        from flask import abort, g, request, session
        skip = {'static', *public_endpoints}

        @app.before_request
        def _theater_access_guard():
            g.app_access = UNKNOWN
            if request.endpoint in skip:
                return None
            # Shared sessions (SHARED_SESSIONS.md): the store could not be read.
            # That is not a signed-out visitor.
            if enforce and getattr(session, 'db_down', False):
                abort(503)
            uid = session.get('user_id')
            if uid is None:
                return None
            try:
                answer = self.check(uid)
                if answer.allowed and answer.must_change_password:
                    # Read again: the user can have set the new password just now.
                    answer = self.check(uid, fresh=True)
                    if answer.allowed and answer.must_change_password:
                        answer = Access(False, False, 'must_change_password', True)
                g.app_access = answer
            except AccessUnavailable as e:
                log.error('access check without an answer: %s', e)
                if enforce:
                    abort(503)
                return None
            if not g.app_access.allowed:
                log.warning('access refused app=%s user_id=%s reason=%s enforce=%s',
                            self.app_key, uid, g.app_access.reason, enforce)
                if enforce:
                    abort(403)
            return None
