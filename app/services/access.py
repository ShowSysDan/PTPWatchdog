"""
Who may use PTPWatchdog: 321Theater's access list (its APP_ACCESS_GUIDE.md,
321Theater 3.110.0 and later). theater_access.py is 321Theater's own client,
copied unchanged: replace the file to update it, don't edit it.

  * register: this app's row in <AUTH_DB_SCHEMA>.app_registry, at every start.
    Tried again by live.py, also when the address of the web UI changes.
  * check: <AUTH_DB_SCHEMA>.app_access_check for the signed-in account, on every
    request (routes/auth.py). Answers are kept for 30 s in memory, never in the
    session. No answer from the database = DatabaseUnavailable = 503.

A newly registered app has no users. So that an update locks nobody out, the old
rule (auth_service.denied) stays in force until an admin, who must be on the list
as an admin, switches the list on from the Settings page. There is no way back in
the app: from then on 321Theater decides.
"""
from __future__ import annotations

import logging
import threading
import time

from app import db
from app.__version__ import __version__
from app.services import egress
from app.services.theater_access import Access, AccessUnavailable, TheaterAccess

logger = logging.getLogger("ptpwatchdog.access")

SWITCH = "access_list"                   # in our settings table, not on the settings form
RETRY_S = 60.0                           # after a failed registration
_lock = threading.Lock()
_key = _schema = _public_url = ""
_port = 0
_client: TheaterAccess | None = None
_registered_url: str | None = None       # None = not registered since the start
_next_try = 0.0
_enforced = False                        # only ever goes on, so one "yes" is enough
_said = ""


def _say_once(record) -> bool:
    """The client logs every failed registration: only the first of a row is
    news, or an older 321Theater would fill the journal."""
    global _said
    text, before = record.getMessage(), _said
    _said = text
    return text != before


logging.getLogger("theater_access").addFilter(_say_once)


def config_problem(key: str, schema: str, url: str) -> str:
    """What is wrong with our lines in .env, or ''. Also for manage.py."""
    try:
        TheaterAccess(None, key, "PTPWatchdog", shared_schema=schema)
    except ValueError as exc:
        return "THEATER_APP_KEY or AUTH_DB_SCHEMA (.env) is not correct. %s" % exc
    if url and not url.startswith(("http://", "https://")):
        return "PTPWATCHDOG_URL (.env) must start with http:// or https://"
    return ""


def start(app) -> None:
    global _key, _schema, _public_url, _port, _client, _registered_url, _next_try, _enforced
    _key, _schema = app.config["THEATER_APP_KEY"], app.config["AUTH_DB_SCHEMA"]
    _public_url, _port = app.config["PUBLIC_URL"], app.config["WEB_PORT"]
    _client, _registered_url, _next_try, _enforced = None, None, 0.0, False
    problem = config_problem(_key, _schema, _public_url)
    if problem:                          # never a cause to stop the monitoring
        logger.error("%s", problem)
    keep_registered()


def _url() -> str:
    if _public_url.startswith(("http://", "https://")):
        return _public_url
    address = egress.address()
    return "http://%s:%d" % (address, _port) if address else ""


def _build(url: str) -> TheaterAccess:
    return TheaterAccess(db.lease, _key, "PTPWatchdog", url=url, version=__version__, shared_schema=_schema,
                         description="Monitors the PTP clocks of the Dante networks and tells Uptime Kuma.")


def keep_registered(now: bool = False) -> bool:
    """Register, unless that is done and our address is still the same. Never
    raises. now: don't wait for RETRY_S."""
    global _client, _registered_url, _next_try, _said
    with _lock:
        url = _url()
        if _registered_url is not None and url in ("", _registered_url):
            return True
        if not now and time.monotonic() < _next_try:
            return False
        _next_try = time.monotonic() + RETRY_S
        try:
            client = _build(url)
        except ValueError:               # start() has said so
            return False
        _client = _client or client
        if not client.register():
            return False
        _client, _registered_url, _next_try, _said = client, url, 0.0, ""
        logger.info("registered in 321Theater's list as %s, address %s", _key, url or "not known")
        return True


def enforced() -> bool:
    global _enforced
    if not _enforced:
        _enforced = bool(db.query("SELECT 1 FROM settings WHERE key = %s AND value = '1'", (SWITCH,)))
    return _enforced


def _forget_registration() -> None:
    global _registered_url
    with _lock:
        _registered_url = None


def check(user_id: int, fresh: bool = False) -> Access:
    if _client is None:
        raise db.DatabaseUnavailable("the access list can't be read: " + config_problem(_key, _schema, ""))
    try:
        answer = _client.check(user_id, fresh)
        if answer.must_change_password and not fresh:      # perhaps changed just now
            answer = _client.check(user_id, fresh=True)
        return answer
    except AccessUnavailable as exc:
        raise db.DatabaseUnavailable("the access list can't be read: %s (to find the cause, do: "
                                     "venv/bin/python manage.py check)" % exc) from exc


def denied(answer: Access) -> str:
    """Why this account may not use PTPWatchdog, or ''."""
    if not answer.allowed:
        return {
            "locked": "This account is locked. Speak to an administrator of 321Theater.",
            "pending": "This account has no approval in 321Theater at this time.",
        }.get(answer.reason, "Your account does not have access to PTPWatchdog. An administrator can give you "
                             "access in 321Theater.")
    if answer.must_change_password:
        return "Your password is temporary. Open 321Theater and set a new password. Then come back to PTPWatchdog."
    return ""


def switch_on(user_id: int, actor: str) -> None:
    """From now on the list decides. ValueError when that would lock out the
    admin who asks."""
    global _enforced
    answer = check(user_id, fresh=True)
    if answer.allowed and denied(answer):            # a temporary password
        raise ValueError(denied(answer))
    if not answer.allowed or not answer.is_admin:
        raise ValueError("Your account is not an admin in the access list. If PTPWatchdog used the list, you could "
                         "not make changes. In 321Theater, give your account App Admin and access to PTPWatchdog.")
    db.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (%s, '1', %s, %s)"
               " ON CONFLICT (key) DO UPDATE SET value = excluded.value,"
               " updated_at = excluded.updated_at, updated_by = excluded.updated_by",
               (SWITCH, time.time(), actor))
    _enforced = True


def summary(user_id: int) -> dict:
    """For the Settings page. refused: who can sign in now and could not with the list."""
    if enforced():
        return {"enforced": True}
    out = {"enforced": False, "error": "", "refused": [], "mine": False, "why": ""}
    keep_registered(now=True)
    try:
        answer = check(user_id, fresh=True)
        if answer.reason == "unknown":                 # removed from the list there: add it again
            _forget_registration()
            keep_registered(now=True)
            answer = check(user_id, fresh=True)
        out["why"] = denied(answer) if answer.allowed else ""
        out["mine"] = not denied(answer) and answer.is_admin
        q = db.ident(_schema)
        out["refused"] = [r["username"] for r in db.query(
            "SELECT u.username FROM {0}.users u LEFT JOIN {0}.app_access_check a"
            " ON a.user_id = u.id AND a.app_key = %s"
            " WHERE u.is_app_user = 1 AND COALESCE(u.is_locked, 0) = 0 AND COALESCE(u.pending_approval, 0) = 0"
            " AND COALESCE(a.can_access, 0) <> 1 ORDER BY lower(u.username)".format(q), (_key,))]
    except db.DatabaseUnavailable as exc:
        logger.warning("%s", exc)
        out["error"] = "PTPWatchdog cannot read the access list"
    if not out["error"] and _registered_url is None:
        out["error"] = "PTPWatchdog cannot add its name to the list of applications"
    return out
