"""
Read-only lookups in the shared <AUTH_DB_SCHEMA>.users directory (owned by
321Theater; PTPWatchdog never writes it).

The rule below is used until an admin switches 321Theater's access list on
(services/access.py), and can go when no machine needs it any more:

  is_app_user    may sign in and look: overview, listeners, PTP events
  is_app_admin   may also change things: network, listeners, settings, and see
                 who signed in and changed what
They are independent, as in the sister apps: an admin needs both. An account
that is locked, or waits for approval, in 321Theater gets nothing.
"""
from __future__ import annotations

from flask import current_app
from werkzeug.security import check_password_hash, generate_password_hash

from app import db

# Unknown names are checked against this, so a miss takes as long as a wrong password.
_DUMMY_HASH = generate_password_hash("__ptpwatchdog_dummy_not_a_password__")
_FLAGS = ("is_readonly", "is_app_user", "is_app_admin", "is_locked", "pending_approval",
          "must_change_password")
_COLS = "id, username, password_hash, display_name, role, " + ", ".join(_FLAGS)


def _one(column: str, value) -> dict | None:
    rows = db.query("SELECT %s FROM %s.users WHERE %s = %%s LIMIT 1"
                    % (_COLS, db.ident(current_app.config["AUTH_DB_SCHEMA"]), column), (value,))
    if not rows:
        return None
    user = rows[0]
    for key in _FLAGS:
        user[key] = bool(user[key])
    user["display_name"] = user["display_name"] or user["username"]
    return user


def by_id(user_id: int) -> dict | None:
    return _one("id", user_id)


def verify(username: str, password: str) -> dict | None:
    user = _one("username", username)
    ok = check_password_hash((user or {}).get("password_hash") or _DUMMY_HASH, password)
    return user if user and ok else None


def denied(user: dict) -> str:
    """Why this account may not use PTPWatchdog, or ''."""
    if user["is_locked"]:
        return "This account is locked. Speak to an administrator of 321Theater."
    if user["pending_approval"]:
        return "This account has no approval in 321Theater at this time."
    if not user["is_app_user"]:
        return "Your account does not have access to PTPWatchdog. An administrator can give you access in 321Theater."
    return ""
