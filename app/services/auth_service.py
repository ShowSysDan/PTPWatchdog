"""
PTPWatchdog's own accounts, in its SQLite file. It stands alone on purpose:
the shared family directory (PostgreSQL) being down must not keep anyone out
of the box that watches the network. Two kinds: admin (can change things) and
viewer (can look). Passwords are Werkzeug scrypt hashes.
"""
from __future__ import annotations

import re
import secrets
import time

from werkzeug.security import check_password_hash, generate_password_hash

from app import db

MIN_PASSWORD = 10
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
# Unknown usernames are checked against this, so a miss takes as long as a
# wrong password (no user enumeration by timing).
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def check_password_rules(password: str) -> None:
    if not MIN_PASSWORD <= len(password) <= 200:
        raise ValueError("The password must be at least %d characters." % MIN_PASSWORD)


def users() -> list[dict]:
    return db.query("SELECT id, username, is_admin, created_at FROM users ORDER BY username")


def get(user_id) -> dict | None:
    rows = db.query("SELECT * FROM users WHERE id = ?", (user_id,))
    return rows[0] if rows else None


def verify(username: str, password: str) -> dict | None:
    rows = db.query("SELECT * FROM users WHERE username = ?", (username,))
    ok = check_password_hash(rows[0]["password_hash"] if rows else _DUMMY_HASH, password)
    return rows[0] if rows and ok else None


def create(username: str, password: str, is_admin: bool) -> None:
    if not _USER_RE.match(username):
        raise ValueError("A username is 1 to 64 letters, digits or . _ @ -")
    check_password_rules(password)
    if db.query("SELECT 1 FROM users WHERE username = ?", (username,)):
        raise ValueError("There already is a user %s." % username)
    db.execute("INSERT INTO users (username, password_hash, is_admin, session_stamp, created_at)"
               " VALUES (?, ?, ?, ?, ?)",
               (username, generate_password_hash(password), int(is_admin), secrets.token_hex(8), time.time()))


def set_password(user_id: int, password: str) -> str:
    """Also signs the account out everywhere; returns the new session stamp."""
    check_password_rules(password)
    stamp = secrets.token_hex(8)
    db.execute("UPDATE users SET password_hash = ?, session_stamp = ? WHERE id = ?",
               (generate_password_hash(password), stamp, user_id))
    return stamp


def _keep_one_admin(conn) -> None:
    if not conn.execute("SELECT 1 FROM users WHERE is_admin = 1").fetchone():
        raise ValueError("There must be at least one admin.")


def set_admin(user_id: int, is_admin: bool) -> None:
    with db.get_db() as conn:
        conn.execute("UPDATE users SET is_admin = ? WHERE id = ?", (int(is_admin), user_id))
        _keep_one_admin(conn)


def delete(user_id: int) -> None:
    with db.get_db() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        _keep_one_admin(conn)
