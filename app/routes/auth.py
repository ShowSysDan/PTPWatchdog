"""
Sign-in with the family's shared accounts, and the app-wide before_request hooks.

  * A session may have been made by a sister app, so the flags in it are never
    trusted. PTPWatchdog keeps its own verdict in the session, and reads the
    account again when that is missing, someone else's or 5 minutes old, and
    for every change (anything but a GET).
  * 321Theater's access list decides who gets in and who is an admin, checked on
    every request (services/access.py). Until an admin has switched it on, the
    account's own is_app_user and is_app_admin do (services/auth_service.py). An
    account without access gets a page saying so and stays signed in to the
    other apps.
  * The shared tables can't be read: 503, never "signed out" or "let in".
  * Every POST carries the session's CSRF token (hidden form field, or the
    X-CSRF-Token header).
"""
from __future__ import annotations

import logging
import secrets
import time
from functools import wraps

from flask import (Blueprint, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)

from app.db import DatabaseUnavailable
from app.extensions import limiter
from app.services import access, auth_service, session_service
from app.services.session_service import VERDICT_KEY

auth_bp = Blueprint("auth", __name__)
audit = logging.getLogger("ptpwatchdog.audit")

_PUBLIC_ENDPOINTS = frozenset({"auth.login", "auth.login_post", "auth.logout", "main.healthz", "static"})
RECHECK_S = 300


def _wants_json() -> bool:
    return request.is_json or request.path.startswith("/api/")


def safe_next(value: str) -> str:
    """A local path to return to after sign-in, or '' (no open redirects).
    Browsers strip tab/CR/LF, so '/<TAB>/evil.com' would become '//evil.com'."""
    v = (value or "").strip()
    if (not v.startswith("/") or v.startswith("//") or "\\" in v
            or any(ord(c) < 32 or ord(c) == 127 for c in v)):
        return ""
    return v


def csrf_token() -> str:
    tok = session.get("_csrf_token")
    if not tok:
        tok = session["_csrf_token"] = secrets.token_hex(32)
    return tok


def actor() -> str:
    return (g.get("user") or {}).get("username", "-")


def is_admin() -> bool:
    return bool((g.get("user") or {}).get("is_admin"))


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not is_admin():
            audit.warning("DENIED action=%s actor=%s reason=not_admin", request.endpoint, actor())
            abort(403, "Only a PTPWatchdog admin can do this.")
        return f(*args, **kwargs)
    return wrapper


def _verdict(user: dict) -> dict:
    return {"uid": user["id"], "at": time.time(), "username": user["username"],
            "name": user["display_name"], "denied": auth_service.denied(user),
            "admin": user["is_app_admin"], "must_change_password": user["must_change_password"]}


def _current(fresh: bool = False) -> dict | None:
    """Our verdict on the signed-in account, or None when nobody is signed in."""
    uid = session.get("user_id")
    if not uid:
        return None
    v = session.get(VERDICT_KEY)
    if (not fresh and isinstance(v, dict) and v.get("uid") == uid
            and 0 <= time.time() - v.get("at", 0) < RECHECK_S):
        return v
    user = auth_service.by_id(uid)
    if user is None:                            # the account was deleted
        session_service.restart(session)
        return None
    v = _verdict(user)
    session[VERDICT_KEY] = v
    return v


def _access(v: dict, fresh: bool) -> tuple[str, bool]:
    """(why this account may not come in or '', is it an admin)"""
    if not access.enforced():
        return v["denied"], bool(v["admin"])
    answer = access.check(v["uid"], fresh)
    return access.denied(answer), answer.is_admin


def init_auth(app) -> None:

    @app.before_request
    def _check_login():
        g.user = None
        if getattr(session, "unavailable", ""):
            raise DatabaseUnavailable(session.unavailable)
        if (request.endpoint or "") in _PUBLIC_ENDPOINTS:
            return None
        change = request.method not in ("GET", "HEAD", "OPTIONS")
        v = _current(fresh=change)
        if v is None:
            if _wants_json():
                return jsonify({"error": "Sign-in required"}), 401
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")
                                    if request.method == "GET" else None))
        denied, admin = _access(v, fresh=change)
        if denied:
            if _wants_json():
                return jsonify({"error": denied}), 403
            return render_template("login.html", denied=denied), 403
        g.user = {"id": v["uid"], "username": v["username"], "name": v["name"], "is_admin": admin,
                  "must_change_password": v["must_change_password"] and not access.enforced()}
        return None

    @app.before_request
    def _csrf_check():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return None
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        expected = session.get("_csrf_token") or ""
        if expected and secrets.compare_digest(sent.encode("utf-8", "replace"), expected.encode()):
            return None
        if request.endpoint == "auth.login_post":
            flash("The sign-in form was open too long. Sign in again.", "error")
            return redirect(url_for("auth.login"))
        abort(400, "The page was open too long. Go back, reload the page and try again.")

    @app.context_processor
    def _inject_auth():
        return {"user": g.get("user"), "csrf_token": csrf_token, "can_manage": is_admin()}


@auth_bp.get("/login")
@limiter.limit("60 per minute")
def login():
    if _current():
        return redirect(url_for("main.dashboard"))
    return render_template("login.html", next=safe_next(request.args.get("next", "")))


@auth_bp.post("/login")
@limiter.limit("15 per minute")
def login_post():
    username = request.form.get("username", "").strip()
    next_url = safe_next(request.form.get("next", ""))
    user = auth_service.verify(username, request.form.get("password", ""))
    # Only after the password: the answer must not tell a stranger which accounts exist.
    denied, admin = _access(_verdict(user), fresh=True) if user else ("", False)
    if not user or denied:
        audit.warning("LOGIN_%s user=%r ip=%s", "DENIED" if denied else "FAIL", username[:64],
                      request.remote_addr)
        flash(denied or "The username or the password is incorrect.", "error")
        return render_template("login.html", next=next_url), 403 if denied else 401
    session_service.restart(session)
    session.permanent = True
    role = user["role"] or "user"
    # What the sister apps read from the shared session: the role under both names.
    # Not _role_checked_at: without it, 321Theater reads its other flags (document
    # viewer, ...) at the first request, not up to 5 minutes later.
    session.update(user_id=user["id"], username=user["username"], display_name=user["display_name"],
                   role=role, user_role=role, is_readonly=user["is_readonly"],
                   is_app_user=user["is_app_user"], is_app_admin=user["is_app_admin"],
                   must_change_password=user["must_change_password"],
                   _csrf_token=secrets.token_hex(32))
    session[VERDICT_KEY] = _verdict(user)
    audit.info("LOGIN user=%r ip=%s admin=%s", user["username"], request.remote_addr, admin)
    return redirect(next_url or url_for("main.dashboard"))


@auth_bp.post("/logout")
def logout():
    name = session.get("username")
    session_service.restart(session)
    if name:
        audit.info("LOGOUT user=%r", name)
    flash("You are signed out of PTPWatchdog and the other applications.", "info")
    return redirect(url_for("auth.login"))
