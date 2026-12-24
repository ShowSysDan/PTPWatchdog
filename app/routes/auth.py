"""
Sign-in with PTPWatchdog's own accounts, and the app-wide before_request hooks.

  * The session is a signed cookie holding the user id and the account's
    session stamp. The account is read on every request, so a deleted account,
    a removed admin right or a changed password counts at once.
  * Every POST carries the session's CSRF token (hidden form field, or the
    X-CSRF-Token header).
  * There is no "first visitor becomes admin" page: this app can change the
    machine's network. The first admin is made on the server (install.sh, or
    manage.py create-admin).
"""
from __future__ import annotations

import logging
import secrets
from functools import wraps

from flask import (Blueprint, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)

from app.extensions import limiter
from app.services import auth_service

auth_bp = Blueprint("auth", __name__)
audit = logging.getLogger("ptpwatchdog.audit")

_PUBLIC_ENDPOINTS = frozenset({"auth.login", "auth.login_post", "main.healthz", "static"})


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


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not g.user["is_admin"]:
            audit.warning("DENIED action=%s actor=%s reason=not_admin", request.endpoint, actor())
            abort(403, "Only an admin can do this.")
        return f(*args, **kwargs)
    return wrapper


def init_auth(app) -> None:

    @app.before_request
    def _check_login():
        g.user = None
        uid = session.get("uid")
        if uid is not None:
            user = auth_service.get(uid)
            if user and secrets.compare_digest(user["session_stamp"], session.get("stamp", "")):
                g.user = user
        if g.user or (request.endpoint or "") in _PUBLIC_ENDPOINTS:
            return None
        if _wants_json():
            return jsonify({"error": "Sign-in required"}), 401
        return redirect(url_for("auth.login", next=request.full_path.rstrip("?")
                                if request.method == "GET" else None))

    @app.before_request
    def _csrf_check():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return None
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        expected = session.get("_csrf_token") or ""
        if expected and secrets.compare_digest(sent.encode(), expected.encode()):
            return None
        if request.endpoint == "auth.login_post":
            flash("The sign-in form expired. Please try again.", "error")
            return redirect(url_for("auth.login"))
        abort(400, "The form expired. Go back, reload the page and try again.")

    @app.context_processor
    def _inject_auth():
        return {"user": g.get("user"), "csrf_token": csrf_token,
                "can_manage": bool((g.get("user") or {}).get("is_admin"))}


def _sign_in(user: dict, stamp: str | None = None) -> None:
    session.clear()
    session.permanent = True
    session["uid"] = user["id"]
    session["stamp"] = stamp or user["session_stamp"]
    session["_csrf_token"] = secrets.token_hex(32)


# ---- sign in and out ---------------------------------------------------------------

@auth_bp.get("/login")
@limiter.limit("60 per minute")
def login():
    if g.user:
        return redirect(url_for("main.dashboard"))
    return render_template("login.html", next=safe_next(request.args.get("next", "")),
                           no_users=not auth_service.users())


@auth_bp.post("/login")
@limiter.limit("15 per minute")
def login_post():
    username = request.form.get("username", "").strip()
    next_url = safe_next(request.form.get("next", ""))
    user = auth_service.verify(username, request.form.get("password", ""))
    if not user:
        audit.warning("LOGIN_FAIL user=%r ip=%s", username[:64], request.remote_addr)
        flash("Invalid username or password.", "error")
        return render_template("login.html", next=next_url, no_users=not auth_service.users()), 401
    _sign_in(user)
    audit.info("LOGIN user=%s ip=%s", user["username"], request.remote_addr)
    return redirect(next_url or url_for("main.dashboard"))


@auth_bp.post("/logout")
def logout():
    audit.info("LOGOUT user=%s", actor())
    session.clear()
    flash("You are signed out.", "info")
    return redirect(url_for("auth.login"))


# ---- accounts ------------------------------------------------------------------------

@auth_bp.get("/account")
def account():
    return render_template("account.html", users=auth_service.users() if g.user["is_admin"] else [],
                           min_password=auth_service.MIN_PASSWORD)


@auth_bp.post("/account/password")
@limiter.limit("15 per minute")
def change_password():
    if not auth_service.verify(g.user["username"], request.form.get("current", "")):
        flash("Your current password is not right.", "error")
    elif request.form.get("new", "") != request.form.get("again", ""):
        flash("The two new passwords did not match.", "error")
    else:
        try:
            stamp = auth_service.set_password(g.user["id"], request.form.get("new", ""))
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            _sign_in(g.user, stamp)
            audit.info("PASSWORD_CHANGE user=%s actor=%s", actor(), actor())
            flash("Password changed. Any other browser signed in as you is signed out.", "info")
    return redirect(url_for("auth.account"))


@auth_bp.post("/users/add")
@admin_required
def user_add():
    name = request.form.get("username", "").strip()
    is_admin = bool(request.form.get("is_admin"))
    try:
        auth_service.create(name, request.form.get("password", ""), is_admin)
    except ValueError as exc:
        flash(str(exc), "error")
    else:
        audit.info("USER_ADD user=%s admin=%s actor=%s", name, is_admin, actor())
        flash("Added %s." % name, "info")
    return redirect(url_for("auth.account"))


@auth_bp.post("/users/<int:user_id>/<any(admin, viewer, password, remove):action>")
@admin_required
def user_change(user_id, action):
    target = auth_service.get(user_id) or abort(404)
    try:
        if action == "password":
            stamp = auth_service.set_password(user_id, request.form.get("password", ""))
            if user_id == g.user["id"]:
                _sign_in(g.user, stamp)
        elif action == "remove":
            auth_service.delete(user_id)
        else:
            auth_service.set_admin(user_id, action == "admin")
    except ValueError as exc:
        flash(str(exc), "error")
    else:
        audit.info("USER_%s user=%s actor=%s", action.upper(), target["username"], actor())
        flash("Done: %s." % target["username"], "info")
    return redirect(url_for("auth.account"))
