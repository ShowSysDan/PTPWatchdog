"""Overview, listener pages, the event log, and the status endpoints."""
from __future__ import annotations

import logging
import re
import time

import psycopg2.errors
from flask import (Blueprint, abort, flash, jsonify, redirect, render_template, request,
                   url_for)

from app import db
from app.routes.auth import actor, admin_required, is_admin
from app.routes.settings import test_kuma
from app.services import events, live, settings, watcher

main_bp = Blueprint("main", __name__)
audit = logging.getLogger("ptpwatchdog.audit")

_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$")


# How long Uptime Kuma can be told "up" (listener_ignore), in seconds.
IGNORE_FOR = {"1h": ("1 hour", 3600.0), "4h": ("4 hours", 14400.0), "12h": ("12 hours", 43200.0),
              "24h": ("24 hours", 86400.0), "7d": ("7 days", 604800.0),
              "on": ("Until I stop it", float("inf"))}


# ---- shared with routes/network.py ---------------------------------------------------

def check_label(label: str, but=None) -> str:
    label = re.sub(r"\s+", " ", (label or "").strip())
    if not _LABEL_RE.match(label):
        raise ValueError("A name must have 1 to 40 characters. Use letters, digits, spaces, periods, underscores and hyphens.")
    if db.query("SELECT 1 FROM listeners WHERE lower(label) = lower(%s) AND id IS DISTINCT FROM %s", (label, but)):
        raise ValueError("There is a different listener with the name %s." % label)
    return label


def check_kuma_url(raw: str):
    try:
        return settings.parse(settings.BY_KEY["kuma_url"], raw) or None
    except ValueError as exc:
        raise ValueError("The Uptime Kuma push URL %s." % exc)


def add_listener(label: str, interface: str, kuma_url) -> int:
    if not _IFACE_RE.match(interface or ""):
        raise ValueError("Select an interface.")
    try:
        new_id = db.query("INSERT INTO listeners (label, interface, kuma_url, created_at)"
                          " VALUES (%s, %s, %s, %s) RETURNING id",
                          (label, interface, kuma_url, time.time()))[0]["id"]
    except psycopg2.errors.UniqueViolation:
        raise ValueError("%s has a listener." % interface)
    audit.info("LISTENER_ADD label=%r interface=%s actor=%s", label, interface, actor())
    listeners_changed()
    return new_id


def listeners_changed() -> None:
    problem = live.refresh()
    if problem:
        flash("The change is saved, but the firewall rules are not updated. It is possible that the firewall blocks PTP: %s" % problem,
              "error")


# ---- view helpers --------------------------------------------------------------------

def _state(row: dict, snap: dict | None) -> tuple[str, str]:
    """(color, words) for a listener."""
    if not row["enabled"]:
        return "idle", "Paused"
    if snap is None or snap["status"] == "starting":
        return "idle", "Starting"
    if snap["status"] == "down":
        return "down", "Unstable"
    if snap["incidents"]:
        return "warn", "Stable, %d recent incident%s" % (snap["incidents"],
                                                         "" if snap["incidents"] == 1 else "s")
    return "ok", "Stable"


def _bars(counts) -> dict:
    counts = counts or [0] * 24
    top = max(counts)
    return {"total": sum(counts), "max": top,
            "bars": [{"n": n, "ago": 23 - i, "h": max(2.0, 26.0 * n / top) if n else 0}
                     for i, n in enumerate(counts)]}


def _rows() -> list[dict]:
    snaps, hourly = watcher.snapshot(), events.hourly_incidents()
    rows = db.query("SELECT * FROM listeners ORDER BY lower(label)")
    for r in rows:
        r["snap"] = snaps.get(r["id"]) if r["enabled"] else None
        r["state"], r["state_label"] = _state(r, r["snap"])
        r["ignored"] = bool(r["enabled"]) and watcher.ignored(r)
        r["ignore_forever"] = r["ignore_until"] == float("inf")
        r["bars"] = _bars(hourly.get(r["id"]))
    return rows


@main_bp.app_context_processor
def _watcher_state():
    return {"watcher_ok": watcher.healthy()}


# ---- pages ---------------------------------------------------------------------------

@main_bp.get("/")
def dashboard():
    rows = _rows()
    order = {"down": 0, "warn": 1, "ok": 2, "idle": 3}
    rows.sort(key=lambda r: (order[r["state"]], r["label"].lower()))
    fleet = [sum(col) for col in zip(*[[b["n"] for b in r["bars"]["bars"]] for r in rows])] or None
    return render_template("dashboard.html", rows=rows, fleet=_bars(fleet),
                           recent=events.search(level="problems", limit=8, audit=is_admin()),
                           overall_kuma=bool(settings.get("kuma_url")),
                           overall_kuma_error=watcher.overall_kuma_error())


def _listener(listener_id: int) -> dict:
    rows = db.query("SELECT * FROM listeners WHERE id = %s", (listener_id,))
    return rows[0] if rows else abort(404)


@main_bp.get("/listeners/<int:listener_id>")
def listener_page(listener_id, errors=None, submitted=None):
    _listener(listener_id)
    row = next(r for r in _rows() if r["id"] == listener_id)
    return render_template("listener.html", r=row, specs=settings.PER_LISTENER,
                           ignore_for=[(k, v[0]) for k, v in IGNORE_FOR.items()],
                           defaults=settings.load(), errors=errors or {}, submitted=submitted,
                           log=events.search(listener_id=listener_id, limit=50))


@main_bp.post("/listeners/add")
@admin_required
def listener_add():
    try:
        label = check_label(request.form.get("label"))
        new_id = add_listener(label, request.form.get("interface", "").strip(),
                              check_kuma_url(request.form.get("kuma_url")))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("network.network_page"))
    flash("The listener on %s is added." % request.form["interface"], "info")
    return redirect(url_for("main.listener_page", listener_id=new_id))


@main_bp.post("/listeners/<int:listener_id>/save")
@admin_required
def listener_save(listener_id):
    row, form, errors, new = _listener(listener_id), request.form, {}, {}
    try:
        new["label"] = check_label(form.get("label"), but=listener_id)
    except ValueError as exc:
        errors["label"] = str(exc)
    try:
        if form.get("kuma_url_clear"):
            new["kuma_url"] = None
        elif form.get("kuma_url", "").strip():
            new["kuma_url"] = check_kuma_url(form.get("kuma_url"))
    except ValueError as exc:
        errors["kuma_url"] = str(exc)
    for spec in settings.PER_LISTENER:          # empty = follow the default
        raw = form.get(spec.key, "").strip()
        try:
            new[spec.key] = None if raw == "" else settings.parse(spec, raw)
        except ValueError as exc:
            errors[spec.key] = "%s %s." % (spec.label, exc)
    if errors:
        for message in errors.values():
            flash(message, "error")
        return listener_page(listener_id, errors=errors, submitted=form), 400
    changed = {k: v for k, v in new.items() if v != row[k]}
    if changed:
        try:
            db.execute("UPDATE listeners SET %s WHERE id = %%s" % ", ".join('"%s" = %%s' % k for k in changed),
                       (*changed.values(), listener_id))
        except psycopg2.errors.UniqueViolation:
            abort(409, "A different listener has that name.")
        audit.info("LISTENER_CHANGE label=%r %s actor=%s", new["label"],
                   " ".join("%s=%s" % (k, "(changed)" if k == "kuma_url" else
                                       "default" if v is None else repr(v))
                            for k, v in changed.items()), actor())
        live.refresh()
        flash("The changes are saved.", "info")
    else:
        flash("There are no changes.", "info")
    return redirect(url_for("main.listener_page", listener_id=listener_id))


@main_bp.post("/listeners/<int:listener_id>/toggle")
@admin_required
def listener_toggle(listener_id):
    row = _listener(listener_id)
    db.execute("UPDATE listeners SET enabled = %s WHERE id = %s", (not row["enabled"], listener_id))
    audit.info("LISTENER_%s label=%r actor=%s", "PAUSE" if row["enabled"] else "RESUME",
               row["label"], actor())
    listeners_changed()
    if row["enabled"] and row["kuma_url"]:
        flash("The listener is paused. Also pause its monitor in Uptime Kuma. If you do not, the monitor goes down.", "info")
    return redirect(url_for("main.listener_page", listener_id=listener_id))


@main_bp.post("/listeners/<int:listener_id>/ignore")
@admin_required
def listener_ignore(listener_id):
    """Keep Uptime Kuma up for a while (tests, work on the network), or stop that.
    The monitoring, the event log and syslog go on as usual."""
    row, choice = _listener(listener_id), request.form.get("for", "")
    if choice != "stop" and choice not in IGNORE_FOR:
        abort(400, "Select a time from the list.")
    until = None if choice == "stop" else time.time() + IGNORE_FOR[choice][1]
    db.execute("UPDATE listeners SET ignore_until = %s WHERE id = %s", (until, listener_id))
    audit.warning("LISTENER_IGNORE%s label=%r for=%s actor=%s", "_STOP" if until is None else "",
                  row["label"], choice, actor())
    live.refresh()
    if until is None:
        flash("Uptime Kuma gets the true status of %s again." % row["label"], "info")
    else:
        flash("PTPWatchdog ignores %s for Uptime Kuma. The monitoring and the event log continue." % row["label"], "info")
    return redirect(url_for("main.listener_page", listener_id=listener_id))


@main_bp.post("/listeners/<int:listener_id>/kuma-test")
@admin_required
def listener_kuma_test(listener_id):
    test_kuma(listener_id, _listener(listener_id)["label"])
    return redirect(url_for("main.listener_page", listener_id=listener_id))


@main_bp.post("/listeners/<int:listener_id>/remove")
@admin_required
def listener_remove(listener_id):
    row = _listener(listener_id)
    db.execute("DELETE FROM listeners WHERE id = %s", (listener_id,))
    audit.info("LISTENER_REMOVE label=%r interface=%s actor=%s", row["label"], row["interface"], actor())
    listeners_changed()
    flash("The listener %s is removed. PTPWatchdog keeps its events and the interface %s."
          % (row["label"], row["interface"]), "info")
    return redirect(url_for("network.network_page"))


@main_bp.get("/events")
def events_page():
    args = request.args
    before = args.get("before", type=int)
    listener_id = args.get("listener", type=int)
    level = args.get("level", "")
    text = args.get("q", "").strip()[:100]
    rows = events.search(listener_id, level, text, before, limit=101, audit=is_admin())
    more = rows[99]["id"] if len(rows) > 100 else None
    return render_template("events.html", rows=rows[:100], more=more, before=before,
                           listener=listener_id, level=level, q=text,
                           listeners=db.query("SELECT id, label FROM listeners ORDER BY lower(label)"))


# ---- machine-readable -------------------------------------------------------------------

@main_bp.get("/api/status")
def api_status():
    out = []
    for r in _rows():
        out.append({"id": r["id"], "label": r["label"], "interface": r["interface"],
                    "enabled": bool(r["enabled"]), "state": r["state_label"],
                    "status": r["snap"]["status"] if r["snap"] else None,
                    "ignored": r["ignored"],
                    "message": r["snap"]["message"] if r["snap"] else "",
                    "domains": r["snap"]["domains"] if r["snap"] else []})
    return jsonify({"watching": watcher.healthy(), "listeners": out})


@main_bp.get("/healthz")
def healthz():
    """No sign-in, no details: is the watcher running?"""
    ok = watcher.healthy()
    return jsonify({"ok": ok}), 200 if ok else 503
