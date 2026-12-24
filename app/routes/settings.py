"""Settings page (admins): the app settings in app/services/settings.py.
Secret values are never rendered."""
from __future__ import annotations

import logging

from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.routes.auth import actor, admin_required
from app.services import settings, watcher
from app.services.syslog_service import syslog_error

settings_bp = Blueprint("settings", __name__)
audit = logging.getLogger("ptpwatchdog.audit")


def _groups():
    order = list(dict.fromkeys(s.group for s in settings.SPEC))
    return [(name, [s for s in settings.SPEC if s.group == name]) for name in order]


@settings_bp.get("/settings")
@admin_required
def settings_page(errors=None, submitted=None):
    values = dict(settings.load(force=True))
    is_set = {s.key: bool(values[s.key]) for s in settings.SPEC if s.secret}
    if submitted:                       # show what was typed next to the errors
        for spec in settings.SPEC:
            values[spec.key] = submitted.get(spec.key, "")
    return render_template("settings.html", groups=_groups(), values=values, errors=errors or {},
                           is_set=is_set, syslog_error=syslog_error(),
                           kuma_error=watcher.overall_kuma_error())


@settings_bp.post("/settings")
@admin_required
def settings_save():
    changed, errors = settings.save(request.form, actor())
    if errors:
        for message in errors.values():
            flash(message, "error")
        flash("Nothing was saved.", "error")
        return settings_page(errors=errors, submitted=request.form), 400
    if changed:
        audit.info("SETTINGS_CHANGE %s actor=%s", settings.describe_change(changed), actor())
        watcher.reload()
        flash("Saved.", "info")
    else:
        flash("Nothing changed.", "info")
    return redirect(url_for("settings.settings_page"))


@settings_bp.post("/settings/syslog-test")
@admin_required
def syslog_test():
    v = settings.load()
    audit.warning("SYSLOG_TEST actor=%s (a test line from the Settings page)", actor())
    if not v["syslog_enabled"]:
        flash("Syslog is turned off, so the test line only went to the event log.", "error")
    else:
        flash("Sent a SYSLOG_TEST line to %s. Check that it arrived." % (
            "%s:%d over %s" % (v["syslog_host"], v["syslog_port"], v["syslog_protocol"].upper())
            if v["syslog_host"] else "this machine's own syslog"), "info")
    return redirect(url_for("settings.settings_page"))
