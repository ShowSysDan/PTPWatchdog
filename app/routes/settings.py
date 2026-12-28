"""Settings page (admins): the app settings in app/services/settings.py.
Secret values are never rendered."""
from __future__ import annotations

import logging

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.routes.auth import actor, admin_required
from app.services import access, kuma, live, settings, watcher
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
                           is_set=is_set, access=access.summary(g.user["id"]), syslog_error=syslog_error(),
                           kuma_error=watcher.overall_kuma_error())


@settings_bp.post("/settings")
@admin_required
def settings_save():
    changed, errors = settings.save(request.form, actor())
    if errors:
        for message in errors.values():
            flash(message, "error")
        flash("The settings are not saved.", "error")
        return settings_page(errors=errors, submitted=request.form), 400
    if changed:
        audit.info("SETTINGS_CHANGE %s actor=%s", settings.describe_change(changed), actor())
        live.refresh()
        flash("The settings are saved.", "info")
    else:
        flash("There are no changes.", "info")
    return redirect(url_for("settings.settings_page"))


@settings_bp.post("/settings/access-list")
@admin_required
def access_list_on():
    try:
        access.switch_on(g.user["id"], actor())
    except ValueError as exc:
        flash(str(exc), "error")
    else:
        audit.warning("ACCESS_LIST_ON actor=%s", actor())
        flash("PTPWatchdog uses the access list of 321Theater.", "info")
    return redirect(url_for("settings.settings_page"))


@settings_bp.post("/settings/syslog-test")
@admin_required
def syslog_test():
    v = settings.load()
    audit.warning("SYSLOG_TEST actor=%s (a test line from the Settings page)", actor())
    if not v["syslog_enabled"]:
        flash("Syslog is off. The test line is only in the event log.", "error")
    else:
        flash("PTPWatchdog sent a SYSLOG_TEST line to %s. Make sure that the server received it." % (
            "%s:%d over %s" % (v["syslog_host"], v["syslog_port"], v["syslog_protocol"].upper())
            if v["syslog_host"] else "the syslog of this machine"), "info")
    return redirect(url_for("settings.settings_page"))


@settings_bp.post("/settings/kuma-test")
@admin_required
def kuma_test():
    test_kuma(None, "the overall monitor")
    return redirect(url_for("settings.settings_page"))


def test_kuma(listener_id, name: str) -> None:
    """Also used by the listener pages."""
    error = watcher.test_kuma(listener_id)
    audit.warning("KUMA_TEST monitor=%r result=%r actor=%s", name, error or "sent", actor())
    if error:
        flash("PTPWatchdog did not send the test alert for %s: %s." % (name, error), "error")
    else:
        flash("Uptime Kuma accepted the test alert for %s. The monitor shows the true status again after %d "
              "seconds. Make sure that you receive the notification. Uptime Kuma sends no notification if the "
              "monitor was down before the test. If the monitor has retries, the notification is late or stays out." % (name, kuma.TEST_S), "info")
