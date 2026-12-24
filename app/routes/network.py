"""
Network page: VLAN interfaces, listeners on them, the management address and
the firewall. Every change is made (and validated again) by the root helper,
see services/netclient.py. Adding a VLAN adds its PTP listener in one step.
"""
from __future__ import annotations

import logging

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for

from app import db
from app.routes.auth import actor, admin_required
from app.routes.main import add_listener, check_kuma_url, check_label, listeners_changed
from app.services import netclient, watcher

network_bp = Blueprint("network", __name__)
audit = logging.getLogger("ptpwatchdog.audit")


def _page():
    return redirect(url_for("network.network_page"))


@network_bp.app_context_processor
def _pending_change():
    """Lets every page show an admin the banner to confirm a change."""
    def pending():
        try:
            return netclient.call("mgmt_pending", timeout=3)
        except netclient.HelperError:
            return None
    return {"pending_network_change": pending}


@network_bp.get("/network")
def network_page():
    net = netclient.status()
    listeners = {r["interface"]: r for r in db.query("SELECT * FROM listeners ORDER BY label")}
    for v in net["vlans"]:
        v["listener"] = listeners.get(v["name"])
    names = [i["name"] for i in net["interfaces"]]
    return render_template(
        "network.html", net=net, listeners=listeners,
        parents=[i for i in net["interfaces"] if i["can_carry_vlans"]],
        free=[i for i in net["interfaces"] if i["name"] not in listeners],
        orphans=[r for r in listeners.values() if r["interface"] not in names] if names else [],
        port=current_app.config["WEB_PORT"])


@network_bp.post("/network/vlans/add")
@admin_required
def vlan_add():
    f = request.form
    listen = bool(f.get("listen"))
    try:
        # Everything that can be refused is checked before the interface is made
        label = check_label(f.get("label")) if listen else ""
        kuma_url = check_kuma_url(f.get("kuma_url")) if listen else None
        try:
            vlan_id = int(f.get("vlan_id", ""))
        except ValueError:
            raise ValueError("The VLAN ID must be 1 to 4094.")
        made = netclient.call("vlan_add", parent=f.get("parent", ""), vlan_id=vlan_id,
                              mode=f.get("mode", ""), address=f.get("address", "").strip())
    except (ValueError, netclient.HelperError) as exc:
        flash(str(exc), "error")
        return _page()
    audit.info("VLAN_ADD name=%s mode=%s address=%s actor=%s", made["name"], f.get("mode"),
               made["detail"], actor())
    flash("Added %s: %s." % (made["name"], made["detail"]), "info")
    if listen:
        try:
            add_listener(label, made["name"], kuma_url)
        except ValueError as exc:
            flash("The interface was added, but its listener was not: %s" % exc, "error")
    return _page()


@network_bp.post("/network/vlans/<name>/save")
@admin_required
def vlan_save(name):
    mode, address = request.form.get("mode", ""), request.form.get("address", "").strip()
    try:
        done = netclient.call("vlan_update", name=name, mode=mode, address=address)
    except netclient.HelperError as exc:
        flash(str(exc), "error")
        return _page()
    audit.info("VLAN_CHANGE name=%s mode=%s address=%s actor=%s", name, mode, done["detail"], actor())
    flash("%s: %s." % (name, done["detail"]), "info")
    return _page()


@network_bp.post("/network/vlans/<name>/remove")
@admin_required
def vlan_remove(name):
    try:
        netclient.call("vlan_remove", name=name)
    except netclient.HelperError as exc:
        flash(str(exc), "error")
        return _page()
    db.execute("DELETE FROM listeners WHERE interface = ?", (name,))
    audit.info("VLAN_REMOVE name=%s actor=%s", name, actor())
    listeners_changed()
    flash("Removed %s and its listener. Its events stay in the log." % name, "info")
    return _page()


# ---- the management address ---------------------------------------------------------------

@network_bp.post("/network/management")
@admin_required
def mgmt_set():
    f = request.form
    address = f.get("address", "").strip()
    try:
        done = netclient.call("mgmt_set", address=address, gateway=f.get("gateway", "").strip(),
                              dns=f.get("dns", "").replace(",", " ").split())
    except netclient.HelperError as exc:
        flash(str(exc), "error")
        return _page()
    audit.warning("MGMT_CHANGE address=%s gateway=%s actor=%s confirm_within=%ds", address,
                  f.get("gateway", "").strip() or "none", actor(), done["confirm_seconds"])
    return render_template("network_changing.html", seconds=done["confirm_seconds"],
                           new_url="http://%s:%d/network" % (address.split("/")[0],
                                                            current_app.config["WEB_PORT"]))


@network_bp.post("/network/management/<any(confirm, revert):what>")
@admin_required
def mgmt_finish(what):
    try:
        netclient.call("mgmt_" + what)
    except netclient.HelperError as exc:
        flash(str(exc), "error")
        return _page()
    audit.warning("MGMT_%s actor=%s", what.upper(), actor())
    if what == "confirm":
        flash("Kept. The new management address is permanent.", "info")
        return _page()
    return render_template("network_changing.html", seconds=None, new_url=None)


@network_bp.post("/network/recheck")
@admin_required
def recheck():
    """Push the listeners to the helper again and reopen anything missing."""
    watcher.reload()
    try:
        netclient.sync_listen(force=True)
    except netclient.HelperError as exc:
        flash(str(exc), "error")
    else:
        flash("Firewall rules checked.", "info")
    return _page()
