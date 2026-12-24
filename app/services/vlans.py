"""
The VLAN records in PostgreSQL. The root helper makes and keeps the interfaces
from its own file, which must work at boot without the database. After every
change made here its list is copied into the vlans table, so the table has what
a replacement machine needs. Nothing goes from the table to the helper unless
an admin asks for it on the Network page.
"""
from __future__ import annotations

import logging
import time

from app import db
from app.services import netclient

logger = logging.getLogger("ptpwatchdog.vlans")
_due = True                              # also at every start: covers an upgrade


def copy() -> None:
    """Helper -> database. Adds and updates; only forget() deletes. Tried again
    by live.py when the database or the helper was down."""
    global _due
    _due = True
    net = netclient.status()
    if net["error"]:
        return
    try:
        with db.get_db() as cur:
            for v in net["vlans"]:
                cur.execute(
                    "INSERT INTO vlans (name, parent, vlan_id, mode, address, updated_at)"
                    " VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (name) DO UPDATE SET"
                    " parent = excluded.parent, vlan_id = excluded.vlan_id, mode = excluded.mode,"
                    " address = excluded.address, updated_at = excluded.updated_at",
                    (v["name"], v["parent"], v["vlan_id"], v["mode"], v.get("address") or "", time.time()))
        _due = False
    except db.DatabaseUnavailable as exc:
        logger.warning("the VLAN records could not be updated yet: %s", exc)


def copy_if_due() -> None:
    if _due:
        copy()


def missing(net: dict) -> list[dict]:
    """In the database, but not on this machine."""
    if net["error"]:
        return []
    here = {v["name"] for v in net["vlans"]}
    return [v for v in db.query("SELECT * FROM vlans ORDER BY vlan_id, name") if v["name"] not in here]


def forget(name: str) -> None:
    """Delete the record, and the listener on that interface with it."""
    with db.get_db() as cur:
        cur.execute("DELETE FROM listeners WHERE interface = %s", (name,))
        cur.execute("DELETE FROM vlans WHERE name = %s", (name,))
