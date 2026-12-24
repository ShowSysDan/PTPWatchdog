"""
Client for the root network helper (netd/ptpwatchdog_netd.py): one JSON
request per connection over its Unix socket. The helper validates everything
itself; this side only carries requests and errors.
"""
from __future__ import annotations

import json
import logging
import socket
import threading

from app.__version__ import __version__

logger = logging.getLogger("ptpwatchdog.net")

_path = ""


class HelperError(Exception):
    """The helper refused or failed; the text is for the page."""


class HelperDown(HelperError):
    """The helper can't be reached at all."""


def configure(path: str) -> None:
    global _path
    _path = path


def call(op: str, timeout: float = 45, **args):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(_path)
            s.sendall(json.dumps(dict(args, op=op)).encode() + b"\n")
            with s.makefile("rb") as fh:
                line = fh.readline()
        reply = json.loads(line)
    except (OSError, ValueError) as exc:
        raise HelperDown("The network helper does not answer (%s). On the server, do this command: "
                         "sudo systemctl status ptpwatchdog-netd" % (exc or type(exc).__name__)) from exc
    if not reply.get("ok"):
        raise HelperError(reply.get("error") or "unknown error")
    return reply["result"]


def status() -> dict:
    """The helper's view of the network, with "error" set when it is down."""
    try:
        out = call("status", timeout=15)
    except HelperError as exc:
        return {"error": str(exc), "interfaces": [], "vlans": [], "listen": [],
                "mgmt": {"pending": None}, "firewall": {}, "outdated": False}
    out["error"] = ""
    out["outdated"] = out.get("version") != __version__
    return out


# ---- telling the helper where the listeners are (it opens UFW for them) ----------

_sync_lock = threading.Lock()
_acked: list | None = None


def vlan_remove(name: str) -> None:
    """The helper also takes the VLAN off its listen list, so what it last
    acknowledged no longer holds, whatever the outcome."""
    global _acked
    try:
        call("vlan_remove", name=name)
    finally:
        with _sync_lock:
            _acked = None


def sync_listen(interfaces, force: bool = False) -> None:
    """Send the interfaces of the enabled listeners to the helper when they
    changed. interfaces() is asked inside the lock, so the newest list is the
    last one sent. Raises HelperError; live.py calls it again until it worked."""
    global _acked
    with _sync_lock:
        wanted = sorted(interfaces())
        if wanted == _acked and not force:
            return
        _acked = None
        call("listen_set", interfaces=wanted)
        _acked = wanted
