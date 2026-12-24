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

from app import db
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
        raise HelperDown("The network helper is not answering (%s). On the server: "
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


def sync_listen(force: bool = False) -> None:
    """Send the interfaces of the enabled listeners to the helper when they
    changed. Raises HelperError; the watcher calls it again every minute."""
    global _acked
    with _sync_lock:
        wanted = [r["interface"] for r in
                  db.query("SELECT interface FROM listeners WHERE enabled = 1 ORDER BY interface")]
        if wanted == _acked and not force:
            return
        _acked = None
        call("listen_set", interfaces=wanted)
        _acked = wanted
