"""
gunicorn settings. The listening socket is made here instead of with --bind,
to tie it to the management (untagged) interface: a connection arriving on
any VLAN finds no listener, whatever address it was sent to and whatever the
firewall says. A second one on loopback serves health checks on the machine.
"""
import os
import socket

from gunicorn.workers.gthread import ThreadWorker

_port = int(os.environ.get("PTPWATCHDOG_PORT", "5080"))
_mgmt = os.environ.get("MGMT_INTERFACE", "").strip()


def _listener(address, interface):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if interface:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
    s.bind((address, _port))
    s.listen(128)
    return s


if not _mgmt:
    raise RuntimeError("MGMT_INTERFACE is not set in .env; run: sudo bash install.sh")
try:
    _sockets = [_listener("0.0.0.0", _mgmt), _listener("127.0.0.1", "lo")]
except OSError as exc:
    raise RuntimeError("Can't listen on port %d of %s (MGMT_INTERFACE in .env): %s"
                       % (_port, _mgmt, exc)) from exc
bind = ["fd://%d" % s.fileno() for s in _sockets]



class Worker(ThreadWorker):
    """gthread waits for ever for the rest of a half-sent request, so a few of
    those would hold every thread and block the UI."""

    def handle(self, conn):
        conn.sock.settimeout(10)
        return super().handle(conn)


worker_class = Worker

# One worker: it runs the PTP watcher thread.
workers = 1
threads = 16
timeout = 120
accesslog = None                     # sign-ins and changes are in the audit log
errorlog = "-"
