"""
Logging. Everything goes on the "ptpwatchdog" logger and its children:

  ptpwatchdog.ptp     PTP events, "vlan=stage event=sync_lost domain=..."
  ptpwatchdog.audit   sign-ins and changes, "VLAN_ADD name=... actor=..."
  ptpwatchdog.kuma    push failures

to stderr (the systemd journal) and, when syslog is on (Settings page), to
syslog. Syslog gets the three above plus any warning or error. Every line
names the app in its header, like PortPatrol:

  rfc5424 (default) <PRI>1 2026-12-09T14:03:07.123Z host PTPWatchdog 1234 - - WARNING ptpwatchdog.ptp: vlan=...
  rfc3164           <PRI>Dec  9 14:03:07 host PTPWatchdog[1234]: WARNING ptpwatchdog.ptp: vlan=...
  local /dev/log    <PRI>PTPWatchdog[1234]: ...   (the local daemon adds time and host)

Syslog is sent by its own thread, through the management interface only
(egress.py): a slow server or DNS never delays packet handling.
Never log a password or an Uptime Kuma push URL.
"""
from __future__ import annotations

import logging
import logging.handlers
import os
import queue
import select
import socket
import sys
import threading
import time
from datetime import datetime, timezone

from app.services import egress

APP_NAME = "PTPWatchdog"
EVENT_LOGGERS = ("ptpwatchdog.ptp", "ptpwatchdog.audit", "ptpwatchdog.kuma")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _header_safe(text: str, limit: int) -> str:
    """A syslog header field: printable ASCII, no spaces, at most limit chars."""
    return "".join(c for c in text if 33 <= ord(c) <= 126)[:limit] or "-"


class SyslogFormatter(logging.Formatter):
    """Everything after <PRI>. style: "rfc5424", "rfc3164" or "local"."""

    def __init__(self, style: str):
        super().__init__("%(levelname)s %(name)s: %(message)s")
        self.style = style
        self.hostname = _header_safe(socket.gethostname(), 255)

    def format(self, record):
        body = super().format(record).replace("\n", " ")
        pid = os.getpid()
        if self.style == "rfc5424":
            ts = datetime.fromtimestamp(record.created, timezone.utc)
            stamp = ts.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (ts.microsecond // 1000)
            return "1 %s %s %s %d - - %s" % (stamp, self.hostname, APP_NAME, pid, body)
        tag = "%s[%d]: " % (APP_NAME, pid)
        if self.style == "rfc3164":
            t = time.localtime(record.created)
            stamp = "%s %2d %02d:%02d:%02d" % (_MONTHS[t.tm_mon - 1], t.tm_mday,
                                               t.tm_hour, t.tm_min, t.tm_sec)
            return "%s %s %s%s" % (stamp, self.hostname.split(".")[0], tag, body)
        return tag + body


class EventsOnly(logging.Filter):
    def filter(self, record):
        return record.name in EVENT_LOGGERS or record.levelno >= logging.WARNING


class NetSyslogHandler(logging.Handler):
    """Syslog to a server, over UDP or newline-framed TCP (RFC 6587).

    Never raises and never waits long: TCP tries one connection every 30 s
    while the server is away (lines in between are dropped, they are still in
    the event log), a hostname is looked up again every 5 minutes."""

    RETRY_S, RESOLVE_S = 30, 300

    def __init__(self, host, port, protocol, facility):
        super().__init__()
        self.address, self.tcp, self.facility = (host, port), protocol == "tcp", facility
        self.sock, self.next_try = None, 0.0
        self.resolved, self.next_resolve = None, 0.0
        self.error = ""                        # last problem, shown on the Settings page

    def _bytes(self, record):
        prio = (self.facility << 3) | logging.handlers.SysLogHandler.priority_names[
            {"WARNING": "warning", "ERROR": "error", "CRITICAL": "critical",
             "DEBUG": "debug"}.get(record.levelname, "info")]
        return ("<%d>%s%s" % (prio, self.format(record), "\n" if self.tcp else "")).encode("utf-8")

    def _drop(self):
        if self.sock is not None:
            self.sock.close()
        self.sock = None

    def emit(self, record):
        data = self._bytes(record)
        if self.tcp and self._hung_up():
            self._drop()
        for last_try in (False, True):
            try:
                if self.sock is None:
                    if time.monotonic() < self.next_try:
                        return
                    self._open()
                if self.tcp:
                    self.sock.sendall(data)
                else:
                    self.sock.sendto(data, self._resolve())
                self.error = ""
                return
            except OSError as exc:
                self._drop()
                if last_try or not self.tcp:
                    self.error = str(exc) or type(exc).__name__
                    if self.tcp:
                        self.next_try = time.monotonic() + self.RETRY_S
                    return

    def _hung_up(self):
        """Has the server closed the connection? The first line sent after that
        would vanish without an error."""
        try:
            while self.sock and select.select([self.sock], [], [], 0)[0]:
                if not self.sock.recv(4096):
                    return True
        except OSError:
            return True
        return False

    def _open(self):
        if self.tcp:
            self.sock = egress.connect(self.address, 3)
            # Notice within a minute or so when it vanished without closing.
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 30000)
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                egress.tie(s)
            except OSError:
                s.close()
                raise
            self.sock = s

    def _resolve(self):
        now = time.monotonic()
        if now >= self.next_resolve:
            try:
                self.resolved = socket.getaddrinfo(*self.address, socket.AF_INET,
                                                   socket.SOCK_DGRAM)[0][4]
                self.next_resolve = now + self.RESOLVE_S
            except OSError:                    # a lookup can take seconds: not for every line
                self.next_resolve = time.monotonic() + self.RETRY_S
                if self.resolved is None:
                    raise
        if self.resolved is None:
            raise OSError("can't look up %s" % self.address[0])
        return self.resolved                   # the last known one while DNS is away

    def close(self):
        self._drop()
        super().close()


class _DroppingQueueHandler(logging.handlers.QueueHandler):
    def enqueue(self, record):
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            pass                               # still in the journal and the event log


def configure_logging(debug: bool = False) -> None:
    """stderr (the journal) now; syslog is added by apply_syslog once the
    settings can be read, and replaced whenever an admin changes them."""
    log = logging.getLogger("ptpwatchdog")
    log.setLevel(logging.DEBUG if debug else logging.INFO)
    log.propagate = False
    for h in list(log.handlers):
        log.removeHandler(h)
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    log.addHandler(stream)


_current = {"target": None, "queue_handler": None, "listener": None, "handler": None}


def _open(host, port, protocol, facility_name, fmt):
    facility = getattr(logging.handlers.SysLogHandler, "LOG_" + facility_name.upper())
    if host:
        handler = NetSyslogHandler(host, port, protocol, facility)
        handler.setFormatter(SyslogFormatter(fmt))
        return handler
    if not os.path.exists("/dev/log"):
        return None
    handler = logging.handlers.SysLogHandler(address="/dev/log", facility=facility)
    handler.setFormatter(SyslogFormatter("local"))
    return handler


def _finish(listener, handler) -> None:
    while True:
        try:
            listener.stop()
            break
        except queue.Full:                     # no room for the stop mark yet
            time.sleep(0.5)
    handler.close()


def apply_syslog(values: dict) -> None:
    """Settings listener: (re)build the syslog output when its settings change."""
    target = (tuple(values["syslog_" + k] for k in ("host", "port", "protocol", "facility", "format"))
              if values["syslog_enabled"] else None)
    if target == _current["target"]:
        return
    log = logging.getLogger("ptpwatchdog")
    if _current["queue_handler"] is not None:
        log.removeHandler(_current["queue_handler"])
        # It sends what is queued first, which can take a while if the server is
        # away: not something for this request to wait for.
        threading.Thread(target=_finish, args=(_current["listener"], _current["handler"]),
                         daemon=True, name="syslog-finish").start()
    _current.update(target=target, queue_handler=None, listener=None, handler=None)
    if target is None:
        log.info("syslog: off")
        return
    try:
        handler = _open(*target)
    except OSError as exc:
        log.warning("syslog: %s", exc)
        return
    if handler is None:
        log.info("syslog: this machine has no local syslog; journal and event log only")
        return
    q = queue.Queue(5000)
    qh = _DroppingQueueHandler(q)
    qh.addFilter(EventsOnly())
    listener = logging.handlers.QueueListener(q, handler)
    listener.start()
    log.addHandler(qh)
    _current.update(queue_handler=qh, listener=listener, handler=handler)
    log.info("syslog: sending to %s", "%s:%s/%s" % target[:3] if target[0] else "this machine's syslog")


def syslog_error() -> str:
    """The last problem sending to the syslog server, or ''."""
    return getattr(_current["handler"], "error", "") if _current["handler"] else ""
