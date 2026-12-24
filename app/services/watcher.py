"""
The watcher: one thread that owns every PTP socket and feeds the engine
(ptp.py). It follows the listeners table: call reload() after changing it.

Per listener, two UDP sockets (ports 319 and 320) tied to its interface and
joined to the PTP multicast groups there. A missing interface, or one that
was deleted and made again, is noticed within RECHECK_S and reported as a
fault; the sockets are reopened as soon as it is back.
"""
from __future__ import annotations

import errno
import fcntl
import logging
import os
import re
import selectors
import socket
import struct
import threading
import time
import types

from app import db
from app.services import netclient, ptp, settings
from app.services.kuma import KumaNotifier

logger = logging.getLogger("ptpwatchdog.watcher")
event_log = logging.getLogger("ptpwatchdog.ptp")

PORTS = (319, 320)
TICK_S = 0.25
RECHECK_S = 2.0
REPEAT_MAX, REPEAT_S = 10, 60.0      # at most this many lines of one kind per listener per minute
NEVER_HELD = ("status_down", "status_up", "repeats_held")


class ListenerLog:
    """The engine's log: adds the listener's name, and holds back repeats so a
    broken network can't flood syslog (incidents are counted all the same)."""

    def __init__(self, listener_id: int, label: str):
        self.listener_id, self.label = listener_id, label
        self._seen: dict = {}                    # event -> [window start, lines, held]

    def _emit(self, level: int, msg: str) -> None:
        name = '"%s"' % self.label if " " in self.label else self.label
        event_log.log(level, "vlan=%s %s", name, msg,
                      extra={"listener_id": self.listener_id, "label": self.label, "bare": msg})

    def log(self, level: int, msg: str, *args) -> None:
        msg = msg % args if args else msg
        m = re.match(r"event=(\w+)", msg)
        name = m.group(1) if m else ""
        if name not in NEVER_HELD:
            entry = self._seen.setdefault(name, [time.monotonic(), 0, 0])
            if entry[1] >= REPEAT_MAX:
                entry[2] += 1
                return
            entry[1] += 1
        self._emit(level, msg)

    def info(self, msg, *args):
        self.log(logging.INFO, msg, *args)

    def warning(self, msg, *args):
        self.log(logging.WARNING, msg, *args)

    def error(self, msg, *args):
        self.log(logging.ERROR, msg, *args)

    def release(self, now: float) -> None:
        """Once a minute per event: say how many lines were held back."""
        for name, (since, _, held) in list(self._seen.items()):
            if now - since >= REPEAT_S:
                del self._seen[name]
                if held:
                    self._emit(logging.WARNING, "event=repeats_held name=%s count=%d seconds=%d"
                               % (name, held, now - since))


class Listener:
    def __init__(self, row: dict, cfg: types.SimpleNamespace):
        self.id, self.label, self.interface = row["id"], row["label"], row["interface"]
        self.log = ListenerLog(self.id, self.label)
        self.monitor = ptp.Monitor(cfg, self.log)
        self.socks: list = []
        self.ifindex = None
        self.problem = "starting"              # why it isn't listening, "" = it is
        self.kuma: KumaNotifier | None = None
        self.started = time.monotonic()
        self.status, self.message = "starting", ""


def _open_socket(port: int, interface: str, ifindex: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
        s.bind(("", port))
        for group in ptp.PTP_GROUPS:           # struct ip_mreqn: join by interface index
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         socket.inet_aton(group) + socket.inet_aton("0.0.0.0")
                         + struct.pack("@i", ifindex))
        s.setblocking(False)
        return s
    except OSError:
        s.close()
        raise


def _carrier(interface: str) -> bool:
    try:
        with open("/sys/class/net/%s/carrier" % interface) as fh:
            return fh.read().strip() == "1"
    except OSError:                            # EINVAL while the interface is down
        return False


class Watcher(threading.Thread):
    def __init__(self, lock_path: str):
        super().__init__(daemon=True, name="watcher")
        self.lock_path = lock_path
        self.sel = selectors.DefaultSelector()
        self.listeners: dict[int, Listener] = {}
        self.overall: KumaNotifier | None = None
        self.alive_at = 0.0
        self._reload = threading.Event()
        self._reload.set()
        self._snapshot: dict = {}
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        os.set_blocking(self._wake_w, False)
        self.sel.register(self._wake_r, selectors.EVENT_READ, None)

    # ---- called from other threads -------------------------------------------

    def reload(self) -> None:
        """Pick up changes to the listeners table or the settings."""
        self._reload.set()
        try:
            os.write(self._wake_w, b"x")
        except BlockingIOError:
            pass

    def snapshot(self) -> dict:
        """{listener id: state}, replaced as a whole once a second."""
        return self._snapshot

    def healthy(self) -> bool:
        return self.is_alive() and time.monotonic() - self.alive_at < 10

    # ---- configuration -------------------------------------------------------

    @staticmethod
    def _config(row: dict, values: dict) -> types.SimpleNamespace:
        cfg = {}
        for spec in settings.PER_LISTENER:
            own = row[spec.key]
            cfg[spec.key] = values[spec.key] if own is None else type(spec.default)(own)
        return types.SimpleNamespace(**cfg)

    def _load(self) -> None:
        rows = db.query("SELECT * FROM listeners WHERE enabled = 1 ORDER BY id")
        values = settings.load()
        wanted = {r["id"]: r for r in rows}
        for lid, lst in list(self.listeners.items()):
            if lid not in wanted or wanted[lid]["interface"] != lst.interface:
                self._close(lst)
                self._set_kuma(lst, None, values)
                del self.listeners[lid]
                event_log.info("vlan=%s event=stopped interface=%s", lst.label, lst.interface,
                               extra={"listener_id": lid, "label": lst.label,
                                      "bare": "event=stopped interface=" + lst.interface})
        for lid, row in wanted.items():
            cfg = self._config(row, values)
            lst = self.listeners.get(lid)
            if lst is None:
                lst = self.listeners[lid] = Listener(row, cfg)
                lst.log.info("event=started interface=%s", lst.interface)
            lst.label = lst.log.label = row["label"]
            lst.monitor.cfg = cfg
            self._set_kuma(lst, row["kuma_url"], values)
        try:
            self.overall = self._kuma(self.overall, values["kuma_url"], values, "overall")
        except ValueError as exc:
            self.overall = None
            logger.error("the overall Uptime Kuma push URL can't be used: %s", exc)

    def _set_kuma(self, lst: Listener, url, values: dict) -> None:
        try:
            lst.kuma = self._kuma(lst.kuma, url, values, lst.label)
        except ValueError as exc:              # must not keep the others from starting
            lst.kuma = None
            logger.error("the Uptime Kuma push URL of %s can't be used: %s", lst.label, exc)

    @staticmethod
    def _kuma(old, url, values: dict, name: str):
        key = (url, values["kuma_heartbeat"], values["kuma_insecure"])
        if old is not None:
            if url and old.key == key:
                old.label = name
                return old
            old.stop()
        if not url:
            return None
        new = KumaNotifier(*key, name)
        new.start()
        return new

    # ---- sockets ---------------------------------------------------------------

    def _close(self, lst: Listener) -> None:
        for s in lst.socks:
            self.sel.unregister(s)
            s.close()
        lst.socks, lst.ifindex = [], None

    def _check_interface(self, lst: Listener) -> None:
        """Open, reopen or close the sockets to match the interface."""
        try:
            index = socket.if_nametoindex(lst.interface)
        except OSError:
            index = None
        if lst.socks and index != lst.ifindex:
            self._close(lst)
        if index is None:
            lst.problem = "interface %s does not exist" % lst.interface
            return
        if not lst.socks:
            try:
                for port in PORTS:
                    s = _open_socket(port, lst.interface, index)
                    self.sel.register(s, selectors.EVENT_READ, lst)
                    lst.socks.append(s)
                lst.ifindex = index
            except OSError as exc:
                self._close(lst)
                hint = " (needs CAP_NET_BIND_SERVICE)" if exc.errno in (errno.EACCES, errno.EPERM) else ""
                lst.problem = "can't listen on %s: %s%s" % (lst.interface, exc.strerror or exc, hint)
                return
        lst.problem = "" if _carrier(lst.interface) else "no link on %s" % lst.interface

    # ---- the loop ----------------------------------------------------------------

    def _take_lock(self):
        """One watcher per database, whoever else starts one."""
        fh = open(self.lock_path, "w")
        said = False
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fh
            except BlockingIOError:
                if not said:
                    logger.warning("another PTPWatchdog process is already watching; standing by")
                    said = True
                time.sleep(2)

    def run(self) -> None:
        self._lock_fh = self._take_lock()
        next_tick = next_check = next_sync = next_snap = 0.0
        while True:
            try:
                ready = self.sel.select(timeout=TICK_S)
                now = self.alive_at = time.monotonic()
                self._read(ready, now)
                if self._reload.is_set():
                    self._reload.clear()
                    try:
                        self._load()
                    except db.DatabaseUnavailable as exc:
                        logger.error("can't read the listeners: %s (retrying)", exc)
                        self._reload.set()
                        time.sleep(1)
                    next_check = next_snap = 0.0
                if now >= next_check:
                    next_check = now + RECHECK_S
                    for lst in self.listeners.values():
                        self._check_interface(lst)
                if now >= next_tick:
                    next_tick = now + TICK_S
                    self._tick(now)
                if now >= next_snap:
                    next_snap = now + 1.0
                    self._snapshot = {i: self._describe(lst, now) for i, lst in self.listeners.items()}
                if now >= next_sync:
                    next_sync = now + 60
                    threading.Thread(target=self._sync, daemon=True, name="listen-sync").start()
            except Exception:                  # noqa: BLE001 - never stop watching
                logger.exception("watcher error")
                time.sleep(1)

    @staticmethod
    def _sync() -> None:
        try:
            netclient.sync_listen()
        except (netclient.HelperError, db.DatabaseUnavailable) as exc:
            logger.warning("firewall rules for the listeners not confirmed: %s", exc)

    def _read(self, ready, now: float) -> None:
        for key, _ in ready:
            if key.data is None:
                try:
                    while os.read(self._wake_r, 512):
                        pass
                except BlockingIOError:
                    pass
                continue
            lst = key.data
            for _ in range(500):               # a flood on one network must not starve the others
                try:
                    data, addr = key.fileobj.recvfrom(2048)
                except BlockingIOError:
                    break
                except OSError as exc:         # e.g. ENETDOWN: _check_interface sorts it out
                    if exc.errno == errno.EBADF:
                        break
                    continue
                pkt = ptp.parse(data)
                if pkt:
                    lst.monitor.on_packet(pkt, addr[0], now)

    def _tick(self, now: float) -> None:
        for lst in self.listeners.values():
            status, msg = lst.monitor.tick(now, fault=lst.problem or None)
            lst.status, lst.message = status, msg
            if lst.kuma and status != "starting":
                lst.kuma.update(status, msg)
            lst.log.release(now)
        if self.overall:
            all_ = self.listeners.values()
            down, n = [x.label for x in all_ if x.status == "down"], len(all_)
            if down:
                self.overall.update("down", ("PTP unstable on: " + ", ".join(down))[:250])
            elif not n:                        # nothing watched: no heartbeat, so Kuma notices
                self.overall.update(None, "")
            elif all(x.status == "up" for x in all_):
                self.overall.update("up", "PTP stable on %d network%s" % (n, "" if n == 1 else "s"))

    @staticmethod
    def _describe(lst: Listener, now: float) -> dict:
        out = lst.monitor.snapshot(now)
        out.update(status=lst.status, message=lst.message, problem=lst.problem,
                   watched=now - lst.started,
                   kuma=None if lst.kuma is None else {"error": lst.kuma.failing,
                                                       "last_ok": lst.kuma.last_ok})
        return out


_watcher: Watcher | None = None


def start(lock_path: str) -> None:
    global _watcher
    _watcher = Watcher(lock_path)
    _watcher.start()


def reload() -> None:
    if _watcher:
        _watcher.reload()


def snapshot() -> dict:
    return _watcher.snapshot() if _watcher else {}


def healthy() -> bool:
    return bool(_watcher and _watcher.healthy())


def overall_kuma_error() -> str:
    k = _watcher.overall if _watcher else None
    return k.failing if k else ""
