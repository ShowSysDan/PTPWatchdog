"""What leaves the machine: syslog, and what the watcher tells Uptime Kuma."""
import logging
import queue
import socket
import types

import pytest

from app.services import ptp, watcher
from app.services.syslog_service import NetSyslogHandler, SyslogFormatter, _finish

CFG = dict(sync_timeout=3.0, ignore_seq=False, threshold=3, window=60, stable=120,
           startup_grace=15.0, forget_after=3600.0)


class FakeKuma:
    failing, last_ok = "", None

    def __init__(self):
        self.sent = []

    def update(self, status, msg):
        if not self.sent or self.sent[-1] != status:
            self.sent.append(status)


@pytest.fixture
def w(tmp_path):
    w = watcher.Watcher(str(tmp_path / "lock"))
    w.overall = FakeKuma()

    def add(lid, **cfg):
        lst = watcher.Listener({"id": lid, "label": "L%d" % lid, "interface": "x%d" % lid},
                               types.SimpleNamespace(**dict(CFG, **cfg)))
        lst.kuma, lst.problem = FakeKuma(), ""
        w.listeners[lid] = lst
        return lst
    w.add = add
    return w


def sync(lst, i, now):
    lst.monitor.on_packet(ptp.Packet("v1", "_DFLT", "sync", i, "aa", "bb", "", None), "10.0.0.1", now)


def test_dead_network_is_never_reported_up(w):
    lst = w.add(1)
    for i in range(400):
        w._tick(1000 + i / 4)
    assert lst.kuma.sent == ["down"] and w.overall.sent == ["down"]


def test_overall_does_not_wait_for_the_longest_grace(w):
    good, slow = w.add(1), w.add(2, startup_grace=600.0)
    for i in range(400):
        sync(good, i, 1000 + i / 4)
        w._tick(1000 + i / 4)
    assert good.kuma.sent == ["up"] and slow.kuma.sent == [] and w.overall.sent == []
    for i in range(40):
        w._tick(1100 + i / 4)
    assert w.overall.sent == ["down"]
    w.listeners.clear()
    w._tick(1200)
    assert w.overall.sent == ["down", None]                # nothing watched, no heartbeat


def test_one_bad_push_url_does_not_stop_the_rest(w):
    lst = w.add(1)
    lst.kuma = None
    w._set_kuma(lst, "http://[kuma/api/push/x", {"kuma_heartbeat": 30, "kuma_insecure": False})
    assert lst.kuma is None


def record(text):
    return logging.LogRecord("ptpwatchdog.ptp", logging.WARNING, "", 0, text, (), None)


def test_syslog_tcp_survives_a_server_restart():
    with socket.create_server(("127.0.0.1", 0)) as srv:
        h = NetSyslogHandler("127.0.0.1", srv.getsockname()[1], "tcp", 16)
        h.setFormatter(SyslogFormatter("rfc5424"))
        srv.settimeout(5)
        h.emit(record("one"))
        c, _ = srv.accept()
        assert b"one" in c.recv(4096)
        c.close()
        h.emit(record("two"))
        c, _ = srv.accept()
        c.settimeout(5)
        assert b"two" in c.recv(4096) and h.error == ""
        c.close()
        h.close()


def test_syslog_udp_keeps_the_address_while_dns_is_away(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(5)
        h = NetSyslogHandler("localhost", srv.getsockname()[1], "udp", 16)
        h.setFormatter(SyslogFormatter("rfc5424"))
        h.emit(record("one"))
        lookups = []

        def fail(*a):
            lookups.append(a)
            raise socket.gaierror("no DNS")
        monkeypatch.setattr(socket, "getaddrinfo", fail)
        h.next_resolve = 0
        for _ in range(4):
            h.emit(record("more"))
        assert len(lookups) == 1
        assert [b"more" in srv.recv(4096) for _ in range(5)] == [False] + [True] * 4
        h.resolved, h.next_resolve = None, 0               # never known: one lookup, then wait
        for _ in range(4):
            h.emit(record("more"))
        assert len(lookups) == 2 and h.error
        h.close()


def test_syslog_stops_even_with_a_full_queue(monkeypatch):
    calls = []
    monkeypatch.setattr("app.services.syslog_service.time.sleep", lambda s: None)

    class Listener:
        def stop(self):
            calls.append("stop")
            if len(calls) < 3:
                raise queue.Full
    _finish(Listener(), types.SimpleNamespace(close=lambda: calls.append("close")))
    assert calls == ["stop"] * 3 + ["close"]


def test_kuma_test_alert_goes_down_then_back(monkeypatch):
    from app.services import kuma
    sent = []
    monkeypatch.setattr(kuma, "TEST_S", 0.3)
    n = kuma.KumaNotifier("http://kuma/api/push/x", 60, False, "Main")
    monkeypatch.setattr(n, "_send", lambda status, msg: sent.append((status, msg)))
    n.update("up", "fine")
    n.start()
    try:
        _until(lambda: sent == [("up", "fine")])
        assert n.test() == "" and "in progress" in n.test()
        assert sent[1][0] == "down" and "TEST" in sent[1][1]
        _until(lambda: len(sent) == 3)
        assert sent[2] == ("up", "fine")
        n.update(None, "")                         # nothing watched: the test still ends
        n.test()
        _until(lambda: len(sent) == 5)
        assert sent[3][0] == "down" and sent[4][0] == "up"

        def refuse(status, msg):
            raise OSError("HTTP 404")
        monkeypatch.setattr(n, "_send", refuse)
        assert "404" in n.test()
    finally:
        n.stop()


def _until(ok):
    import time
    for _ in range(100):
        if ok():
            return
        time.sleep(0.05)
    raise AssertionError("timed out")


def test_ignored_network_stays_up_in_kuma(w, monkeypatch):
    clock, lines = [5000.0], []
    monkeypatch.setattr(watcher.time, "time", lambda: clock[0])
    monkeypatch.setattr(watcher.event_log, "log", lambda level, msg, *a, **k: lines.append(msg % a))
    good, dead = w.add(1), w.add(2)

    def go(start, seconds):
        for i in range(int(seconds * 4)):
            sync(good, i + int((start - 1000) * 4), start + i / 4)
            w._tick(start + i / 4)
    dead.ignore_until = 5060.0
    go(1000, 1)
    assert dead.kuma.sent == ["up"] and w.overall.sent == []          # good is still starting
    go(1001, 40)
    assert dead.status == "down" and dead.kuma.sent == ["up"] and w.overall.sent == ["up"]
    clock[0] = 5061.0                                                  # the time is over
    go(1041, 1)
    assert dead.kuma.sent == ["up", "down"] and w.overall.sent == ["up", "down"]
    good.ignore_until = dead.ignore_until = float("inf")               # all ignored: up, not silent
    go(1042, 1)
    assert dead.kuma.sent[-1] == w.overall.sent[-1] == "up"
    text = "\n".join(lines)
    assert "event=kuma_ignored for=60s" in text and "for=unlimited" in text
    assert "event=kuma_ignore_ended status=down" in text and "event=status_down" in text
