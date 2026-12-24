"""
Uptime Kuma push monitors. One thread per push URL, so a slow or unreachable
Kuma never delays packet handling. Sends a heartbeat on a schedule and at once
when the status changes. The push URL holds a token: never log it.
"""
from __future__ import annotations

import http.client
import logging
import threading
import time
import urllib.parse

from app.services import egress

log = logging.getLogger("ptpwatchdog.kuma")

TEST_S = 15.0                            # how long a test alert stays "down"


class KumaNotifier(threading.Thread):
    def __init__(self, push_url: str, heartbeat: float, insecure: bool, name: str):
        super().__init__(daemon=True, name="kuma-" + name)
        self.key = (push_url, heartbeat, insecure)         # what it was built from
        self.label = name
        parts = urllib.parse.urlsplit(push_url)
        # The query string on the pasted URL is dropped and rebuilt.
        self.base = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        self.heartbeat, self.insecure = heartbeat, insecure
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop_asked = False
        self._hold_until, self._after_test = 0.0, False    # see test()
        self._status, self._msg = None, ""
        self.failing = ""                                  # last error, "" = fine
        self.last_ok = None

    def update(self, status: str | None, msg: str) -> None:
        """status None: send nothing until there is one again."""
        with self._lock:
            changed = status != self._status
            self._status, self._msg = status, msg
        if changed:
            self._wake.set()

    def stop(self) -> None:
        self._stop_asked = True
        self._wake.set()

    def test(self) -> str:
        """Push a real "down" now, so Kuma alerts, and the true state again after
        TEST_S. Returns what went wrong, or ''."""
        with self._lock:
            if time.monotonic() < self._hold_until:
                return "a test is in progress"
            self._hold_until = time.monotonic() + TEST_S + 10     # keeps run() quiet meanwhile
        error = ""
        try:
            self._send("down", "TEST ALERT from PTPWatchdog. There is no problem")
        except Exception as exc:                           # noqa: BLE001 - shown on the page
            error = str(exc) or type(exc).__name__
        with self._lock:
            self._hold_until = time.monotonic() + (0 if error else TEST_S)
            self._after_test = True
        return error

    def _send(self, status: str, msg: str) -> None:
        url = self.base + "?" + urllib.parse.urlencode({"status": status, "msg": msg, "ping": ""})
        try:
            code = egress.http_get(url, 10, self.insecure)
        except http.client.InvalidURL:                     # its text quotes the URL
            raise OSError("the push URL is not correct") from None
        if code != 200:
            raise OSError("HTTP %d%s" % (code, " (the push URL is incorrect or the monitor is paused)"
                                         if code == 404 else ""))

    def _push(self, status: str, msg: str) -> bool:
        try:
            self._send(status, msg)
        except Exception as exc:                           # noqa: BLE001 - keep running
            error = str(exc) or type(exc).__name__
            if not self.failing:
                log.warning("event=kuma_push_failed monitor=\"%s\" error=\"%s\"", self.label, error)
            self.failing = error
            return False
        if self.failing:
            log.warning("event=kuma_push_recovered monitor=\"%s\"", self.label)
        self.failing, self.last_ok = "", time.time()
        return True

    def run(self) -> None:
        sent, next_due = None, 0.0
        while not self._stop_asked:
            self._wake.wait(timeout=1.0)
            self._wake.clear()
            with self._lock:
                if time.monotonic() < self._hold_until and not self._stop_asked:
                    continue
                status, msg = self._status, self._msg
                tested, self._after_test = self._after_test, False
            if tested:
                sent = None                                # so the true state goes out now
                if status is None or self._stop_asked:     # nothing to report: just end the test
                    self._push("up", "Test over")
            if status is None or self._stop_asked:
                sent = None
                continue
            now = time.monotonic()
            if status != sent or now >= next_due:
                if self._push(status, msg):
                    sent, next_due = status, now + self.heartbeat
                else:
                    sent, next_due = status, now + 5.0     # retry soon
