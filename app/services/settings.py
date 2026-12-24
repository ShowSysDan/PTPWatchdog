"""
App settings, stored in the settings table and edited by admins on the
Settings page. .env holds only server-level items (config.py).

    settings.get("window")      # typed value
    settings.load()             # all of them, as a dict

There is one process, so values are cached until the page saves new ones.
"""
from __future__ import annotations

import logging
import re
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass

from app import db
from app.util import valid_address

logger = logging.getLogger("ptpwatchdog.settings")


@dataclass(frozen=True)
class Setting:
    key: str
    group: str
    label: str
    kind: str                      # int, float, bool, choice, host, url
    default: object
    help: str = ""
    lo: float | None = None
    hi: float | None = None
    choices: tuple = ()
    secret: bool = False           # never rendered, never logged
    unit: str = ""
    per_listener: bool = False     # a listener can have its own value


FACILITIES = ("local0", "local1", "local2", "local3", "local4", "local5", "local6",
              "local7", "user", "daemon")

SPEC: tuple[Setting, ...] = (
    Setting("threshold", "Detection", "Down after", "int", 3,
            "A network is marked down when this many incidents happen within the window below.",
            1, 1000, unit="incidents", per_listener=True),
    Setting("window", "Detection", "Incident window", "int", 60, "", 5, 86400,
            unit="seconds", per_listener=True),
    Setting("stable", "Detection", "Up again after", "float", 120.0,
            "Quiet time, with nothing wrong, before a network counts as up again.",
            1, 86400, unit="seconds", per_listener=True),
    Setting("sync_timeout", "Detection", "Sync timeout", "float", 3.0,
            "No Sync for this long means the leader is gone. Slow PTPv2 profiles get longer by "
            "themselves.", 0.5, 300, unit="seconds", per_listener=True),
    Setting("forget_after", "Detection", "Forget a silent domain after", "float", 600.0, "",
            10, 604800, unit="seconds", per_listener=True),
    Setting("startup_grace", "Detection", "Startup grace", "float", 15.0,
            "How long to wait for the first PTP packet before calling a network down.",
            1, 3600, unit="seconds", per_listener=True),
    Setting("ignore_seq", "Detection", "Ignore Sync sequence gaps", "bool", False,
            "Turn on only if a healthy network logs sync_missed all the time.", per_listener=True),

    Setting("syslog_enabled", "Syslog", "Send to syslog", "bool", True,
            "Everything is in the event log and the service journal either way."),
    Setting("syslog_host", "Syslog", "Syslog server", "host", "",
            "Reached through the management interface only. Empty = this machine's own syslog."),
    Setting("syslog_port", "Syslog", "Port", "int", 514, "", 1, 65535),
    Setting("syslog_protocol", "Syslog", "Protocol", "choice", "udp", choices=("udp", "tcp")),
    Setting("syslog_facility", "Syslog", "Facility", "choice", "local0", choices=FACILITIES),
    Setting("syslog_format", "Syslog", "Message format", "choice", "rfc5424",
            "rfc5424 = modern (APP-NAME field), rfc3164 = classic BSD (PTPWatchdog[pid]: tag).",
            choices=("rfc5424", "rfc3164")),

    Setting("kuma_url", "Uptime Kuma", "Overall push URL", "url", "",
            "A Push monitor that is down when any listener is down. Each listener can also have "
            "its own, on its page.", secret=True),
    Setting("kuma_heartbeat", "Uptime Kuma", "Heartbeat every", "float", 30.0,
            "Set the Heartbeat Interval in Kuma to about twice this, so Kuma also goes down when "
            "this machine does.", 5, 3600, unit="seconds"),
    Setting("kuma_insecure", "Uptime Kuma", "Skip TLS certificate checks", "bool", False,
            "For a Kuma with a self-signed certificate."),

    Setting("retention_days", "Event log", "Keep events for", "int", 90, "", 1, 3650, unit="days"),
)
BY_KEY = {s.key: s for s in SPEC}
PER_LISTENER = tuple(s for s in SPEC if s.per_listener)
SECRET_KEY_ROW = "_flask_secret_key"      # internal, never on the page

_lock = threading.Lock()
_values: dict | None = None
_listeners: list = []


def parse(spec: Setting, raw) -> object:
    """Typed value from text, or ValueError with a message for the page."""
    text = "" if raw is None else str(raw).strip()
    if spec.kind == "bool":
        if text.lower() in ("1", "true", "yes", "on"):
            return True
        if text.lower() in ("0", "false", "no", "off", ""):
            return False
        raise ValueError("must be on or off")
    if spec.kind in ("int", "float"):
        try:
            value = int(text) if spec.kind == "int" else float(text)
        except ValueError:
            raise ValueError("must be a %s" % ("whole number" if spec.kind == "int" else "number"))
        if not spec.lo <= value <= spec.hi:            # also refuses nan
            raise ValueError("must be between %g and %g" % (spec.lo, spec.hi))
        return value
    if spec.kind == "choice":
        if text.lower() not in spec.choices:
            raise ValueError("must be one of: " + ", ".join(spec.choices))
        return text.lower()
    if spec.kind == "host":
        if text and not valid_address(text):
            raise ValueError("must be an IPv4 address or hostname, or empty")
        return text
    if spec.kind == "url":
        if text and (len(text) > 500 or not re.match(r"^https?://[^\s<>\"'/]+/[^\s<>\"']*$", text)):
            raise ValueError("must be the http:// or https:// push URL copied from Uptime Kuma")
        if text:
            try:
                parts = urllib.parse.urlsplit(text)
                if not parts.hostname or parts.port == 0:      # .port raises on a bad one
                    raise ValueError
            except ValueError:
                raise ValueError("has a host name or port that can't be right")
        return text
    raise ValueError("unknown setting type")


def store(value) -> str:
    return ("1" if value else "0") if isinstance(value, bool) else str(value)


def on_change(fn) -> None:
    """fn(values) runs after every load whose values differ from the last."""
    _listeners.append(fn)


def load(force: bool = False) -> dict:
    """All settings, typed. Raises DatabaseUnavailable like any query."""
    global _values
    if _values is not None and not force:
        return _values
    with _lock:
        values = {s.key: s.default for s in SPEC}
        for row in db.query("SELECT key, value FROM settings"):
            spec = BY_KEY.get(row["key"])
            if spec is None:
                continue
            try:
                values[spec.key] = parse(spec, row["value"])
            except ValueError as exc:
                logger.warning("setting %s in the database is invalid (%s); using the default",
                               spec.key, exc)
        changed, _values = values != _values, values
        if changed:
            for fn in _listeners:
                try:
                    fn(values)
                except Exception:
                    logger.exception("settings listener failed")
        return values


def get(key: str):
    return load()[key]


def save(form, actor: str) -> tuple[list[str], dict[str, str]]:
    """Validate and store the submitted settings. Returns (changed keys, errors
    by key); nothing is stored unless every value is valid. A secret left
    blank keeps its value; "<key>_clear" empties it."""
    current = load(force=True)
    new, errors = {}, {}
    for spec in SPEC:
        raw = form.get(spec.key)
        if spec.secret:
            if form.get(spec.key + "_clear"):
                raw = ""
            elif not (raw or "").strip():
                continue
        try:
            new[spec.key] = parse(spec, raw)
        except ValueError as exc:
            errors[spec.key] = "%s %s." % (spec.label, exc)
    if errors:
        return [], errors
    changed = [k for k, v in new.items() if v != current[k]]
    if changed:
        with db.get_db() as conn:
            for key in changed:
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)"
                    " ON CONFLICT (key) DO UPDATE SET value = excluded.value,"
                    " updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                    (key, store(new[key]), time.time(), actor))
        load(force=True)
    return changed, {}


def describe_change(keys) -> str:
    """For the audit line: key=value, secrets as key=(changed)."""
    values = load()
    return " ".join("%s=%s" % (k, "(changed)" if BY_KEY[k].secret else repr(values[k]))
                    for k in keys)


def flask_secret_key() -> str:
    """The app's Flask secret, generated and stored on first use."""
    with db.get_db() as conn:
        conn.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'startup')"
                     " ON CONFLICT (key) DO NOTHING",
                     (SECRET_KEY_ROW, secrets.token_hex(32), time.time()))
        return conn.execute("SELECT value FROM settings WHERE key = ?", (SECRET_KEY_ROW,)).fetchone()[0]
