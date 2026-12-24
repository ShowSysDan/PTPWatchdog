"""
Moves what older installs kept in files into PostgreSQL (manage.py import):

  * the SQLite database of PTPWatchdog 1.0.0: listeners, settings and events.
    Its accounts are not moved, sign-in now uses the shared ones;
  * the INI file of the original ptp_watch.py script: settings and listeners.

All of a file goes in, in one transaction, or none of it. What the database
already has is kept. The SQLite file is then renamed to *.imported, so its
events are never imported twice; the INI file is left alone.
"""
from __future__ import annotations

import configparser
import os
import re
import sqlite3
import time

import psycopg2.extras

from app import db
from app.services import settings

_LISTENER_KEYS = [s.key for s in settings.PER_LISTENER]


def run(path: str) -> list[str]:
    """Import one file; returns lines saying what was done. Raises ValueError
    when the file can't be used."""
    path = os.path.abspath(path)
    try:
        with open(path, "rb") as fh:
            is_sqlite = fh.read(16) == b"SQLite format 3\0"
        data = (_sqlite if is_sqlite else _ini)(path)
    except (OSError, sqlite3.Error, configparser.Error, UnicodeDecodeError) as exc:
        raise ValueError("cannot read %s: %s" % (path, exc))
    if not is_sqlite:
        with db.get_db() as cur:
            return _store(cur, data) + data["notes"]
    done, moved = path + ".imported", False
    if os.path.exists(done):
        raise ValueError("there is a file %s, thus this file was imported before" % done)
    try:
        with db.get_db() as cur:
            report = _store(cur, data)
            os.rename(path, done)              # last: undone below if the commit fails
            moved = True
    except OSError as exc:
        raise ValueError("cannot rename %s: %s" % (path, exc))
    except BaseException:
        if moved:
            os.rename(done, path)
        raise
    return report + data["notes"] + ["renamed the file to %s" % done]


def _store(cur, data: dict) -> list[str]:
    now, report, ids = time.time(), [], {}
    n = 0
    for key, value in data["settings"].items():
        cur.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (%s, %s, %s, 'import')"
                    " ON CONFLICT (key) DO NOTHING", (key, value, now))
        n += cur.rowcount
    report.append("settings: %d moved, %d already set" % (n, len(data["settings"]) - n))

    n = 0
    for row in data["listeners"]:
        cur.execute("SELECT id, label FROM listeners WHERE interface = %s OR lower(label) = lower(%s)",
                    (row["interface"], row["label"]))
        have = cur.fetchall()
        if have:
            ids[row.get("id")] = have[0]["id"]
            report.append("listener %s (%s) was skipped: there is a listener with that name or interface"
                          % (row["label"], row["interface"]))
            continue
        cols = ["label", "interface", "enabled", "kuma_url", *_LISTENER_KEYS]
        cur.execute("INSERT INTO listeners (%s, created_at) VALUES (%s, %%s) RETURNING id"
                    % (", ".join('"%s"' % c for c in cols), ", ".join(["%s"] * len(cols))),
                    [row.get(c) for c in cols] + [row.get("created_at") or now])
        ids[row.get("id")] = cur.fetchone()["id"]
        n += 1
    report.append("listeners: %d moved" % n)

    if data["events"]:
        psycopg2.extras.execute_values(
            cur, "INSERT INTO events (ts, listener_id, label, level, event, message) VALUES %s",
            [(e["ts"], ids.get(e["listener_id"]), e["label"], e["level"], e["event"],
              e["message"].replace("\0", "")) for e in data["events"]], page_size=1000)
    report.append("events: %d moved" % len(data["events"]))
    return report


def _check(key: str, text, where: str, notes: list) -> object:
    """The typed value, or None (with a note) when it is not a valid one."""
    try:
        return settings.parse(settings.BY_KEY[key], text)
    except ValueError as exc:
        notes.append("%s: %s was left out, it %s" % (where, key, exc))
        return None


def _sqlite(path: str) -> dict:
    # Read-write on purpose: closing it folds the write-ahead log into the file.
    conn = sqlite3.connect("file:%s?mode=rw" % path.replace("%", "%25").replace("?", "%3f")
                           .replace("#", "%23"), uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        def rows(sql):
            return [dict(r) for r in conn.execute(sql)]
        notes: list = []
        stored = {r["key"]: r["value"] for r in rows("SELECT key, value FROM settings")
                  if r["key"] in settings.BY_KEY
                  and _check(r["key"], r["value"], "settings", notes) is not None}
        listeners = rows("SELECT * FROM listeners ORDER BY id")
        for r in listeners:
            r["enabled"] = bool(r["enabled"])
            r["ignore_seq"] = None if r["ignore_seq"] is None else bool(r["ignore_seq"])
        events = rows("SELECT * FROM events ORDER BY id")
        names = [r["username"] for r in rows("SELECT username FROM users ORDER BY username")]
    finally:
        conn.close()
    if names:
        notes.append("accounts: %d not moved, because users sign in with their 321Theater accounts" % len(names))
    return {"settings": stored, "listeners": listeners, "events": events, "notes": notes}


_TRUE = ("1", "true", "yes", "on")


def _ini(path: str) -> dict:
    ini = configparser.ConfigParser(interpolation=None)
    with open(path, encoding="utf-8-sig") as fh:
        ini.read_file(fh)
    vlans = [s for s in ini.sections() if s.lower().startswith("vlan")]     # as the script did
    if not ini.has_section("settings") and not vlans:
        raise ValueError("%s is neither a PTPWatchdog database nor a ptp_watch.py config" % path)
    notes: list = []
    stored: dict = {}

    def put(key, text, where="[settings]"):
        value = _check(key, text, where, notes)
        if value is not None:
            stored[key] = settings.store(value)

    raw = {k.replace("-", "_"): v.strip() for k, v in
           (ini.items("settings") if ini.has_section("settings") else [])}
    host = raw.pop("syslog", "")
    if host:
        host, _, port = host.partition(":")
        put("syslog_host", host)
        if port:
            put("syslog_port", port)
    if raw.pop("syslog_tcp", "").lower() in _TRUE:
        put("syslog_protocol", "tcp")
    if "heartbeat" in raw:
        put("kuma_heartbeat", raw.pop("heartbeat"))
    for key, text in raw.items():
        if key in ("kuma_url", "kuma_insecure", "syslog_facility", *_LISTENER_KEYS):
            put(key, text)
        else:
            notes.append("[settings]: %s was left out, PTPWatchdog has no such setting" % key)

    listeners = []
    for section in vlans:
        where, sec = "[%s]" % section, {k.replace("-", "_"): v.strip() for k, v in ini.items(section)}
        label, iface = section[4:].strip() or section, sec.pop("interface", "")
        clean = re.sub(r"[^A-Za-z0-9 _.-]", "_", label)[:40]
        if not re.match(r"[A-Za-z0-9]", clean):
            clean = ("vlan " + clean)[:40]
        if clean != label:
            notes.append("%s: renamed to %s" % (where, clean))
        if (not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$", iface)
                or re.fullmatch(r"\d+(\.\d+){3}", iface)):
            notes.append("%s was left out: it has no interface name, such as enp1s0.20" % where)
            continue
        row = {"label": clean, "interface": iface, "enabled": True, "kuma_url": None}
        for key, text in sec.items():
            if key == "kuma_url" or key in _LISTENER_KEYS:
                row[key] = _check(key, text, where, notes)
                if key == "kuma_url":
                    row[key] = row[key] or None
            else:
                notes.append("%s: %s was left out, a listener has no such setting" % (where, key))
        listeners.append(row)
    return {"settings": stored, "listeners": listeners, "events": [], "notes": notes}
