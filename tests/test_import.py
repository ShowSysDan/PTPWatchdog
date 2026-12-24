"""Moving the data of older installs into PostgreSQL."""
import sqlite3

import pytest

from app import db
from app.services import importer

SQLITE = """
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
CREATE TABLE listeners (id INTEGER PRIMARY KEY, label TEXT, interface TEXT, enabled INTEGER, kuma_url TEXT,
  threshold INTEGER, window INTEGER, stable REAL, sync_timeout REAL, forget_after REAL, startup_grace REAL,
  ignore_seq INTEGER, created_at REAL);
CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL, listener_id INTEGER, label TEXT, level TEXT,
  event TEXT, message TEXT);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at REAL, updated_by TEXT);
INSERT INTO users VALUES (1, 'admin', 'hash');
INSERT INTO listeners VALUES (4, 'Main', 'eth0.10', 1, 'https://k/api/push/a', 5, NULL, NULL, 1.5, NULL, NULL, 1, 100.5);
INSERT INTO listeners VALUES (7, 'FOH', 'eth0.20', 0, NULL, NULL, 30, NULL, NULL, NULL, NULL, NULL, 101);
INSERT INTO settings VALUES ('syslog_host', '10.0.0.9', 1, 'admin'), ('retention_days', '30', 1, 'admin'),
  ('_flask_secret_key', 'x', 1, 'startup'), ('window', 'rubbish', 1, 'admin');
INSERT INTO events VALUES (1, 1000.25, 7, 'FOH', 'warning', 'sync_lost', 'a'), (2, 1001, NULL, NULL, 'info', 'LOGIN', 'b'),
  (3, 1002, NULL, 'Gone', 'info', 'stopped', 'c');
"""


@pytest.fixture
def database(pg, pg_url):
    db.configure(pg_url, "ptpwatchdog")


@pytest.fixture
def old(tmp_path):
    path = tmp_path / "ptpwatchdog.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SQLITE)
    conn.close()
    return path


def test_sqlite(database, old):
    db.execute("INSERT INTO settings VALUES ('syslog_host', '10.9.9.9', 1, 'me')")
    report = "\n".join(importer.run(str(old)))
    assert "listeners: 2 moved" in report and "events: 3 moved" in report and "accounts: 1 not moved" in report
    a, b = db.query("SELECT * FROM listeners ORDER BY id")
    assert (a["label"], a["enabled"], a["threshold"], a["window"], a["sync_timeout"], a["ignore_seq"],
            a["created_at"]) == ("Main", True, 5, None, 1.5, True, 100.5)
    assert a["kuma_url"].endswith("/a") and (b["enabled"], b["window"], b["ignore_seq"]) == (False, 30, None)
    rows = db.query("SELECT * FROM events ORDER BY id")
    assert [(r["ts"], r["listener_id"], r["label"]) for r in rows] == [
        (1000.25, b["id"], "FOH"), (1001, None, None), (1002, None, "Gone")]
    assert {r["key"]: r["value"] for r in db.query("SELECT * FROM settings")} == {
        "syslog_host": "10.9.9.9", "retention_days": "30"}
    assert not old.exists() and (old.parent / "ptpwatchdog.db.imported").exists()
    with pytest.raises(ValueError):
        importer.run(str(old))


def test_all_or_nothing(database, old, monkeypatch):
    def fail(*_):
        raise OSError("read-only file system")
    monkeypatch.setattr(importer.os, "rename", fail)
    with pytest.raises(ValueError):
        importer.run(str(old))
    assert old.exists() and db.query("SELECT 1 FROM listeners") == db.query("SELECT 1 FROM events") == []


def test_ini(database, tmp_path):
    path = tmp_path / "ptp_watch.ini"
    path.write_text("""[settings]
syslog = 192.168.1.10:5514
syslog_tcp = yes
kuma_url = https://kuma.example.com/api/push/OVERALL?status=up
heartbeat = 45
threshold = 4
nonsense = 1

[vlan stage]
interface = enp1s0.10
kuma_url = https://kuma.example.com/api/push/STAGE
threshold = 5
[vlan front/house]
interface = enp1s0.20
[vlan old]
interface = 192.168.5.5
[VLAN30]
interface = enp1s0.30
""")
    report = "\n".join(importer.run(str(path)))
    assert "listeners: 3 moved" in report and "nonsense" in report and "[vlan old] was left out" in report
    assert "STAGE" not in report and "OVERALL" not in report
    s = {r["key"]: r["value"] for r in db.query("SELECT * FROM settings")}
    assert (s["syslog_host"], s["syslog_port"], s["syslog_protocol"], s["kuma_heartbeat"], s["threshold"]) \
        == ("192.168.1.10", "5514", "tcp", "45.0", "4")
    rows = db.query("SELECT * FROM listeners ORDER BY id")
    assert [(r["label"], r["interface"], r["threshold"]) for r in rows] \
        == [("stage", "enp1s0.10", 5), ("front_house", "enp1s0.20", None), ("30", "enp1s0.30", None)]
    importer.run(str(path))                              # again: nothing doubled, file still there
    assert len(db.query("SELECT 1 FROM listeners")) == 3 and path.exists()


def test_not_a_config(database, tmp_path):
    path = tmp_path / "x"
    path.write_text("hello")
    with pytest.raises(ValueError):
        importer.run(str(path))
    with pytest.raises(ValueError):
        importer.run(str(tmp_path / "missing"))
