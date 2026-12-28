"""The web app is tested against a real PostgreSQL: TEST_DATABASE_URL (a database
that may be emptied), or else a temporary server started here when PostgreSQL's
programs are installed (sudo apt install postgresql)."""
import glob
import os
import shutil
import subprocess
import sys
import tempfile

import psycopg2
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "netd"))

SHARED = """
DROP SCHEMA IF EXISTS shared CASCADE; DROP SCHEMA IF EXISTS ptpwatchdog CASCADE;
CREATE SCHEMA shared;
CREATE TABLE shared.users (                     -- as 321Theater's init_db.py makes it
    id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    display_name TEXT, role TEXT DEFAULT 'user', must_change_password INTEGER DEFAULT 0,
    is_readonly INTEGER DEFAULT 0, pending_approval INTEGER DEFAULT 0,
    is_app_user INTEGER DEFAULT 0, is_app_admin INTEGER DEFAULT 0, is_locked INTEGER DEFAULT 0);
CREATE TABLE shared.app_sessions (
    sid TEXT PRIMARY KEY, user_id INTEGER REFERENCES shared.users(id) ON DELETE CASCADE,
    data TEXT NOT NULL DEFAULT '{}', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMP NOT NULL);
CREATE TABLE shared.app_registry (              -- from here on: as its APP_ACCESS_GUIDE.md describes
    app_key TEXT PRIMARY KEY CHECK (app_key ~ '^[a-z][a-z0-9_-]{1,39}$'),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80), description TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '' CHECK (url = '' OR url ~ '^https?://'), version TEXT NOT NULL DEFAULT '',
    registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE shared.app_access (
    app_key TEXT REFERENCES shared.app_registry ON DELETE CASCADE,
    user_id INTEGER REFERENCES shared.users(id) ON DELETE CASCADE, PRIMARY KEY (app_key, user_id));
CREATE VIEW shared.app_access_check AS
    SELECT app_key, user_id, (reason = 'ok')::int AS can_access,
           (reason = 'ok' AND is_app_admin = 1)::int AS is_admin, reason, must_change_password
    FROM (SELECT r.app_key, u.id AS user_id, u.is_app_admin, u.must_change_password,
                 CASE WHEN u.is_locked = 1 THEN 'locked' WHEN u.pending_approval = 1 THEN 'pending'
                      WHEN u.is_app_user = 0 AND u.is_app_admin = 0 THEN 'not_app_user'
                      WHEN a.user_id IS NULL THEN 'no_access' ELSE 'ok' END AS reason
          FROM shared.app_registry r CROSS JOIN shared.users u
          LEFT JOIN shared.app_access a ON a.app_key = r.app_key AND a.user_id = u.id) x;
"""


@pytest.fixture(scope="session")
def pg_url():
    if os.environ.get("TEST_DATABASE_URL"):
        yield os.environ["TEST_DATABASE_URL"]
        return
    bins = sorted(glob.glob("/usr/lib/postgresql/*/bin"))
    if not bins:
        pytest.skip("needs PostgreSQL, or TEST_DATABASE_URL")
    folder = tempfile.mkdtemp(prefix="ptpw-pg-")
    as_pg = []
    if os.geteuid() == 0:                         # PostgreSQL refuses to run as root
        shutil.chown(folder, "postgres")
        as_pg = ["runuser", "-u", "postgres", "--"]

    def pg(tool, *args):
        subprocess.run([*as_pg, os.path.join(bins[-1], tool), *args], check=True, cwd=folder,
                       stdout=subprocess.DEVNULL)
    pg("initdb", "-D", folder + "/data", "-U", "postgres", "-A", "trust", "--no-sync")
    pg("pg_ctl", "-D", folder + "/data", "-w", "-l", folder + "/log",
       "-o", "-c listen_addresses='' -c fsync=off -k %s" % folder, "start")
    try:
        yield "postgresql://postgres@/postgres?host=" + folder
    finally:
        pg("pg_ctl", "-D", folder + "/data", "-m", "immediate", "stop")
        shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def pg(pg_url):
    """An empty family database; returns a function that runs SQL as its owner."""
    conn = psycopg2.connect(pg_url)
    conn.autocommit = True

    def sql(text, params=None):
        with conn.cursor() as cur:
            cur.execute(text, params)
            return cur.fetchall() if cur.description else None
    sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'ptpwatchdog'")
    sql(SHARED)
    yield sql
    conn.close()


@pytest.fixture
def netd(monkeypatch, tmp_path):
    """The helper module with its config in a temporary folder."""
    import ptpwatchdog_netd as mod
    monkeypatch.setattr(mod, "CONFIG", str(tmp_path / "network.json"))
    monkeypatch.setattr(mod, "INTERFACES", str(tmp_path / "interfaces"))
    monkeypatch.setattr(mod, "PROC_NET", str(tmp_path / "proc"))
    monkeypatch.setattr(mod, "RESOLV_CONF", str(tmp_path / "resolv.conf"))
    return mod
