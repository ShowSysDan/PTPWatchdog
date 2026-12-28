"""321Theater's access list: section 7 of its APP_ACCESS_GUIDE.md, and the
change from the old rule to the list."""
import pytest

import manage
from app import db
from app.services import access
from app.services import theater_access
from tests.test_app import PW, Browser, add_user, app, helper, make_app  # noqa: F401 - fixtures


def grant(pg, name, on=True):
    if on:
        pg("INSERT INTO shared.app_access SELECT 'ptpwatchdog', id FROM shared.users WHERE username = %s", (name,))
    else:
        pg("DELETE FROM shared.app_access WHERE user_id = (SELECT id FROM shared.users WHERE username = %s)", (name,))


@pytest.fixture
def listed(app, pg):  # noqa: F811
    """The list is on; boss is an admin in it, guest a user."""
    grant(pg, "boss")
    grant(pg, "guest")
    b = Browser(app, "boss")
    assert b.post("/settings/access-list").status_code == 302 and access.enforced()
    return b


@pytest.fixture
def later(monkeypatch):
    """Call it to let the kept answers run out."""
    now = [theater_access.time.monotonic()]
    monkeypatch.setattr(theater_access, "time", type("T", (), {"monotonic": staticmethod(lambda: now[0])}))
    return lambda s=31: now.__setitem__(0, now[0] + s)


def login(app, name):  # noqa: F811
    return Browser(app).post("/login", username=name, password=PW)


def test_registers_at_start(app, pg, pg_url, tmp_path):  # noqa: F811
    from app.__version__ import __version__
    assert pg("SELECT app_key, name, version FROM shared.app_registry") == [("ptpwatchdog", "PTPWatchdog", __version__)]
    assert pg("SELECT 1 FROM shared.app_access") == []


def test_registers_again_when_the_address_changes(app, pg, monkeypatch):  # noqa: F811
    for address, url in (("10.0.0.5", "http://10.0.0.5:5080"), ("10.0.0.6", "http://10.0.0.6:5080"),
                         ("", "http://10.0.0.6:5080")):
        monkeypatch.setattr(access.egress, "address", lambda a=address: a)
        assert access.keep_registered()
        assert pg("SELECT url FROM shared.app_registry") == [(url,)]


def test_an_update_locks_nobody_out(app, pg):  # noqa: F811
    boss, guest = Browser(app, "boss"), Browser(app, "guest")
    page = boss.get("/settings").text
    assert "not in the access list: boss, guest" in page and "Use the access list" not in page
    boss.post("/settings/access-list")                    # not on the list: refused
    assert "not an admin in the access list" in boss.says("/settings") and not access.enforced()
    assert guest.post("/settings/access-list").status_code == 403
    grant(pg, "boss")
    page = boss.get("/settings").text
    assert "not in the access list: guest" in page and "Use the access list" in page
    boss.post("/settings/access-list")
    assert boss.get("/").status_code == 200 and guest.get("/").status_code == 403
    assert "ACCESS_LIST_ON" not in guest.get("/events").text


def test_the_settings_form_does_not_switch_it_off(listed):
    from app.services import settings
    form = {s.key: settings.store(s.default) for s in settings.SPEC if s.kind != "bool"}
    listed.post("/settings", **form)
    access._enforced = False                              # as after a restart
    assert access.enforced()


@pytest.mark.parametrize("cols,granted,status,admin", [
    ((1, 0), False, 403, False), ((1, 0), True, 302, False), ((0, 1), True, 302, True),
    ((1, 1), True, 302, True), ((1, 1), False, 403, False), ((0, 0), True, 403, False)])
def test_who_gets_in(listed, app, pg, cols, granted, status, admin):  # noqa: F811
    add_user(pg, "x", *cols)
    if granted:
        grant(pg, "x")
    assert login(app, "x").status_code == status
    if status == 302:
        assert Browser(app, "x").get("/settings").status_code == (200 if admin else 403)


@pytest.mark.parametrize("change,says", [
    ("DELETE FROM shared.app_access", "does not have access"),
    ("DELETE FROM shared.app_registry", "does not have access"),
    ("UPDATE shared.users SET is_locked = 1", "is locked"),
    ("UPDATE shared.users SET must_change_password = 1", "password is temporary")])
def test_removed_access_counts_in_30_seconds(listed, app, pg, later, change, says):  # noqa: F811
    guest = Browser(app, "guest")
    later()
    assert guest.get("/").status_code == 200
    tok = listed.token()
    pg(change)
    assert listed.c.post("/network/recheck", data={"csrf_token": tok}).status_code == 403     # changes: at once
    later()
    page = guest.get("/")
    assert page.status_code == 403 and says in page.text
    assert guest.get("/api/status").status_code == 403
    assert pg("SELECT count(*) FROM shared.app_sessions WHERE user_id IS NOT NULL")[0][0] == 2   # still signed in elsewhere
    assert login(app, "guest").status_code == 403


def test_a_new_password_counts_at_once(listed, app, pg):  # noqa: F811
    guest = Browser(app, "guest")
    pg("UPDATE shared.users SET must_change_password = 1")
    access._client._cache.clear()
    assert guest.get("/").status_code == 403
    pg("UPDATE shared.users SET must_change_password = 0")
    page = guest.get("/")
    assert page.status_code == 200 and "must change your password" not in page.text


def test_wrong_password_says_nothing_about_access(listed, app, pg):  # noqa: F811
    add_user(pg, "x", 0, 0)
    r = Browser(app).post("/login", username="x", password="nope")
    assert r.status_code == 401 and "access" not in r.text


def test_no_answer_is_503_never_yes(listed, app, pg, later):  # noqa: F811
    guest = Browser(app, "guest")
    pg("DROP VIEW shared.app_access_check")
    later()
    assert guest.get("/").status_code == 503 and guest.get("/api/status").status_code == 503
    assert login(app, "guest").status_code == 503
    assert guest.get("/healthz").status_code == 503       # no watcher in this test; no sign-in either


def test_older_321theater(app, pg, pg_url, tmp_path, monkeypatch, capsys):  # noqa: F811
    pg("DROP TABLE shared.app_registry CASCADE")
    app2 = make_app(pg_url, tmp_path)                     # starts, and people can work
    b = Browser(app2, "boss")
    page = b.get("/settings")
    assert page.status_code == 200 and "cannot read the access list" in page.text
    assert b.post("/settings/access-list").status_code == 503
    assert not access.enforced() and b.get("/").status_code == 200
    assert manage.check() == 0 and "app_access_check" in capsys.readouterr().out


def test_leased_connections_go_back(app, pg):  # noqa: F811
    for sql, idle in (("SELECT 1", 1), ("SELECT nonsense", 1)):
        db._drop_idle()
        conn = db.lease()
        try:
            conn.cursor().execute(sql)
            conn.commit()
        except db.psycopg2.Error:
            conn.rollback()
        conn.close()
        assert len(db._idle) == idle
    conn = db.lease()                                     # left inside a transaction: not reused
    conn.cursor().execute("SELECT 1")
    conn.close()
    assert len(db._idle) == 0


def test_rights_are_named(app, pg, pg_url):  # noqa: F811
    pg("DROP ROLE IF EXISTS ptpw_test")
    pg("CREATE ROLE ptpw_test LOGIN; GRANT USAGE ON SCHEMA shared TO ptpw_test")
    try:
        db.configure(pg_url.replace("postgres@", "ptpw_test@"), "ptpwatchdog")
        assert db.problems("shared", db.ACCESS_LIST)[-2:] == [
            'GRANT SELECT ON "shared".app_access_check TO "ptpw_test";',
            'GRANT SELECT, INSERT, UPDATE ON "shared".app_registry TO "ptpw_test";']
    finally:
        db.configure(pg_url, "ptpwatchdog")
        pg("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'ptpw_test'")
        pg("DROP OWNED BY ptpw_test CASCADE; DROP ROLE ptpw_test")


@pytest.mark.parametrize("extra,listed_as", [({"THEATER_APP_KEY": "Not-Valid"}, None), ({"PUBLIC_URL": "ptp.example.org"}, "")])
def test_a_typo_in_env_does_not_stop_the_app(app, pg, pg_url, tmp_path, monkeypatch, capsys, extra, listed_as):  # noqa: F811
    pg("DELETE FROM shared.app_registry")
    for key, value in extra.items():
        monkeypatch.setattr(manage.Config, key, value)
        monkeypatch.setitem(app.config, key, value)
    access.start(app)
    assert [r[0] for r in pg("SELECT url FROM shared.app_registry")] == ([] if listed_as is None else [listed_as])
    assert Browser(app, "boss").get("/settings").status_code == 200
    manage.check()
    assert ".env" in capsys.readouterr().out
    if listed_as is None:                                 # with the list on: 503, never "yes"
        monkeypatch.setattr(access, "_enforced", True)
        assert login(app, "boss").status_code == 503


def test_listed_soon_after_the_rights_are_set(app, pg, monkeypatch):  # noqa: F811
    pg("ALTER TABLE shared.app_registry RENAME TO away")
    access.start(app)
    pg("ALTER TABLE shared.away RENAME TO app_registry")
    assert not access.keep_registered()
    real = access.time.monotonic
    monkeypatch.setattr(access, "time", type("T", (), {"monotonic": staticmethod(lambda: real() + 61)}))
    assert access.keep_registered() and pg("SELECT 1 FROM shared.app_registry")


def test_settings_page_lists_the_app_again(app, pg):  # noqa: F811
    b = Browser(app, "boss")
    pg("DELETE FROM shared.app_registry")
    b.get("/settings")
    assert pg("SELECT app_key FROM shared.app_registry") == [("ptpwatchdog",)]


def test_temporary_password_is_the_reason_shown(app, pg):  # noqa: F811
    grant(pg, "boss")
    pg("UPDATE shared.users SET must_change_password = 1")
    b = Browser(app, "boss")
    b.post("/settings/access-list")
    page = b.get("/settings").text
    assert page.count("Your password is temporary") == 2 and "not an admin" not in page and not access.enforced()
